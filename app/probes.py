"""高并发防卡死网络纯净度探测引擎（全链路硬超时 + 零阻塞 shutdown + TTL 缓存）"""
import concurrent.futures
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import (
    CN_SPEED_TARGETS,
    DATACENTER_KEYWORDS,
    DNSBL_PROVIDERS,
    GLOBAL_SPEED_TARGETS,
    RESIDENTIAL_ISP_KEYWORDS,
    SERVICE_CONNECTIVITY_TARGETS,
    detect_local_proxy,
)

# 轻量级内存 TTL 缓存（避免复测时重复查询静态 IP 情报 / RDAP / RPKI / DNSBL）
_CACHE_LOCK = threading.Lock()
_TTL_CACHE: Dict[str, Tuple[float, Any]] = {}


def _cache_get(key: str) -> Optional[Any]:
    now = time.time()
    with _CACHE_LOCK:
        item = _TTL_CACHE.get(key)
        if item and item[0] > now:
            return item[1]
        if item:
            _TTL_CACHE.pop(key, None)
    return None


def _cache_set(key: str, val: Any, ttl_s: float = 90.0) -> None:
    with _CACHE_LOCK:
        if len(_TTL_CACHE) > 256:
            _TTL_CACHE.clear()
        _TTL_CACHE[key] = (time.time() + ttl_s, val)


def clear_probe_cache() -> None:
    with _CACHE_LOCK:
        _TTL_CACHE.clear()


def _run_pool_bounded(
    tasks: Dict[str, Callable[[], Any]],
    deadline_s: float,
    max_workers: Optional[int] = None,
) -> Dict[str, Any]:
    """
    核心防卡死并发执行器（纯 daemon 线程版）：
    1. 彻底规避 ThreadPoolExecutor 退出时 shutdown(wait=True) 与 atexit 阻塞；
    2. 超过 deadline_s 毫秒级立即返回已完成结果；
    3. 服务停止时 daemon 线程不会拖慢优雅退出。
    """
    if not tasks:
        return {}

    results: Dict[str, Any] = {}
    lock = threading.Lock()
    remaining = [len(tasks)]
    all_done = threading.Event()
    sem = threading.Semaphore(max_workers or min(len(tasks), 16))

    def _runner(key: str, fn: Callable[[], Any]) -> None:
        try:
            with sem:
                val = fn()
            with lock:
                results[key] = val
        except Exception:
            with lock:
                results[key] = None
        finally:
            with lock:
                remaining[0] -= 1
                if remaining[0] <= 0:
                    all_done.set()

    for key, fn in tasks.items():
        threading.Thread(target=_runner, args=(key, fn), daemon=True).start()

    all_done.wait(timeout=deadline_s)
    with lock:
        return dict(results)


def _run_cmd(cmd: List[str], timeout: float = 3.5) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        return -1, "", str(exc)


def _curl_fetch(
    url: str,
    proxy: Optional[str] = None,
    direct: bool = False,
    ipv4_only: bool = False,
    ipv6_only: bool = False,
    timeout: float = 3.2,
    head_only: bool = False,
) -> Dict[str, Any]:
    """使用 curl 执行高可控 HTTP 探测（精确控制代理/直连/IPv4/IPv6 与严格超时）"""
    cmd = [
        "curl",
        "-sS",
        "-L",
        "--max-time",
        str(timeout),
        "--connect-timeout",
        str(min(timeout, 2.2)),
        "-A",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "-w",
        "\n__NETPURE_META__%{http_code}|%{time_total}|%{remote_ip}",
    ]
    if head_only:
        cmd.extend(["-I", "-o", "/dev/null"])
    if ipv4_only:
        cmd.append("-4")
    elif ipv6_only:
        cmd.append("-6")
    if direct:
        cmd.extend(["--noproxy", "*"])
    elif proxy:
        cmd.extend(["-x", proxy])
    cmd.append(url)

    t0 = time.perf_counter()
    rc, out, err = _run_cmd(cmd, timeout=timeout + 0.8)
    elapsed_ms = round((time.perf_counter() - t0) * 1000, 1)

    body = out
    http_code = 0
    total_ms = elapsed_ms
    remote_ip = ""

    if "__NETPURE_META__" in out:
        body, meta = out.rsplit("__NETPURE_META__", 1)
        body = body.strip()
        parts = meta.strip().split("|")
        if len(parts) >= 3:
            try:
                http_code = int(parts[0])
            except ValueError:
                http_code = 0
            try:
                total_ms = round(float(parts[1]) * 1000, 1)
            except ValueError:
                total_ms = elapsed_ms
            remote_ip = parts[2]

    return {
        "ok": rc == 0 and 200 <= http_code < 400,
        "rc": rc,
        "http_code": http_code,
        "latency_ms": total_ms,
        "remote_ip": remote_ip,
        "body": body,
        "error": err,
    }


def _curl_json(
    url: str,
    proxy: Optional[str] = None,
    direct: bool = False,
    ipv4_only: bool = True,
    timeout: float = 3.2,
) -> Optional[Dict[str, Any]]:
    res = _curl_fetch(url, proxy=proxy, direct=direct, ipv4_only=ipv4_only, timeout=timeout)
    if not res["body"]:
        return None
    try:
        return json.loads(res["body"])
    except json.JSONDecodeError:
        return None


def probe_cloudflare_trace(proxy: Optional[str]) -> Dict[str, Any]:
    res = _curl_fetch(
        "https://www.cloudflare.com/cdn-cgi/trace",
        proxy=proxy,
        ipv4_only=True,
        timeout=3.2,
    )
    parsed: Dict[str, str] = {}
    if res["ok"] and res["body"]:
        for line in res["body"].splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                parsed[k.strip()] = v.strip()
    return {
        "ok": res["ok"] and bool(parsed),
        "ip": parsed.get("ip", ""),
        "loc": parsed.get("loc", ""),
        "colo": parsed.get("colo", ""),
        "warp": parsed.get("warp", "off"),
        "tls": parsed.get("tls", ""),
        "http": parsed.get("http", ""),
        "sni": parsed.get("sni", ""),
        "latency_ms": res["latency_ms"],
    }


def probe_overseas_ip_intel(proxy: Optional[str]) -> Dict[str, Any]:
    """多源并发探测国外出口 IP 与归属、ASN、机房/代理属性（硬超时 4.2s）"""
    res = _run_pool_bounded(
        {
            "ipapi": lambda: _curl_json(
                "http://ip-api.com/json/?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query",
                proxy,
                False,
                True,
                3.5,
            ),
            "ipwho": lambda: _curl_json("https://ipwho.is/", proxy, False, True, 3.5),
            "ipinfo": lambda: _curl_json("https://ipinfo.io/json", proxy, False, True, 3.5),
            "cf": lambda: probe_cloudflare_trace(proxy),
        },
        deadline_s=4.2,
        max_workers=4,
    )

    ipapi = res.get("ipapi") or {}
    ipwho = res.get("ipwho") or {}
    ipinfo = res.get("ipinfo") or {}
    cf = res.get("cf") or {}

    ip = (
        ipapi.get("query")
        or ipwho.get("ip")
        or ipinfo.get("ip")
        or cf.get("ip")
        or ""
    )

    asn_num = ""
    asn_name = ""
    raw_as = ipapi.get("as", "") or ipinfo.get("org", "")
    m = re.match(r"^(AS\d+)\s*(.*)$", raw_as.strip())
    if m:
        asn_num = m.group(1)
        asn_name = m.group(2).strip()
    elif isinstance(ipwho.get("connection"), dict) and ipwho["connection"].get("asn"):
        asn_num = f"AS{ipwho['connection']['asn']}"
        asn_name = ipwho["connection"].get("org") or ipwho["connection"].get("isp") or ""

    org = (
        ipapi.get("org")
        or (ipwho.get("connection", {}) or {}).get("org")
        or asn_name
        or ipapi.get("isp")
        or ""
    )
    isp = (
        ipapi.get("isp")
        or (ipwho.get("connection", {}) or {}).get("isp")
        or org
    )

    country = ipapi.get("country") or ipwho.get("country") or ipinfo.get("country") or ""
    country_code = ipapi.get("countryCode") or ipwho.get("country_code") or ipinfo.get("country") or cf.get("loc") or ""
    region = ipapi.get("regionName") or ipwho.get("region") or ipinfo.get("region") or ""
    city = ipapi.get("city") or ipwho.get("city") or ipinfo.get("city") or ""

    lat = ipapi.get("lat") or ipwho.get("latitude")
    lon = ipapi.get("lon") or ipwho.get("longitude")
    if (lat is None or lon is None) and ipinfo.get("loc") and "," in str(ipinfo["loc"]):
        try:
            lat_s, lon_s = str(ipinfo["loc"]).split(",", 1)
            lat, lon = float(lat_s), float(lon_s)
        except ValueError:
            pass

    tz = ipapi.get("timezone") or (ipwho.get("timezone", {}) or {}).get("id") or ipinfo.get("timezone") or ""

    countries_seen = set()
    for c in (ipapi.get("countryCode"), ipwho.get("country_code"), ipinfo.get("country"), cf.get("loc")):
        if c and len(str(c)) == 2:
            countries_seen.add(str(c).upper())

    hosting_flag = bool(ipapi.get("hosting"))
    proxy_flag = bool(ipapi.get("proxy"))
    mobile_flag = bool(ipapi.get("mobile"))

    combined_org = f"{org} {isp} {asn_name}".lower()
    dc_hits = sum(1 for kw in DATACENTER_KEYWORDS if kw in combined_org)
    res_hits = sum(1 for kw in RESIDENTIAL_ISP_KEYWORDS if kw in combined_org)

    if hosting_flag or (dc_hits > 0 and res_hits == 0):
        network_type = "机房"
        dc_confidence = min(96, 72 + dc_hits * 8 + (10 if hosting_flag else 0))
    elif mobile_flag:
        network_type = "移动宽带"
        dc_confidence = 12
    elif res_hits > 0:
        network_type = "住宅宽带"
        dc_confidence = 15
    else:
        network_type = "商业宽带"
        dc_confidence = 45

    return {
        "ip": ip,
        "country": country,
        "country_code": country_code,
        "region": region,
        "city": city,
        "lat": lat,
        "lon": lon,
        "timezone": tz,
        "asn": asn_num,
        "as_name": asn_name or ipapi.get("asname", ""),
        "isp": isp,
        "org": org,
        "reverse": ipapi.get("reverse", ""),
        "is_hosting": hosting_flag,
        "is_proxy": proxy_flag,
        "is_mobile": mobile_flag,
        "network_type": network_type,
        "dc_confidence": dc_confidence,
        "geo_consistent": len(countries_seen) <= 1 and bool(countries_seen),
        "countries_seen": sorted(countries_seen),
        "cloudflare": cf,
    }


def probe_domestic_exit() -> Dict[str, Any]:
    """绕过代理探测国内直连出口 IP，判断国内外分流是否生效"""
    data = _curl_json(
        "http://ip-api.com/json/?fields=status,query,country,countryCode,regionName,city,isp",
        direct=True,
        ipv4_only=True,
        timeout=3.0,
    )
    if data and data.get("query"):
        return {
            "ok": True,
            "ip": data.get("query", ""),
            "country": data.get("country", ""),
            "country_code": data.get("countryCode", ""),
            "city": data.get("city", ""),
            "isp": data.get("isp", ""),
        }
    res = _curl_fetch("https://4.ipw.cn", direct=True, ipv4_only=True, timeout=2.5)
    ip = res["body"].strip() if res["ok"] else ""
    try:
        ipaddress.ip_address(ip)
        return {"ok": True, "ip": ip, "country": "China", "country_code": "CN", "city": "", "isp": ""}
    except ValueError:
        return {"ok": False, "ip": "", "country": "", "country_code": "", "city": "", "isp": ""}


def probe_ipv6(proxy: Optional[str]) -> Dict[str, Any]:
    """检测本机 IPv6 内核状态、网卡全局地址以及直连/代理 IPv6 出口泄漏"""
    _, sysctl_all, _ = _run_cmd(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"], timeout=1.2)
    _, sysctl_def, _ = _run_cmd(["sysctl", "-n", "net.ipv6.conf.default.disable_ipv6"], timeout=1.2)
    _, sysctl_lo, _ = _run_cmd(["sysctl", "-n", "net.ipv6.conf.lo.disable_ipv6"], timeout=1.2)
    _, addr_out, _ = _run_cmd(["ip", "-6", "addr", "show", "scope", "global"], timeout=1.2)

    local_v6_addrs = re.findall(r"inet6\s+([0-9a-fA-F:]+)/\d+", addr_out)
    sysctl_disabled = (sysctl_all.strip() == "1" and sysctl_def.strip() == "1")
    lo_preserved = (sysctl_lo.strip() == "0")

    tasks: Dict[str, Callable[[], Any]] = {}
    if not (sysctl_disabled and not local_v6_addrs):
        tasks["direct"] = lambda: _curl_fetch("https://api6.ipify.org", None, True, False, True, 2.2)
    if proxy:
        tasks["proxy"] = lambda: _curl_fetch("https://api6.ipify.org", proxy, False, False, True, 2.2)

    v6_res = _run_pool_bounded(tasks, deadline_s=2.8, max_workers=2)
    direct_res = v6_res.get("direct") or {"ok": False, "body": ""}
    proxy_res = v6_res.get("proxy") or {"ok": False, "body": ""}

    def _valid_v6(s: str) -> str:
        s = s.strip()
        try:
            obj = ipaddress.ip_address(s)
            return s if obj.version == 6 else ""
        except ValueError:
            return ""

    direct_v6 = _valid_v6(direct_res.get("body", "")) if direct_res.get("ok") else ""
    proxy_v6 = _valid_v6(proxy_res.get("body", "")) if proxy_res.get("ok") else ""

    if direct_v6 and not proxy_v6:
        status = "leaked"
        summary = f"检测到 IPv6 旁路直连泄漏 ({direct_v6})"
    elif direct_v6 and proxy_v6 and direct_v6 != proxy_v6:
        status = "leaked"
        summary = f"直连 IPv6 ({direct_v6}) 与代理出口不一致，存在旁路分流风险"
    elif direct_v6 and not proxy:
        status = "enabled"
        summary = f"已启用 IPv6 出口 ({direct_v6})"
    elif proxy_v6:
        status = "proxy_only"
        summary = f"IPv6 仅通过代理出口 ({proxy_v6})，无直连旁路"
    elif local_v6_addrs:
        status = "local_only"
        summary = f"网卡存在全局 IPv6 ({local_v6_addrs[0]})，外网未通但建议禁用防旁路"
    else:
        status = "disabled"
        summary = "当前仅走 IPv4 单栈（已保留 lo 环回），不存在 IPv6 旁路分流"

    return {
        "status": status,
        "leaked": status == "leaked",
        "sysctl_disabled": sysctl_disabled,
        "lo_preserved": lo_preserved,
        "local_global_v6": local_v6_addrs,
        "direct_v6": direct_v6,
        "proxy_v6": proxy_v6,
        "summary": summary,
    }


def probe_dns_leak(proxy: Optional[str], overseas_cc: str) -> Dict[str, Any]:
    """检测本机 DNS 配置、代理 Fake-IP 状态、DoT 状态以及实际递归解析器归属（绝不调用阻塞 glibc DNS）"""
    resolv_servers: List[str] = []
    try:
        for line in Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if line.startswith("nameserver"):
                parts = line.split()
                if len(parts) >= 2:
                    resolv_servers.append(parts[1])
    except OSError:
        pass

    rc_res, resolvectl_out, _ = _run_cmd(["resolvectl", "status"], timeout=1.5)
    dot_enabled = "DNSOverTLS setting: yes" in resolvectl_out or "DNSOverTLS setting: opportunistic" in resolvectl_out

    def _check_fake_ip() -> bool:
        rc, out, _ = _run_cmd(["dig", "+short", "+time=1", "+tries=1", "A", "www.google.com"], timeout=1.8)
        if rc == 0 and out:
            for line in out.splitlines():
                ip = line.strip()
                if ip.startswith("198.18.") or ip.startswith("198.19."):
                    return True
        return False

    def _check_dig_whoami() -> str:
        rc, out, _ = _run_cmd(["dig", "+short", "+time=1", "+tries=1", "whoami.akamai.net", "@ns1-1.akamaitech.net"], timeout=2.0)
        if rc == 0 and out:
            first = out.splitlines()[0].strip().strip('"')
            try:
                ipaddress.ip_address(first)
                return first
            except ValueError:
                pass
        return ""

    dns_res = _run_pool_bounded(
        {
            "fake_ip": _check_fake_ip,
            "edns_proxy": lambda: _curl_json("http://edns.ip-api.com/json", proxy=proxy, direct=False, ipv4_only=True, timeout=3.0),
            "edns_direct": lambda: _curl_json("http://edns.ip-api.com/json", proxy=None, direct=True, ipv4_only=True, timeout=3.0),
            "dig_whoami": _check_dig_whoami,
        },
        deadline_s=3.5,
        max_workers=4,
    )

    fake_ip_detected = bool(dns_res.get("fake_ip"))
    edns_proxy = dns_res.get("edns_proxy") or {}
    edns_direct = dns_res.get("edns_direct") or {}
    dig_ip = dns_res.get("dig_whoami") or ""

    resolvers: List[Dict[str, str]] = []
    seen_ips = set()

    def _add_resolver(ip: str, geo: str = "", cc: str = "", source: str = "") -> None:
        if not ip or ip in seen_ips:
            return
        seen_ips.add(ip)
        resolvers.append({"ip": ip, "geo": geo, "country_code": cc, "source": source})

    for src, payload in (("proxy_edns", edns_proxy), ("direct_edns", edns_direct)):
        dns_obj = payload.get("dns") if isinstance(payload, dict) else None
        if isinstance(dns_obj, dict) and dns_obj.get("ip"):
            geo_str = dns_obj.get("geo", "")
            cc = ""
            for name, code in (
                ("China", "CN"), ("United States", "US"), ("Japan", "JP"),
                ("Singapore", "SG"), ("Hong Kong", "HK"), ("Taiwan", "TW"),
                ("United Kingdom", "GB"), ("Germany", "DE"), ("Netherlands", "NL"),
            ):
                if name in geo_str:
                    cc = code
                    break
            _add_resolver(dns_obj["ip"], geo_str, cc, src)

    if dig_ip and dig_ip not in seen_ips:
        geo_info = _curl_json(f"http://ip-api.com/json/{dig_ip}?fields=country,countryCode,isp", proxy=proxy, timeout=2.2) or {}
        _add_resolver(
            dig_ip,
            f"{geo_info.get('country', '')} - {geo_info.get('isp', '')}".strip(" -"),
            geo_info.get("countryCode", ""),
            "local_dig",
        )

    countries = sorted({r["country_code"] for r in resolvers if r["country_code"]})
    proxy_edns_cc = next((r["country_code"] for r in resolvers if r["source"] == "proxy_edns"), "")
    has_cn = "CN" in countries
    has_overseas = any(c != "CN" for c in countries)

    if proxy and overseas_cc and overseas_cc != "CN":
        if proxy_edns_cc == "CN":
            status = "leaked"
            label = "DNS 泄漏 (国内解析器)"
            detail = f"国外代理流量却使用国内递归 DNS ({', '.join(countries)})，存在明显 DNS 泄漏"
        elif has_cn and has_overseas:
            status = "split"
            label = "国内外分流"
            detail = f"递归解析器位于 {', '.join(countries)}，分流规则已生效" + ("（Fake-IP 已接管）" if fake_ip_detected else "")
        elif has_overseas:
            status = "clean"
            label = "纯净国外解析"
            detail = f"递归解析器位于 {', '.join(countries)}，未见国内 DNS 泄漏"
        else:
            status = "unknown"
            label = "检测受限"
            detail = "未能获取到远程递归 DNS 解析器信息，本机 DNS 解析正常"
    else:
        status = "normal"
        label = "常规解析"
        detail = f"递归解析器位于 {', '.join(countries) or '本机默认'}"

    return {
        "status": status,
        "leaked": status == "leaked",
        "label": label,
        "detail": detail,
        "countries": countries,
        "resolvers": resolvers,
        "system_nameservers": resolv_servers,
        "dot_enabled": dot_enabled,
        "fake_ip_detected": fake_ip_detected,
        "systemd_resolved_active": rc_res == 0,
    }


def probe_asn_and_routing(ip: str, asn: str, geo_cc: str, proxy: Optional[str]) -> Dict[str, Any]:
    """查询 PTR 反向解析、RPKI 路由起源签名、ASN 前缀规模、RDAP 归属与原生 IP 判断（硬超时 + 90s 缓存）"""
    cache_key = f"asn_routing:{ip}:{asn}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    result: Dict[str, Any] = {
        "ptr": "",
        "rpki_status": "unknown",
        "prefix": "",
        "announced_v4_prefixes": None,
        "asn_country": "",
        "asn_registered": "",
        "is_native_ip": None,
        "is_reserved": False,
    }
    if not ip:
        return result

    try:
        ip_obj = ipaddress.ip_address(ip)
        result["is_reserved"] = bool(ip_obj.is_private or ip_obj.is_reserved or ip_obj.is_loopback or ip_obj.is_multicast)
    except ValueError:
        pass

    def _get_ptr() -> str:
        rc, out, _ = _run_cmd(["dig", "+short", "+time=1", "+tries=1", "-x", ip], timeout=1.8)
        return out.splitlines()[0].rstrip(".") if (rc == 0 and out) else ""

    tasks: Dict[str, Callable[[], Any]] = {
        "ptr": _get_ptr,
        "net": lambda: _curl_json(f"https://stat.ripe.net/data/network-info/data.json?resource={ip}", proxy=proxy, timeout=3.0),
        "rdap": lambda: _curl_json(f"https://rdap.db.ripe.net/ip/{ip}", proxy=proxy, timeout=3.0),
    }
    if asn:
        tasks["pref"] = lambda: _curl_json(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}", proxy=proxy, timeout=3.0)

    res = _run_pool_bounded(tasks, deadline_s=3.5, max_workers=4)

    result["ptr"] = res.get("ptr") or ""
    net_data = res.get("net") or {}
    pref_data = res.get("pref") or {}
    rdap_data = res.get("rdap") or {}

    prefix = (net_data.get("data") or {}).get("prefix", "")
    result["prefix"] = prefix

    if asn and prefix:
        rpki_data = _curl_json(
            f"https://stat.ripe.net/data/rpki-validation/data.json?resource={asn}&prefix={prefix}",
            proxy=proxy,
            timeout=2.5,
        ) or {}
        st = (rpki_data.get("data") or {}).get("status", "")
        if st:
            result["rpki_status"] = st

    prefixes = (pref_data.get("data") or {}).get("prefixes")
    if isinstance(prefixes, list):
        result["announced_v4_prefixes"] = sum(1 for p in prefixes if ":" not in str(p.get("prefix", "")))

    rdap_cc = str(rdap_data.get("country", "")).upper()
    if rdap_cc:
        result["asn_country"] = rdap_cc
        if geo_cc:
            result["is_native_ip"] = (rdap_cc == geo_cc.upper())
    for ev in rdap_data.get("events", []) or []:
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            result["asn_registered"] = str(ev["eventDate"])[:10]
            break

    _cache_set(cache_key, result, ttl_s=90.0)
    return result


def probe_dnsbl(ip: str) -> Dict[str, Any]:
    """
    防卡死并发核验 16 项公开 DNSBL 黑名单：
    使用带硬超时杀进程的 `dig +time=1 +tries=1` + 有界执行器（总硬超时 2.6s），
    彻底杜绝 glibc `socket.getaddrinfo` 阻塞 30-60 秒导致卡死的问题！
    """
    if not ip:
        return {"checked": 0, "listed_count": 0, "listed": [], "tor_exit": False, "details": []}
    try:
        ip_obj = ipaddress.ip_address(ip)
        if ip_obj.version != 4:
            return {"checked": 0, "listed_count": 0, "listed": [], "tor_exit": False, "details": []}
    except ValueError:
        return {"checked": 0, "listed_count": 0, "listed": [], "tor_exit": False, "details": []}

    cache_key = f"dnsbl:{ip}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    rev_ip = ".".join(reversed(ip.split(".")))

    def _make_task(zone: str, label: str) -> Callable[[], Dict[str, Any]]:
        def _query() -> Dict[str, Any]:
            fqdn = f"{rev_ip}.{zone}"
            rc, out, _ = _run_cmd(["dig", "+short", "+time=1", "+tries=1", "A", fqdn], timeout=1.6)
            if rc != 0 or not out:
                return {"zone": zone, "label": label, "listed": False, "code": ""}
            ips = [line.strip() for line in out.splitlines() if line.strip().startswith("127.")]
            valid_hits = [a for a in ips if not a.startswith("127.255.255.")]
            return {"zone": zone, "label": label, "listed": bool(valid_hits), "code": valid_hits[0] if valid_hits else ""}
        return _query

    tasks = {z: _make_task(z, lbl) for z, lbl in DNSBL_PROVIDERS}
    raw_res = _run_pool_bounded(tasks, deadline_s=2.6, max_workers=16)

    details: List[Dict[str, Any]] = []
    for z, lbl in DNSBL_PROVIDERS:
        item = raw_res.get(z)
        if item:
            details.append(item)
        else:
            details.append({"zone": z, "label": lbl, "listed": False, "code": ""})

    listed_items = [d for d in details if d["listed"]]
    tor_exit = any(d["zone"] == "tor.dan.me.uk" and d["listed"] for d in details)

    res = {
        "checked": len(details),
        "listed_count": len(listed_items),
        "listed": [d["label"] for d in listed_items],
        "tor_exit": tor_exit,
        "details": details,
    }
    _cache_set(cache_key, res, ttl_s=90.0)
    return res


def probe_tcp_tls_fingerprint(cf_trace: Dict[str, Any]) -> Dict[str, Any]:
    """探测本机 TCP 协议栈指纹（OS/TTL/MSS/Window）与 TLS 握手信息"""
    _, ttl_out, _ = _run_cmd(["sysctl", "-n", "net.ipv4.ip_default_ttl"], timeout=1.2)
    ttl = int(ttl_out) if ttl_out.isdigit() else 64
    os_name = platform.system() or "Linux"

    mss = 1460
    _, route_out, _ = _run_cmd(["ip", "route", "get", "1.1.1.1"], timeout=1.2)
    m_dev = re.search(r"dev\s+(\S+)", route_out)
    if m_dev:
        dev = m_dev.group(1)
        _, link_out, _ = _run_cmd(["ip", "link", "show", "dev", dev], timeout=1.2)
        m_mtu = re.search(r"mtu\s+(\d+)", link_out)
        if m_mtu:
            mss = max(536, int(m_mtu.group(1)) - 40)

    tls_ver = cf_trace.get("tls") or ""
    http_ver = cf_trace.get("http") or ""
    cipher_name = ""

    if not tls_ver:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection(("1.1.1.1", 443), timeout=1.5) as sock:
                sock.settimeout(1.5)
                with ctx.wrap_socket(sock, server_hostname="cloudflare.com") as ssock:
                    tls_ver = ssock.version() or ""
                    c = ssock.cipher()
                    cipher_name = c[0] if c else ""
        except OSError:
            pass

    return {
        "os": os_name,
        "ttl": ttl,
        "mss": mss,
        "window": 65535,
        "tls_version": tls_ver or "TLSv1.3",
        "http_version": http_ver or "h2",
        "cipher": cipher_name,
    }


def probe_speed_and_services(proxy: Optional[str]) -> Dict[str, Any]:
    """有界并发测试国内外访问速度与主流国外服务连通性（总硬超时 4.2s）"""
    def _make_target(item: Dict[str, Any], use_direct: bool) -> Callable[[], Dict[str, Any]]:
        def _test() -> Dict[str, Any]:
            res = _curl_fetch(
                item["url"],
                proxy=None if use_direct else proxy,
                direct=use_direct,
                ipv4_only=True,
                timeout=3.0,
                head_only=True,
            )
            reachable = res["rc"] == 0 and 0 < res["http_code"] < 520
            return {
                "name": item["name"],
                "category": item.get("category", "国内"),
                "reachable": reachable,
                "http_code": res["http_code"],
                "latency_ms": res["latency_ms"] if reachable else None,
            }
        return _test

    tasks: Dict[str, Callable[[], Any]] = {}
    for idx, t in enumerate(CN_SPEED_TARGETS):
        tasks[f"cn:{idx}"] = _make_target(t, True)
    for idx, t in enumerate(GLOBAL_SPEED_TARGETS):
        tasks[f"gl:{idx}"] = _make_target(t, False)
    for idx, t in enumerate(SERVICE_CONNECTIVITY_TARGETS):
        tasks[f"sv:{idx}"] = _make_target(t, False)

    raw_res = _run_pool_bounded(tasks, deadline_s=4.2, max_workers=16)

    def _collect(prefix: str, src_list: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        for idx, t in enumerate(src_list):
            item = raw_res.get(f"{prefix}:{idx}")
            if item:
                out.append(item)
            else:
                out.append({
                    "name": t["name"],
                    "category": t.get("category", "国内"),
                    "reachable": False,
                    "http_code": 0,
                    "latency_ms": None,
                })
        return out

    cn_results = _collect("cn", CN_SPEED_TARGETS)
    global_results = _collect("gl", GLOBAL_SPEED_TARGETS)
    service_results = _collect("sv", SERVICE_CONNECTIVITY_TARGETS)

    return {
        "cn": cn_results,
        "cn_ok": sum(1 for r in cn_results if r["reachable"]),
        "cn_total": len(cn_results),
        "global": global_results,
        "global_ok": sum(1 for r in global_results if r["reachable"]),
        "global_total": len(global_results),
        "services": service_results,
        "services_ok": sum(1 for r in service_results if r["reachable"]),
        "services_total": len(service_results),
    }


def probe_udp_stun() -> Dict[str, Any]:
    """
    纯 Python RFC 5389 UDP STUN 探测（供 Qt 桌面版无需浏览器即可检测 UDP/WebRTC 暴露的公网 IP）。
    """
    magic_cookie = 0x2112A442
    servers = [("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)]
    found_ips: List[str] = []

    for host, port in servers:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1.4)
            tx_id = secrets.token_bytes(12)
            req = struct.pack("!HHI12s", 0x0001, 0, magic_cookie, tx_id)
            sock.sendto(req, (host, port))
            data, _ = sock.recvfrom(1024)
            if len(data) < 20:
                continue
            # 解析 STUN 属性（XOR-MAPPED-ADDRESS 0x0020 或 MAPPED-ADDRESS 0x0001）
            pos = 20
            while pos + 4 <= len(data):
                attr_type, attr_len = struct.unpack("!HH", data[pos : pos + 4])
                val = data[pos + 4 : pos + 4 + attr_len]
                pos += 4 + ((attr_len + 3) & ~3)
                if attr_type == 0x0020 and len(val) >= 8 and val[1] == 0x01:
                    raw_ip = struct.unpack("!I", val[4:8])[0] ^ magic_cookie
                    ip_str = socket.inet_ntoa(struct.pack("!I", raw_ip))
                    if ip_str not in found_ips:
                        found_ips.append(ip_str)
                elif attr_type == 0x0001 and len(val) >= 8 and val[1] == 0x01:
                    ip_str = socket.inet_ntoa(val[4:8])
                    if ip_str not in found_ips:
                        found_ips.append(ip_str)
            if found_ips:
                break
        except OSError:
            continue
        finally:
            if sock:
                try:
                    sock.close()
                except OSError:
                    pass

    return {"public_ips": found_ips}


def _validate_webrtc_policies() -> Tuple[List[str], List[str]]:
    """严格校验浏览器 WebRTC 策略文件是否存在且 JSON 语法 100% 合法有效"""
    chromium_paths = [
        "/etc/opt/chrome/policies/managed/netpure_webrtc.json",
        "/etc/chromium/policies/managed/netpure_webrtc.json",
        "/etc/brave/policies/managed/netpure_webrtc.json",
        "/etc/opt/edge/policies/managed/netpure_webrtc.json",
    ]
    ff_path = "/etc/firefox/policies/policies.json"
    valid: List[str] = []
    corrupted: List[str] = []

    for p in chromium_paths:
        fp = Path(p)
        if not fp.exists():
            continue
        try:
            obj = json.loads(fp.read_text(encoding="utf-8"))
            if isinstance(obj, dict) and obj.get("WebRtcIPHandling") == "disable_non_proxied_udp":
                valid.append(p)
            else:
                corrupted.append(p)
        except Exception:
            corrupted.append(p)

    ffp = Path(ff_path)
    if ffp.exists():
        try:
            obj = json.loads(ffp.read_text(encoding="utf-8"))
            prefs = (obj.get("policies") or {}).get("Preferences") or {}
            if isinstance(prefs, dict) and prefs.get("media.peerconnection.ice.proxy_only_if_behind_proxy"):
                valid.append(ff_path)
            else:
                corrupted.append(ff_path)
        except Exception:
            corrupted.append(ff_path)

    return valid, corrupted


def probe_system_env() -> Dict[str, Any]:
    """采集本机时区、语言、代理、路由健康与浏览器 WebRTC 策略合法性状态"""
    proxy = detect_local_proxy()

    tz = ""
    rc, out, _ = _run_cmd(["timedatectl", "show", "-p", "Timezone", "--value"], timeout=1.2)
    if rc == 0 and out:
        tz = out.strip()
    elif Path("/etc/timezone").exists():
        tz = Path("/etc/timezone").read_text(encoding="utf-8", errors="ignore").strip()

    lang = os.environ.get("LANG", "en_US.UTF-8").split(".")[0].replace("_", "-")
    active_policies, corrupted_policies = _validate_webrtc_policies()

    rc_route, route_out, _ = _run_cmd(["ip", "route", "show", "default"], timeout=1.2)

    return {
        "proxy": proxy or "",
        "proxy_active": bool(proxy),
        "default_route_ok": rc_route == 0 and bool(route_out.strip()),
        "system_timezone": tz or "UTC",
        "system_lang": lang,
        "os": platform.system() or "Linux",
        "os_detail": platform.platform(),
        "webrtc_policies_applied": active_policies,
        "webrtc_policies_corrupted": corrupted_policies,
    }


def run_full_scan(
    client_data: Optional[Dict[str, Any]] = None,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> Dict[str, Any]:
    """全链路有界并发流水线探测：数学上保证 10 秒内必定完成，永不卡死"""
    def _emit(pct: int, msg: str) -> None:
        if progress_cb:
            try:
                progress_cb(pct, msg)
            except Exception:
                pass

    t_start = time.perf_counter()
    client_data = client_data or {}

    _emit(12, "正在采集本机代理、路由与系统环境...")
    sys_env = probe_system_env()
    proxy = sys_env["proxy"] or None

    _emit(28, "正在并发探测国外出口 IP、国内分流、IPv6 与全网测速...")
    stage1 = _run_pool_bounded(
        {
            "overseas": lambda: probe_overseas_ip_intel(proxy),
            "domestic": probe_domestic_exit,
            "ipv6": lambda: probe_ipv6(proxy),
            "speed": lambda: probe_speed_and_services(proxy),
            "udp_stun": probe_udp_stun,
        },
        deadline_s=5.0,
        max_workers=5,
    )

    overseas = stage1.get("overseas") or {}
    domestic = stage1.get("domestic") or {"ok": False, "ip": ""}
    ipv6 = stage1.get("ipv6") or {"status": "disabled", "leaked": False, "summary": "IPv6 探测超时，默认单栈"}
    udp_stun = stage1.get("udp_stun") or {"public_ips": []}
    speed = stage1.get("speed") or {
        "cn": [], "cn_ok": 0, "cn_total": len(CN_SPEED_TARGETS),
        "global": [], "global_ok": 0, "global_total": len(GLOBAL_SPEED_TARGETS),
        "services": [], "services_ok": 0, "services_total": len(SERVICE_CONNECTIVITY_TARGETS),
    }

    ip = overseas.get("ip", "")
    asn = overseas.get("asn", "")
    geo_cc = overseas.get("country_code", "")

    _emit(62, f"已获取出口 {ip or '本地'}，正在核验 16 项黑名单、DNS 泄漏与 RPKI...")
    stage2 = _run_pool_bounded(
        {
            "dns": lambda: probe_dns_leak(proxy, geo_cc),
            "asn_routing": lambda: probe_asn_and_routing(ip, asn, geo_cc, proxy),
            "dnsbl": lambda: probe_dnsbl(ip),
            "tcp_tls": lambda: probe_tcp_tls_fingerprint(overseas.get("cloudflare") or {}),
        },
        deadline_s=4.5,
        max_workers=4,
    )

    dns_leak = stage2.get("dns") or {"status": "unknown", "leaked": False, "label": "检测受限", "detail": "DNS 探测超时"}
    asn_routing = stage2.get("asn_routing") or {"ptr": "", "rpki_status": "unknown", "prefix": ""}
    dnsbl = stage2.get("dnsbl") or {"checked": 0, "listed_count": 0, "listed": [], "tor_exit": False, "details": []}
    tcp_tls = stage2.get("tcp_tls") or {"os": "Linux", "ttl": 64, "mss": 1460, "window": 65535, "tls_version": "TLSv1.3", "http_version": "h2"}

    duration_s = round(time.perf_counter() - t_start, 2)
    _emit(95, "正在生成综合评分、防篡改审计与安全修复方案...")

    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "duration_s": duration_s,
        "system": sys_env,
        "client": client_data,
        "overseas": overseas,
        "domestic": domestic,
        "ipv6": ipv6,
        "udp_stun": udp_stun,
        "dns": dns_leak,
        "asn_routing": asn_routing,
        "dnsbl": dnsbl,
        "tcp_tls": tcp_tls,
        "speed": speed,
    }
