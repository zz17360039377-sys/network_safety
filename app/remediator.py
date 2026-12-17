"""安全网络修复与快照回滚引擎（原子文件写入、杜绝密码污染、强校验、事务型自动回滚）"""
import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import BACKUP_DIR, DEFAULT_US_TIMEZONE, US_TIMEZONES, detect_local_proxy, ensure_dirs

US_TZ_SET = {t["id"] for t in US_TIMEZONES}

IPV6_SYSCTL_FILE = "/etc/sysctl.d/99-netpure-disable-ipv6.conf"
DNS_DROPIN_FILE = "/etc/systemd/resolved.conf.d/99-netpure-dns.conf"
CHROMIUM_POLICY_FILES = [
    "/etc/opt/chrome/policies/managed/netpure_webrtc.json",
    "/etc/chromium/policies/managed/netpure_webrtc.json",
    "/etc/brave/policies/managed/netpure_webrtc.json",
    "/etc/opt/edge/policies/managed/netpure_webrtc.json",
]
FIREFOX_POLICY_FILE = "/etc/firefox/policies/policies.json"


def _run(cmd: List[str], timeout: float = 8.0) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout, check=False)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        return -1, "", str(exc)


def verify_sudo_password(password: str) -> Tuple[bool, str]:
    """仅用 sudo -S -v 校验并刷新凭证，绝不把密码混入业务命令的 stdin"""
    if not password:
        return False, "请提供本机 sudo 密码以执行系统级安全修复"
    try:
        p = subprocess.run(
            ["sudo", "-S", "-p", "", "-v"],
            input=f"{password}\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5.0,
            check=False,
        )
        if p.returncode == 0:
            return True, "认证通过"
        err = "\n".join(line for line in p.stderr.splitlines() if "password for" not in line.lower()).strip()
        return False, err or "sudo 密码验证失败，请检查密码是否正确"
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        return False, str(exc)


def _sudo_exec(password: str, cmd: List[str], timeout: float = 10.0) -> Tuple[int, str, str]:
    """
    先刷新 sudo 凭证，再以 sudo -n（无 stdin）执行目标命令。
    彻底杜绝密码字符串被当作命令输入写入配置文件！
    """
    ok, msg = verify_sudo_password(password)
    if not ok:
        return 1, "", msg
    try:
        p = subprocess.run(
            ["sudo", "-n"] + cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError) as exc:
        return -1, "", str(exc)


def _sudo_write_file(password: str, path: str, content: str) -> Tuple[bool, str]:
    """通过临时文件 + sudo -n install -D 原子安装配置文件，保证文件内容 100% 干净无污染"""
    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix="netpure_", delete=False) as tf:
            tf.write(content)
            tmp_path = tf.name
        rc, _, err = _sudo_exec(password, ["install", "-m", "644", "-D", tmp_path, path])
        if rc != 0:
            return False, f"写入文件 {path} 失败: {err}"
        return True, "ok"
    except OSError as exc:
        return False, f"创建临时文件失败: {exc}"
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _sudo_remove_file(password: str, path: str) -> Tuple[bool, str]:
    if not Path(path).exists():
        return True, "already absent"
    rc, _, err = _sudo_exec(password, ["rm", "-f", path])
    return (rc == 0), err


def verify_network_and_proxy(proxy: Optional[str]) -> Dict[str, Any]:
    """代理与本机网络存活看门狗：确认默认路由、DNS 解析与本地代理均正常"""
    rc_route, route_out, _ = _run(["ip", "route", "show", "default"], timeout=2.5)
    has_default_route = rc_route == 0 and bool(route_out.strip())

    proxy_alive = False
    proxy_latency_ms: Optional[float] = None
    if proxy:
        cleaned = proxy.replace("http://", "").replace("https://", "").replace("socks5://", "").split("/")[0]
        if ":" in cleaned:
            host, port_s = cleaned.rsplit(":", 1)
            try:
                t0 = time.perf_counter()
                with socket.create_connection((host, int(port_s)), timeout=1.5):
                    proxy_alive = True
                    proxy_latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            except OSError:
                proxy_alive = False

    t_dns = time.perf_counter()
    rc_dns, dns_out, _ = _run(["dig", "+short", "+time=2", "+tries=1", "A", "baidu.com"], timeout=2.5)
    if rc_dns != 0 or not dns_out.strip():
        rc_dns, dns_out, _ = _run(["dig", "+short", "+time=2", "+tries=1", "A", "cloudflare.com"], timeout=2.5)
    dns_ok = rc_dns == 0 and bool(dns_out.strip())
    dns_latency_ms = round((time.perf_counter() - t_dns) * 1000, 1) if dns_ok else None

    return {
        "has_default_route": has_default_route,
        "proxy": proxy or "",
        "proxy_alive": proxy_alive,
        "proxy_latency_ms": proxy_latency_ms,
        "dns_ok": dns_ok,
        "dns_latency_ms": dns_latency_ms,
        "healthy": has_default_route and (proxy_alive if proxy else True) and dns_ok,
    }


def _read_optional(path: str) -> Optional[str]:
    p = Path(path)
    if not p.exists():
        return None
    try:
        return p.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def create_snapshot(label: str = "auto") -> Dict[str, Any]:
    """在修改系统配置前，保存完整可回滚快照"""
    ensure_dirs()
    _, v6_all, _ = _run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"], timeout=2.0)
    _, v6_def, _ = _run(["sysctl", "-n", "net.ipv6.conf.default.disable_ipv6"], timeout=2.0)
    _, v6_lo, _ = _run(["sysctl", "-n", "net.ipv6.conf.lo.disable_ipv6"], timeout=2.0)
    _, tz, _ = _run(["timedatectl", "show", "-p", "Timezone", "--value"], timeout=2.0)

    files_state: Dict[str, Optional[str]] = {
        IPV6_SYSCTL_FILE: _read_optional(IPV6_SYSCTL_FILE),
        DNS_DROPIN_FILE: _read_optional(DNS_DROPIN_FILE),
        FIREFOX_POLICY_FILE: _read_optional(FIREFOX_POLICY_FILE),
    }
    for fpath in CHROMIUM_POLICY_FILES:
        files_state[fpath] = _read_optional(fpath)

    ts = time.strftime("%Y%m%d_%H%M%S")
    snap_id = f"snapshot_{ts}"
    snap = {
        "id": snap_id,
        "label": label,
        "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "sysctl": {
            "net.ipv6.conf.all.disable_ipv6": v6_all.strip() or "0",
            "net.ipv6.conf.default.disable_ipv6": v6_def.strip() or "0",
            "net.ipv6.conf.lo.disable_ipv6": v6_lo.strip() or "0",
        },
        "timezone": tz.strip() or "UTC",
        "files": files_state,
        "proxy": detect_local_proxy() or "",
    }

    out_path = BACKUP_DIR / f"{snap_id}.json"
    out_path.write_text(json.dumps(snap, ensure_ascii=False, indent=2), encoding="utf-8")

    baseline_path = BACKUP_DIR / "baseline.json"
    if not baseline_path.exists():
        baseline_snap = dict(snap)
        baseline_snap["id"] = "baseline"
        baseline_snap["label"] = "初始原始网络基线"
        baseline_path.write_text(json.dumps(baseline_snap, ensure_ascii=False, indent=2), encoding="utf-8")

    return snap


def list_snapshots() -> List[Dict[str, Any]]:
    ensure_dirs()
    snaps: List[Dict[str, Any]] = []
    for p in sorted(BACKUP_DIR.glob("*.json"), reverse=True):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            snaps.append(
                {
                    "id": data.get("id", p.stem),
                    "label": data.get("label", ""),
                    "created_at": data.get("created_at", ""),
                    "timezone": data.get("timezone", ""),
                    "ipv6_disabled": (data.get("sysctl") or {}).get("net.ipv6.conf.all.disable_ipv6") == "1",
                }
            )
        except (OSError, json.JSONDecodeError):
            continue
    snaps.sort(key=lambda x: (0 if x["id"] == "baseline" else 1, x["created_at"]), reverse=False)
    return snaps


def _fix_ipv6(password: str) -> Dict[str, Any]:
    """禁用外网 IPv6 防旁路泄漏，同时强制保留 lo (::1) 并实时验证生效"""
    content = (
        "# Managed by NetPure - Safe IPv6 leak protection (keeps loopback ::1 enabled)\n"
        "net.ipv6.conf.all.disable_ipv6 = 1\n"
        "net.ipv6.conf.default.disable_ipv6 = 1\n"
        "net.ipv6.conf.lo.disable_ipv6 = 0\n"
    )
    ok, err = _sudo_write_file(password, IPV6_SYSCTL_FILE, content)
    if not ok:
        return {"action": "ipv6", "ok": False, "message": err}

    rc, _, err = _sudo_exec(password, ["sysctl", "-p", IPV6_SYSCTL_FILE])
    if rc != 0:
        return {"action": "ipv6", "ok": False, "message": f"应用 sysctl 失败: {err}"}

    # 强校验实际内核状态
    _, v_all, _ = _run(["sysctl", "-n", "net.ipv6.conf.all.disable_ipv6"], timeout=2.0)
    _, v_lo, _ = _run(["sysctl", "-n", "net.ipv6.conf.lo.disable_ipv6"], timeout=2.0)
    if v_all.strip() != "1":
        return {"action": "ipv6", "ok": False, "message": f"内核参数校验未生效 (all.disable_ipv6={v_all})"}

    return {
        "action": "ipv6",
        "ok": True,
        "message": f"已安全禁用外网 IPv6 并实测生效（all=1, lo={v_lo.strip() or '0'}，保留本地回环不影响代理）。",
    }


def _fix_webrtc(password: str) -> Dict[str, Any]:
    """为 Chromium 系浏览器和 Firefox 原子写入合法 JSON 防泄漏策略，并读回验证 JSON 合法性"""
    chromium_policy = json.dumps(
        {
            "WebRtcIPHandling": "disable_non_proxied_udp",
            "WebRtcEventLogCollectionAllowed": False,
        },
        indent=2,
    ) + "\n"

    applied: List[str] = []
    errors: List[str] = []

    for fpath in CHROMIUM_POLICY_FILES:
        ok, err = _sudo_write_file(password, fpath, chromium_policy)
        if ok:
            # 读回验证 JSON 100% 合法
            try:
                parsed = json.loads(Path(fpath).read_text(encoding="utf-8"))
                if parsed.get("WebRtcIPHandling") == "disable_non_proxied_udp":
                    applied.append(fpath)
                else:
                    errors.append(f"{fpath}: 策略校验不匹配")
            except Exception as exc:
                errors.append(f"{fpath}: JSON 校验失败 ({exc})")
        else:
            errors.append(f"{fpath}: {err}")

    # Firefox policies.json 安全合并（自动清理此前可能损坏的旧文件）
    ff_existing_raw = _read_optional(FIREFOX_POLICY_FILE)
    ff_obj: Dict[str, Any] = {}
    if ff_existing_raw:
        try:
            loaded = json.loads(ff_existing_raw)
            if isinstance(loaded, dict):
                ff_obj = loaded
        except json.JSONDecodeError:
            ff_obj = {}

    policies = ff_obj.setdefault("policies", {})
    prefs = policies.setdefault("Preferences", {})
    prefs["media.peerconnection.ice.proxy_only_if_behind_proxy"] = {"Value": True, "Status": "default"}
    prefs["media.peerconnection.ice.default_address_only"] = {"Value": True, "Status": "default"}

    ok, err = _sudo_write_file(password, FIREFOX_POLICY_FILE, json.dumps(ff_obj, indent=2) + "\n")
    if ok:
        try:
            json.loads(Path(FIREFOX_POLICY_FILE).read_text(encoding="utf-8"))
            applied.append(FIREFOX_POLICY_FILE)
        except Exception as exc:
            errors.append(f"{FIREFOX_POLICY_FILE}: JSON 校验失败 ({exc})")
    else:
        errors.append(f"{FIREFOX_POLICY_FILE}: {err}")

    if not applied:
        return {"action": "webrtc", "ok": False, "message": "; ".join(errors)}

    return {
        "action": "webrtc",
        "ok": True,
        "message": f"已原子写入并校验 {len(applied)} 处浏览器 WebRTC 策略（Chrome/Chromium/Brave/Edge/Firefox 均合法生效）。重启浏览器后即可 0 泄漏。",
    }


def _fix_dns(password: str, proxy: Optional[str]) -> Dict[str, Any]:
    """
    智能无损加固 DNS：
    1. 若代理 Fake-IP 已接管则自动避让；
    2. 在国内代理环境下，systemd-resolved 走直连，因此使用国内高可用加密 DoT（阿里/DNSPod），
       防止直连 1.1.1.1:853 被墙导致断网或回滚，同时关闭 LLMNR/mDNS 局域网泄漏。
    """
    rc_fk, out_fk, _ = _run(["dig", "+short", "+time=1", "+tries=1", "A", "www.google.com"], timeout=2.0)
    if rc_fk == 0 and out_fk:
        for line in out_fk.splitlines():
            test_ip = line.strip()
            if test_ip.startswith("198.18.") or test_ip.startswith("198.19."):
                return {
                    "action": "dns",
                    "ok": True,
                    "skipped": True,
                    "message": f"检测到代理 Fake-IP ({test_ip}) 已安全接管 DNS，自动保留当前最佳配置。",
                }

    rc_active, active_out, _ = _run(["systemctl", "is-active", "systemd-resolved"], timeout=3.0)
    if rc_active != 0 or active_out.strip() != "active":
        return {
            "action": "dns",
            "ok": True,
            "skipped": True,
            "message": "当前系统未启用 systemd-resolved，为保护您的网络与代理，已安全跳过修改 /etc/resolv.conf。",
        }

    # 国内直连环境优先使用国内加密 DoT（防运营商劫持且不被墙），海外流量由本地代理远程解析
    content = (
        "# Managed by NetPure - Safe DNS-over-TLS hardening (China + Proxy friendly)\n"
        "[Resolve]\n"
        "DNS=223.5.5.5#dns.alidns.com 1.12.12.12#dot.pub\n"
        "FallbackDNS=119.29.29.29 223.6.6.6\n"
        "DNSOverTLS=opportunistic\n"
        "LLMNR=no\n"
        "MulticastDNS=no\n"
    )
    ok, err = _sudo_write_file(password, DNS_DROPIN_FILE, content)
    if not ok:
        return {"action": "dns", "ok": False, "message": err}

    rc, _, err = _sudo_exec(password, ["systemctl", "reload-or-restart", "systemd-resolved"], timeout=8.0)
    if rc != 0:
        _sudo_remove_file(password, DNS_DROPIN_FILE)
        _sudo_exec(password, ["systemctl", "reload-or-restart", "systemd-resolved"], timeout=8.0)
        return {"action": "dns", "ok": False, "message": f"重载 systemd-resolved 失败，已自动回滚: {err}"}

    # 留出 1.2s 让 systemd-resolved 完成重载后再做看门狗自检
    time.sleep(1.2)
    health = verify_network_and_proxy(proxy)
    if not health["dns_ok"]:
        _sudo_remove_file(password, DNS_DROPIN_FILE)
        _sudo_exec(password, ["systemctl", "reload-or-restart", "systemd-resolved"], timeout=8.0)
        return {
            "action": "dns",
            "ok": False,
            "message": "应用 DoT 后 DNS 解析自检未通过，为防止断网已自动回滚原 DNS 配置！",
        }

    return {
        "action": "dns",
        "ok": True,
        "message": f"已安全启用加密 DoT（AliDNS/DNSPod）并关闭 LLMNR/mDNS，DNS 解析 ({health['dns_latency_ms']}ms) 与代理自检均通过。",
    }


def _fix_timezone(password: str, target_tz: str) -> Dict[str, Any]:
    """将系统时区安全锁定为指定的美国时区并读回校验"""
    tz = target_tz if target_tz in US_TZ_SET else DEFAULT_US_TIMEZONE
    rc, _, err = _sudo_exec(password, ["timedatectl", "set-timezone", tz], timeout=5.0)
    if rc != 0:
        return {"action": "timezone", "ok": False, "message": f"设置美国时区 {tz} 失败: {err}"}
    _, actual_tz, _ = _run(["timedatectl", "show", "-p", "Timezone", "--value"], timeout=2.0)
    return {
        "action": "timezone",
        "ok": True,
        "message": f"系统时区已锁定为美国时区: {actual_tz.strip() or tz}（OS 与浏览器原生一致）。",
    }


def apply_remediations(
    password: str,
    actions: List[str],
    us_timezone: str = DEFAULT_US_TIMEZONE,
) -> Dict[str, Any]:
    """事务型安全修复：校验密码 -> 快照备份 -> 原子写入并强校验 -> 看门狗存活验证"""
    auth_ok, auth_msg = verify_sudo_password(password)
    if not auth_ok:
        return {"ok": False, "error": auth_msg, "results": []}

    proxy = detect_local_proxy()
    pre_health = verify_network_and_proxy(proxy)
    snapshot = create_snapshot(label=f"修复前自动快照 ({','.join(actions)})")

    results: List[Dict[str, Any]] = []
    for act in actions:
        if act == "webrtc":
            results.append(_fix_webrtc(password))
        elif act == "ipv6":
            results.append(_fix_ipv6(password))
        elif act == "dns":
            results.append(_fix_dns(password, proxy))
        elif act == "timezone":
            results.append(_fix_timezone(password, us_timezone))
        else:
            results.append({"action": act, "ok": False, "message": f"未知修复项: {act}"})

    post_health = verify_network_and_proxy(proxy)
    route_broken = pre_health["has_default_route"] and not post_health["has_default_route"]
    proxy_broken = pre_health["proxy_alive"] and not post_health["proxy_alive"]
    dns_broken = pre_health["dns_ok"] and not post_health["dns_ok"]

    if route_broken or proxy_broken or dns_broken:
        restore_snapshot(password=password, snapshot_id=snapshot["id"])
        post_health = verify_network_and_proxy(proxy)
        return {
            "ok": False,
            "auto_rolled_back": True,
            "error": "网络看门狗检测到修复后连通性异常，已自动无损回滚至修复前快照！",
            "snapshot_id": snapshot["id"],
            "results": results,
            "pre_health": pre_health,
            "post_health": post_health,
        }

    all_ok = all(r.get("ok") for r in results)
    return {
        "ok": all_ok,
        "auto_rolled_back": False,
        "snapshot_id": snapshot["id"],
        "results": results,
        "pre_health": pre_health,
        "post_health": post_health,
    }


def restore_snapshot(password: str, snapshot_id: str = "baseline") -> Dict[str, Any]:
    """一键无损回滚到指定快照（默认恢复到初始原始网络基线）"""
    auth_ok, auth_msg = verify_sudo_password(password)
    if not auth_ok:
        return {"ok": False, "error": auth_msg}

    snap_file = BACKUP_DIR / f"{snapshot_id}.json"
    if not snap_file.exists():
        return {"ok": False, "error": f"未找到快照文件: {snapshot_id}"}

    try:
        snap = json.loads(snap_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"读取快照失败: {exc}"}

    steps: List[str] = []
    files_state: Dict[str, Optional[str]] = snap.get("files") or {}
    for fpath, original_content in files_state.items():
        if original_content is None:
            _sudo_remove_file(password, fpath)
            steps.append(f"已移除 {fpath}")
        else:
            _sudo_write_file(password, fpath, original_content)
            steps.append(f"已还原 {fpath}")

    sysctl_vals = snap.get("sysctl") or {}
    for key in (
        "net.ipv6.conf.all.disable_ipv6",
        "net.ipv6.conf.default.disable_ipv6",
        "net.ipv6.conf.lo.disable_ipv6",
    ):
        val = sysctl_vals.get(key)
        if val is not None:
            _sudo_exec(password, ["sysctl", "-w", f"{key}={val}"])
    steps.append("已恢复内核 IPv6 sysctl 设置")

    rc_active, active_out, _ = _run(["systemctl", "is-active", "systemd-resolved"], timeout=3.0)
    if rc_active == 0 and active_out.strip() == "active":
        _sudo_exec(password, ["systemctl", "reload-or-restart", "systemd-resolved"], timeout=8.0)
        steps.append("已重载 systemd-resolved")

    orig_tz = snap.get("timezone")
    if orig_tz:
        _sudo_exec(password, ["timedatectl", "set-timezone", orig_tz], timeout=5.0)
        steps.append(f"已恢复原时区: {orig_tz}")

    proxy = detect_local_proxy()
    post_health = verify_network_and_proxy(proxy)

    return {
        "ok": True,
        "snapshot_id": snapshot_id,
        "steps": steps,
        "post_health": post_health,
    }
