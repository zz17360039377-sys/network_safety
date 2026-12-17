"""综合评分、防篡改真实度审计、6大适用场景评估与详细指标生成引擎"""
import ipaddress
from typing import Any, Dict, List

from .config import DEFAULT_US_TIMEZONE, US_TIMEZONES

US_TZ_IDS = {t["id"] for t in US_TIMEZONES}


def _clamp(val: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, val))


def _grade(score: float) -> str:
    if score >= 90:
        return "S 级"
    if score >= 80:
        return "A 级"
    if score >= 70:
        return "B 级"
    if score >= 60:
        return "C 级"
    if score >= 45:
        return "D 级"
    return "F 级"


def _scenario_badge(score: float) -> str:
    if score >= 85:
        return "推荐"
    if score >= 70:
        return "可以"
    if score >= 50:
        return "看情况"
    return "不建议"


def _is_public_ip(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
        return not (obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_reserved or obj.is_multicast)
    except ValueError:
        return False


def _evaluate_anti_tamper(
    client: Dict[str, Any],
    sys_env: Dict[str, Any],
    tcp_tls: Dict[str, Any],
    webrtc_info: Dict[str, Any],
) -> Dict[str, Any]:
    """
    防篡改真实度审计：检测是否因劣质伪装插件或矛盾配置导致被风控识别为“高度篡改”。
    原则：所有修复必须保持系统级、原生级一致，绝不伪造互相矛盾的浏览器指纹。
    """
    tamper = client.get("anti_tamper") or {}
    checks: List[Dict[str, Any]] = []
    score = 100.0

    # 1. WebDriver / 自动化特征
    webdriver_flag = bool(tamper.get("webdriver", False))
    if webdriver_flag:
        score -= 30
        checks.append({
            "name": "自动化控制特征 (webdriver)",
            "status": "bad",
            "value": "已暴露",
            "detail": "检测到 navigator.webdriver=true，极易被 Cloudflare / 社媒判定为自动化脚本",
        })
    else:
        checks.append({
            "name": "自动化控制特征 (webdriver)",
            "status": "good",
            "value": "自然原生",
            "detail": "未检出 WebDriver 自动化接管标记",
        })

    # 2. 时区四位一体自洽（Date offset vs Intl timezone vs OS timezone）
    tz_offset_consistent = tamper.get("tz_offset_consistent", True)
    browser_tz = client.get("timezone") or ""
    sys_tz = sys_env.get("system_timezone") or ""
    tz_sys_match = (not browser_tz) or (not sys_tz) or (browser_tz == sys_tz)
    if not tz_offset_consistent:
        score -= 22
        checks.append({
            "name": "时区 API 自洽性 (Date vs Intl)",
            "status": "bad",
            "value": "检测到篡改",
            "detail": "浏览器 Date 偏移与 Intl 时区矛盾，疑似安装了改时区扩展！建议卸载扩展改用本工具系统级美国时区同步",
        })
    elif not tz_sys_match:
        score -= 12
        checks.append({
            "name": "系统与浏览器时区一致",
            "status": "warn",
            "value": "存在偏差",
            "detail": f"系统时区 ({sys_tz}) 与浏览器时区 ({browser_tz}) 不一致，重启浏览器或同步系统时区即可消除",
        })
    else:
        checks.append({
            "name": "时区 API 与系统自洽性",
            "status": "good",
            "value": "原生一致",
            "detail": f"系统、Date 与 Intl 时区完全一致 ({browser_tz or sys_tz})，无插件伪造痕迹",
        })

    # 3. OS 与 UA / Platform / TCP 协议栈一致性
    ua = (client.get("user_agent") or "").lower()
    plat = (client.get("platform") or "").lower()
    kernel_os = (tcp_tls.get("os") or "Linux").lower()
    ua_os_conflict = False
    if "linux" in kernel_os:
        if ("windows" in ua or "win32" in plat or "macintosh" in ua or "macintel" in plat):
            ua_os_conflict = True
    if ua_os_conflict:
        score -= 24
        checks.append({
            "name": "OS / TCP / UA 协议栈一致",
            "status": "bad",
            "value": "严重矛盾",
            "detail": "检测到 UA/Platform 伪装为 Windows/macOS，但底层 TCP TTL/内核为 Linux，极易被判定为高度篡改！建议关闭 UA 伪装插件",
        })
    else:
        checks.append({
            "name": "OS / TCP / UA 协议栈一致",
            "status": "good",
            "value": "完全一致",
            "detail": f"内核 TCP ({tcp_tls.get('os', 'Linux')}) 与浏览器 UA/Platform 自然匹配，无伪装矛盾",
        })

    # 4. WebRTC API 原生自然度（不能暴力删除 RTCPeerConnection）
    webrtc_supported = webrtc_info.get("supported", True)
    webrtc_native = tamper.get("webrtc_native", True)
    if not webrtc_supported:
        score -= 10
        checks.append({
            "name": "WebRTC API 自然度",
            "status": "warn",
            "value": "被完全禁用",
            "detail": "RTCPeerConnection 不可用（可能被扩展暴力屏蔽），建议改用本工具官方 disable_non_proxied_udp 策略更自然",
        })
    elif not webrtc_native:
        score -= 14
        checks.append({
            "name": "WebRTC API 自然度",
            "status": "warn",
            "value": "疑似被 Hook",
            "detail": "检测到 RTCPeerConnection 原型链非原生代码，可能被浏览器防泄漏扩展劫持",
        })
    else:
        checks.append({
            "name": "WebRTC API 自然度",
            "status": "good",
            "value": "原生可用",
            "detail": "保留原生 WebRTC 接口（配合系统策略仅阻断非代理 UDP），无篡改特征",
        })

    # 5. Canvas / WebGL / Audio 原型链完整性（检测劣质防指纹噪声插件）
    hooked_apis = tamper.get("hooked_apis") or []
    if hooked_apis:
        score -= min(25, len(hooked_apis) * 9)
        checks.append({
            "name": "浏览器原生 API 原型完整性",
            "status": "bad",
            "value": f"发现 {len(hooked_apis)} 处 Hook",
            "detail": f"检测到 {', '.join(hooked_apis)} 非 [native code]，疑似指纹噪声插件篡改，风控系统会标为“高度篡改”",
        })
    else:
        checks.append({
            "name": "浏览器原生 API 原型完整性",
            "status": "good",
            "value": "无注入 Hook",
            "detail": "Canvas / WebGL / Audio / Navigator 原型链均为浏览器原生实现",
        })

    # 6. 语言列表自洽性
    lang = client.get("language") or ""
    langs = client.get("languages") or []
    lang_consistent = (not lang) or (not langs) or (langs[0].lower() == lang.lower())
    if not lang_consistent:
        score -= 10
        checks.append({
            "name": "语言属性自洽性",
            "status": "warn",
            "value": "列表冲突",
            "detail": f"navigator.language ({lang}) 与 languages[0] ({langs[0] if langs else ''}) 不一致",
        })
    else:
        checks.append({
            "name": "语言属性自洽性",
            "status": "good",
            "value": "自洽正常",
            "detail": f"首选语言 {lang or '默认'} 与语言列表顺序完全一致",
        })

    # 7. 窗口与屏幕几何合理性
    geom_ok = tamper.get("geometry_ok", True)
    if not geom_ok:
        score -= 12
        checks.append({
            "name": "窗口与屏幕几何合理性",
            "status": "warn",
            "value": "异常",
            "detail": "检测到窗口尺寸或设备像素比异常（常见于虚拟/篡改环境）",
        })
    else:
        checks.append({
            "name": "窗口与屏幕几何合理性",
            "status": "good",
            "value": "正常桌面特征",
            "detail": f"分辨率 {tamper.get('screen', '正常')} · DPR {tamper.get('dpr', 1)} · 硬件并发 {tamper.get('cores', '—')} 核",
        })

    # 8. TCP 默认协议栈自然度（未强行魔改 TTL）
    ttl = tcp_tls.get("ttl", 64)
    ttl_natural = ttl in (64, 128)
    if not ttl_natural:
        score -= 8
        checks.append({
            "name": "TCP 协议栈自然度",
            "status": "warn",
            "value": f"非标 TTL ({ttl})",
            "detail": "本机默认 TTL 非标准 64/128，不建议手动魔改内核 TTL 参数",
        })
    else:
        checks.append({
            "name": "TCP 协议栈自然度",
            "status": "good",
            "value": f"标准 (TTL {ttl})",
            "detail": "内核 TCP 参数保持原生默认，无篡改特征",
        })

    final_score = round(_clamp(score, 10, 100))
    if final_score >= 88:
        level = "good"
        label = "自然真实 · 极低篡改风险"
    elif final_score >= 68:
        level = "warn"
        label = "轻微偏移 · 建议微调"
    else:
        level = "bad"
        label = "高篡改风险 · 请关闭伪装插件"

    return {
        "score": final_score,
        "level": level,
        "label": label,
        "checks": checks,
    }


def build_report(raw: Dict[str, Any]) -> Dict[str, Any]:
    overseas = raw.get("overseas") or {}
    domestic = raw.get("domestic") or {}
    ipv6 = raw.get("ipv6") or {}
    dns = raw.get("dns") or {}
    asn_routing = raw.get("asn_routing") or {}
    dnsbl = raw.get("dnsbl") or {}
    tcp_tls = raw.get("tcp_tls") or {}
    speed = raw.get("speed") or {}
    sys_env = raw.get("system") or {}
    client = raw.get("client") or {}

    exit_ip = overseas.get("ip", "")
    domestic_ip = domestic.get("ip", "")
    overseas_cc = (overseas.get("country_code") or "").upper()
    overseas_tz = overseas.get("timezone") or ""
    network_type = overseas.get("network_type") or "未知"
    dc_conf = overseas.get("dc_confidence", 50)
    cf = overseas.get("cloudflare") or {}

    # === 1. 解析 WebRTC 泄漏（兼容浏览器 RTCPeerConnection 与 Qt 桌面原生 UDP STUN 双模式） ===
    webrtc_info = client.get("webrtc") or {}
    udp_stun_ips = [ip for ip in ((raw.get("udp_stun") or {}).get("public_ips") or []) if _is_public_ip(ip)]
    valid_policies = sys_env.get("webrtc_policies_applied") or []
    corrupted_policies = sys_env.get("webrtc_policies_corrupted") or []

    if webrtc_info:
        webrtc_public_ips = [ip for ip in (webrtc_info.get("public_ips") or []) if _is_public_ip(ip)]
        webrtc_leaked_ips = [ip for ip in webrtc_public_ips if ip != exit_ip]
        webrtc_mdns = webrtc_info.get("mdns") or []
        webrtc_supported = webrtc_info.get("supported", True)
        webrtc_leaked = bool(webrtc_leaked_ips)
    else:
        # Qt 桌面模式：检查原生 UDP STUN 是否暴露非出口公网 IP，若浏览器策略已合法加固则视为已阻断
        stun_exposed = [ip for ip in udp_stun_ips if ip != exit_ip]
        webrtc_mdns = []
        webrtc_supported = True
        if valid_policies and not corrupted_policies:
            webrtc_leaked_ips = []
            webrtc_leaked = False
        else:
            webrtc_leaked_ips = stun_exposed
            webrtc_leaked = bool(stun_exposed) or bool(corrupted_policies)

    # === 2. 防篡改真实度审计 ===
    anti_tamper = _evaluate_anti_tamper(client, sys_env, tcp_tls, webrtc_info)

    # === 3. 解析时区与语言匹配（固定美国时区规则） ===
    browser_tz = client.get("timezone") or sys_env.get("system_timezone") or ""
    sys_tz = sys_env.get("system_timezone") or ""
    tz_is_us = browser_tz in US_TZ_IDS and sys_tz in US_TZ_IDS
    tz_matches_ip = bool(overseas_tz and browser_tz == overseas_tz)
    tz_ok = tz_is_us and (tz_matches_ip or overseas_cc != "US")

    browser_lang = client.get("language") or sys_env.get("system_lang") or ""
    lang_ok = True
    if overseas_cc == "US":
        lang_ok = browser_lang.lower().startswith("en")
    elif overseas_cc == "JP":
        lang_ok = browser_lang.lower().startswith(("ja", "en"))

    # === 4. 计算加扣分项与总分 ===
    base_score = 88.0
    deductions: List[Dict[str, Any]] = []
    bonuses: List[Dict[str, Any]] = []

    def add_deduction(label: str, delta: float, reason: str) -> None:
        deductions.append({"label": label, "delta": -abs(round(delta, 1)), "reason": reason})

    def add_bonus(label: str, delta: float, reason: str) -> None:
        bonuses.append({"label": label, "delta": abs(round(delta, 1)), "reason": reason})

    if webrtc_leaked:
        add_deduction("WebRTC 暴露公网地址", 20.0, f"STUN 暴露非出口公网 IP: {', '.join(webrtc_leaked_ips)}")
    else:
        add_bonus("WebRTC 无泄漏", 3.0, "未通过 STUN 暴露真实公网地址")

    if ipv6.get("leaked"):
        add_deduction("IPv6 旁路泄漏", 15.0, ipv6.get("summary", "存在 IPv6 直连旁路"))
    elif ipv6.get("status") == "local_only":
        add_deduction("网卡残留全局 IPv6", 3.0, "建议禁用外网网卡 IPv6 防止潜在旁路")
    else:
        add_bonus("IPv6 安全隔离", 2.0, "仅 IPv4 单栈或完全经代理出口")

    if dns.get("leaked"):
        add_deduction("DNS 解析泄漏", 15.0, dns.get("detail", "国外流量使用国内递归 DNS"))
    elif dns.get("dot_enabled"):
        add_bonus("DNS 加密加固", 2.0, "已启用 DNS-over-TLS 安全解析")
    else:
        add_bonus("DNS 无泄漏", 1.5, dns.get("detail", "递归解析器归属正常"))

    # 防篡改真实度纳入总分
    if anti_tamper["score"] < 70:
        add_deduction("环境高度篡改特征", 12.0, f"真实度仅 {anti_tamper['score']} 分，存在指纹/协议栈矛盾")
    elif anti_tamper["score"] >= 90:
        add_bonus("环境自然无篡改", 2.5, f"防篡改真实度 {anti_tamper['score']} 分，无插件伪造矛盾")

    if network_type == "机房":
        penalty = 8.6 if dc_conf >= 75 else 6.0
        add_deduction("机房 IP", penalty, f"商业数据中心网络（机房倾向 {dc_conf}%）")
    elif network_type == "商业宽带":
        add_deduction("商业宽带 IP", 3.5, "非纯家宽住宅网段")
    elif network_type in ("住宅宽带", "移动宽带"):
        add_bonus("优质家宽/移动网络", 5.0, f"识别为 {network_type}")

    if overseas.get("is_proxy"):
        add_deduction("代理 / VPN 标记", 12.0, "IP 情报库标记为公开代理或 VPN 出口")
    else:
        add_bonus("代理 / VPN 未标记", 2.0, "未检测到公开代理、VPN 或匿名通道标记")

    listed_cnt = dnsbl.get("listed_count", 0)
    if listed_cnt > 0:
        add_deduction("黑名单收录", min(20.0, listed_cnt * 6.5), f"命中 {listed_cnt} 项公开黑名单: {', '.join(dnsbl.get('listed', []))}")
    else:
        add_bonus("DNSBL 黑名单干净", 3.0, f"已核验 {dnsbl.get('checked', 16)} 项公开黑名单均未收录")

    if dnsbl.get("tor_exit"):
        add_deduction("Tor 出口节点", 15.0, "属于洋葱路由匿名出口节点")

    is_native = asn_routing.get("is_native_ip")
    if is_native is False:
        add_deduction("广播 IP (非原生)", 4.0, f"RDAP 注册地 ({asn_routing.get('asn_country')}) 与实际定位 ({overseas_cc}) 不一致")
    elif is_native is True:
        add_bonus("原生 IP", 1.5, "RDAP 注册归属地与实际使用地一致")

    rpki_status = asn_routing.get("rpki_status", "unknown")
    if rpki_status == "valid":
        add_bonus("RPKI 路由签名有效", 0.5, "BGP 路由起源验证有效")
    elif rpki_status == "invalid":
        add_deduction("RPKI 路由签名无效", 5.0, "BGP 路由起源验证异常")

    has_ptr = bool(asn_routing.get("ptr") or overseas.get("reverse"))
    if not has_ptr:
        add_deduction("缺少 PTR 反向解析", 1.5, "未配置规范主机反向解析")

    if not tz_is_us:
        add_deduction("时区非美国时区", 6.0, f"当前时区 {browser_tz}（系统 {sys_tz}），未锁定美国时区")
    elif overseas_cc == "US" and not tz_matches_ip:
        add_deduction("美国时区与节点偏差", 2.5, f"本机 {browser_tz} 与出口 {overseas_tz} 存在跨区偏移")
    else:
        add_bonus("时区完全匹配", 1.5, f"时区锁定 {browser_tz} 与出口一致")

    if not lang_ok:
        add_deduction("浏览器语言偏移", 2.0, f"首选语言 {browser_lang} 与出口地区 {overseas_cc} 存在差异")

    cn_ok = speed.get("cn_ok", 0)
    cn_total = speed.get("cn_total", 4)
    gl_ok = speed.get("global_ok", 0)
    gl_total = speed.get("global_total", 4)
    if gl_ok < gl_total or cn_ok < cn_total:
        add_deduction("部分站点访问受限", 2.0, f"国内 {cn_ok}/{cn_total}，国外 {gl_ok}/{gl_total}")

    fraud_score = 0
    if network_type == "机房":
        fraud_score += 18
    elif network_type == "商业宽带":
        fraud_score += 8
    if overseas.get("is_proxy"):
        fraud_score += 35
    if listed_cnt > 0:
        fraud_score += min(40, listed_cnt * 15)
    if dnsbl.get("tor_exit"):
        fraud_score += 45
    if is_native is False:
        fraud_score += 10
    fraud_score = min(100, fraud_score)
    if fraud_score >= 15:
        add_deduction("欺诈 / 风险分偏移", round(fraud_score * 0.2, 1), f"综合风险估算 {fraud_score} / 100")

    total_delta = sum(d["delta"] for d in deductions) + sum(b["delta"] for b in bonuses)
    overall_score = round(_clamp(base_score + total_delta, 5, 100))
    grade = _grade(overall_score)

    if overall_score >= 85:
        verdict_title = "网络环境纯净且自然真实"
        verdict_desc = "未检测到明显泄漏、黑名单或高度篡改特征，可放心用于 AI 服务、开发、流媒体及日常账号操作。"
    elif overall_score >= 70:
        verdict_title = "网络整体良好，存在轻微优化项"
        verdict_desc = "核心出口稳定无严重泄漏，但机房属性或细节环境仍有小幅优化空间。"
    elif overall_score >= 55:
        verdict_title = "存在泄漏或机房风控特征，建议安全修复"
        verdict_desc = "检测到 WebRTC/IPv6/DNS 泄漏或机房风险特征，用于账号注册、支付或社媒时较易触发验证与风控拦截。"
    else:
        verdict_title = "高风险网络环境，强烈建议立即修复"
        verdict_desc = "存在严重隐私泄漏、高度篡改特征或黑名单标记，请立即使用下方一键安全修复消除本机泄漏。"

    # === 5. 6 大适用场景评估 ===
    def _build_scenario(name: str, score: float, issues: List[str], ok_msg: str) -> Dict[str, Any]:
        s = round(_clamp(score, 10, 99))
        badge = _scenario_badge(s)
        if issues:
            reason = f"检测到{'、'.join(issues)}，{'该场景触发风控或限制的概率较高。' if s < 50 else '部分场景可能触发额外风控核验或地区限制。' if s < 70 else '但综合影响较小，该场景风险整体仍较低。'}"
        else:
            reason = ok_msg
        return {"name": name, "score": s, "badge": badge, "reason": reason}

    tamper_risk = anti_tamper["score"] < 75

    st_issues, st_score = [], 92.0
    if network_type == "机房": st_score -= 22; st_issues.append("机房 IP")
    if is_native is False: st_score -= 14; st_issues.append("广播 IP")
    if dns.get("leaked"): st_score -= 18; st_issues.append("DNS 泄漏")
    if ipv6.get("leaked"): st_score -= 12; st_issues.append("IPv6 泄漏")

    ai_issues, ai_score = [], 94.0
    if webrtc_leaked: ai_score -= 22; ai_issues.append("WebRTC 暴露")
    if dns.get("leaked"): ai_score -= 18; ai_issues.append("DNS 泄漏")
    if ipv6.get("leaked"): ai_score -= 15; ai_issues.append("IPv6 泄漏")
    if tamper_risk: ai_score -= 14; ai_issues.append("环境篡改特征")
    if network_type == "机房": ai_score -= 10; ai_issues.append("机房 IP")
    if fraud_score >= 15: ai_score -= 6; ai_issues.append("风险分偏移")
    if not tz_is_us: ai_score -= 6; ai_issues.append("非美国时区")

    cap_issues, cap_score = [], 95.0
    if tamper_risk: cap_score -= 18; cap_issues.append("指纹篡改特征")
    if network_type == "机房": cap_score -= 8; cap_issues.append("机房 IP")
    if listed_cnt > 0: cap_score -= 20; cap_issues.append("黑名单记录")
    if fraud_score >= 15: cap_score -= 5; cap_issues.append("风险分偏移")
    if webrtc_leaked: cap_score -= 8; cap_issues.append("WebRTC 暴露")

    pay_issues, pay_score = [], 92.0
    if webrtc_leaked: pay_score -= 24; pay_issues.append("WebRTC 暴露")
    if ipv6.get("leaked"): pay_score -= 16; pay_issues.append("IPv6 泄漏")
    if dns.get("leaked"): pay_score -= 16; pay_issues.append("DNS 泄漏")
    if tamper_risk: pay_score -= 16; pay_issues.append("环境篡改特征")
    if network_type == "机房": pay_score -= 12; pay_issues.append("机房 IP")
    if listed_cnt > 0: pay_score -= 22; pay_issues.append("黑名单记录")
    if not tz_is_us: pay_score -= 8; pay_issues.append("时区不匹配")

    mail_issues, mail_score = [], 90.0
    if not has_ptr: mail_score -= 15; mail_issues.append("缺少 PTR 反向解析")
    if listed_cnt > 0: mail_score -= 35; mail_issues.append("DNSBL 黑名单收录")
    if rpki_status == "invalid": mail_score -= 10; mail_issues.append("RPKI 签名无效")

    soc_issues, soc_score = [], 90.0
    if network_type == "机房": soc_score -= 24; soc_issues.append("机房 IP")
    if webrtc_leaked: soc_score -= 22; soc_issues.append("WebRTC 暴露")
    if tamper_risk: soc_score -= 18; soc_issues.append("环境篡改特征")
    if is_native is False: soc_score -= 12; soc_issues.append("广播 IP")
    if dns.get("leaked"): soc_score -= 14; soc_issues.append("DNS 泄漏")
    if not tz_is_us: soc_score -= 8; soc_issues.append("时区偏移")

    scenarios = [
        _build_scenario("流媒体访问", st_score, st_issues, "出口网络与解析纯净，可顺畅解锁并观看对应地区流媒体内容。"),
        _build_scenario("AI 服务", ai_score, ai_issues, "环境纯净真实且无泄漏，可稳定使用 ChatGPT / Claude / Gemini 等 AI 服务。"),
        _build_scenario("网站人机验证", cap_score, cap_issues, "信誉良好且浏览器原生无篡改，Cloudflare / reCAPTCHA 静默通过率高。"),
        _build_scenario("账号注册与支付", pay_score, pay_issues, "指纹、时区与出口四位一体自洽，无泄漏风险，适合高敏感账号与支付场景。"),
        _build_scenario("直连发邮件", mail_score, mail_issues, "具备规范 PTR 反向解析且未入黑名单，邮件送达信誉良好。"),
        _build_scenario("社交媒体", soc_score, soc_issues, "环境自然真实无篡改痕迹，社媒养号与日常使用风控概率低。"),
    ]

    # === 6. 本机连接测试 (12 项实测) ===
    split_active = bool(domestic_ip and exit_ip and domestic_ip != exit_ip)
    if split_active:
        exit_consistency_val = "国内外分流"
        exit_consistency_desc = f"国内直连 ({domestic_ip}) 与国外代理 ({exit_ip}) 走了不同公网出口，分流规则已生效"
        exit_consistency_level = "good"
    elif exit_ip and domestic_ip == exit_ip:
        exit_consistency_val = "全局统一出口"
        exit_consistency_desc = f"国内外站点均使用同一出口 ({exit_ip})"
        exit_consistency_level = "info"
    else:
        exit_consistency_val = "仅代理出口" if exit_ip else "探测异常"
        exit_consistency_desc = f"当前国外出口 {exit_ip or '未知'}，国内直连探测未返回"
        exit_consistency_level = "warn"

    sv_ok = speed.get("services_ok", 0)
    sv_total = speed.get("services_total", 8)
    local_tests = [
        {
            "name": "访问速度",
            "status": "良好" if (cn_ok == cn_total and gl_ok == gl_total) else "部分受限",
            "level": "good" if (cn_ok == cn_total and gl_ok == gl_total) else "warn",
            "delta": "" if (cn_ok == cn_total and gl_ok == gl_total) else "−2",
            "detail": f"国内 {cn_ok}/{cn_total}，国外 {gl_ok}/{gl_total}，已连通站点响应正常",
        },
        {
            "name": "出口一致性",
            "status": exit_consistency_val,
            "level": exit_consistency_level,
            "delta": "",
            "detail": exit_consistency_desc,
        },
        {
            "name": "服务连通性",
            "status": "全部可用" if sv_ok == sv_total else f"可用 {sv_ok}/{sv_total}",
            "level": "good" if sv_ok >= sv_total - 1 else "warn",
            "delta": "",
            "detail": "检测 AI、开发、社区、流媒体、游戏、加密货币等主流国外服务连通性",
        },
        {
            "name": "WebRTC",
            "status": f"泄漏 {', '.join(webrtc_leaked_ips)}" if webrtc_leaked else ("安全隐藏" if webrtc_supported else "已禁用/不支持"),
            "level": "bad" if webrtc_leaked else "good",
            "delta": "−20" if webrtc_leaked else "+3",
            "detail": (
                f"STUN 候选地址 ({', '.join(webrtc_leaked_ips)}) 与国外出口 ({exit_ip}) 不同，暴露真实公网 IP"
                if webrtc_leaked
                else f"STUN 仅返回 mDNS/内网或匹配出口地址（mDNS: {len(webrtc_mdns)}），无公网泄漏且保留原生 API"
            ),
        },
        {
            "name": "DNS 解析",
            "status": dns.get("label", "未知"),
            "level": "bad" if dns.get("leaked") else "good",
            "delta": "−15" if dns.get("leaked") else "+1.5",
            "detail": dns.get("detail", ""),
        },
        {
            "name": "IPv6 出口",
            "status": "旁路泄漏" if ipv6.get("leaked") else ("未启用 IPv6" if ipv6.get("status") == "disabled" else ipv6.get("status")),
            "level": "bad" if ipv6.get("leaked") else ("warn" if ipv6.get("status") == "local_only" else "good"),
            "delta": "−15" if ipv6.get("leaked") else "+2",
            "detail": ipv6.get("summary", ""),
        },
        {
            "name": "防篡改真实度",
            "status": f"{anti_tamper['score']} 分 · {anti_tamper['label'].split(' · ')[0]}",
            "level": anti_tamper["level"],
            "delta": "+2.5" if anti_tamper["score"] >= 90 else ("−12" if anti_tamper["score"] < 70 else ""),
            "detail": "审计 WebDriver、时区自洽、OS/TCP/UA 一致性及原生 API 原型完整性",
        },
        {
            "name": "TCP 连接指纹",
            "status": "直连特征",
            "level": "good",
            "delta": "",
            "detail": f"SYN {tcp_tls.get('os', 'Linux')} · 浏览器 {client.get('platform', 'Linux')} · TTL {tcp_tls.get('ttl', 64)} · MSS {tcp_tls.get('mss', 1460)} · 窗口 {tcp_tls.get('window', 65535)}",
        },
        {
            "name": "TLS 握手指纹",
            "status": tcp_tls.get("tls_version", "TLSv1.3"),
            "level": "good",
            "delta": "",
            "detail": f"协议 {tcp_tls.get('tls_version', 'TLSv1.3')} · HTTP {tcp_tls.get('http_version', 'h2')} · 边缘节点 {cf.get('colo') or '标准握手'}",
        },
        {
            "name": "时区匹配",
            "status": "一致 (美国时区)" if tz_ok else ("偏移" if tz_is_us else "非美国时区"),
            "level": "good" if tz_ok else ("warn" if tz_is_us else "bad"),
            "delta": "+1.5" if tz_ok else ("−2.5" if tz_is_us else "−6"),
            "detail": f"浏览器 {browser_tz} · 系统 {sys_tz} · IP 归属 {overseas_tz or '未知'}（要求固定美国时区）",
        },
        {
            "name": "语言匹配",
            "status": "一致" if lang_ok else "存在偏移",
            "level": "good" if lang_ok else "warn",
            "delta": "" if lang_ok else "−2",
            "detail": f"浏览器首选语言 {browser_lang or '未知'} · 出口地区 {overseas_cc or '未知'}",
        },
        {
            "name": "Cloudflare WARP",
            "status": "未开启" if cf.get("warp", "off") == "off" else f"已开启 ({cf.get('warp')})",
            "level": "good" if cf.get("warp", "off") == "off" else "info",
            "delta": "",
            "detail": "边缘接入未检测到 WARP 虚拟隧道叠套" if cf.get("warp", "off") == "off" else "流量经过 Cloudflare WARP 隧道",
        },
    ]

    # === 7. 详细检测指标（23 项） ===
    indicators = [
        {"name": "防篡改真实度", "value": f"{anti_tamper['score']} / 100", "delta": "+2.5" if anti_tamper["score"] >= 90 else ("−12" if anti_tamper["score"] < 70 else ""), "status": anti_tamper["level"], "detail": anti_tamper["label"]},
        {"name": "网络类型", "value": network_type, "delta": "−8.6" if network_type == "机房" else ("+5" if network_type in ("住宅宽带", "移动宽带") else ""), "status": "warn" if network_type in ("机房", "商业宽带") else "good", "detail": f"{overseas.get('org') or overseas.get('isp') or '未知'}（机房倾向 {dc_conf}%）"},
        {"name": "欺诈 / 风险估算", "value": f"{fraud_score} / 100", "delta": f"−{round(fraud_score*0.2, 1)}" if fraud_score >= 15 else "", "status": "bad" if fraud_score >= 45 else ("warn" if fraud_score >= 15 else "good"), "detail": "综合网络类型、黑名单、代理标记与原生属性估算"},
        {"name": "WebRTC 公网泄漏", "value": "泄漏" if webrtc_leaked else "无泄漏", "delta": "−20" if webrtc_leaked else "+3", "status": "bad" if webrtc_leaked else "good", "detail": f"暴露 IP: {', '.join(webrtc_leaked_ips)}" if webrtc_leaked else "未发现非出口公网 STUN 候选地址"},
        {"name": "IPv6 旁路泄漏", "value": "泄漏" if ipv6.get("leaked") else "未泄漏", "delta": "−15" if ipv6.get("leaked") else "+2", "status": "bad" if ipv6.get("leaked") else ("warn" if ipv6.get("status") == "local_only" else "good"), "detail": ipv6.get("summary", "")},
        {"name": "DNS 解析泄漏", "value": "泄漏" if dns.get("leaked") else "安全", "delta": "−15" if dns.get("leaked") else "+1.5", "status": "bad" if dns.get("leaked") else "good", "detail": dns.get("detail", "")},
        {"name": "原生 IP", "value": "是原生" if is_native is True else ("广播 IP" if is_native is False else "待确认"), "delta": "+1.5" if is_native is True else ("−4" if is_native is False else ""), "status": "warn" if is_native is False else "good", "detail": f"RDAP 注册地 {asn_routing.get('asn_country') or '未知'} vs 定位 {overseas_cc or '未知'}"},
        {"name": "代理 / VPN 标记", "value": "已标记" if overseas.get("is_proxy") else "未见代理", "delta": "−12" if overseas.get("is_proxy") else "+2", "status": "bad" if overseas.get("is_proxy") else "good", "detail": "公开代理、VPN 与匿名通道情报库核验"},
        {"name": "公开黑名单 (DNSBL)", "value": f"命中 {listed_cnt} 项" if listed_cnt else "未收录", "delta": f"−{min(20, round(listed_cnt*6.5, 1))}" if listed_cnt else "+3", "status": "bad" if listed_cnt else "good", "detail": f"已实时核验 {dnsbl.get('checked', 16)} 项公开邮件与威胁黑名单"},
        {"name": "Tor 出口节点", "value": "是" if dnsbl.get("tor_exit") else "否", "delta": "−15" if dnsbl.get("tor_exit") else "", "status": "bad" if dnsbl.get("tor_exit") else "good", "detail": "洋葱路由匿名出口节点列表核验"},
        {"name": "RPKI 路由签名", "value": "有效" if rpki_status == "valid" else ("无效" if rpki_status == "invalid" else "未配置"), "delta": "+0.5" if rpki_status == "valid" else ("−5" if rpki_status == "invalid" else ""), "status": "bad" if rpki_status == "invalid" else "good", "detail": f"BGP 前缀 {asn_routing.get('prefix') or '未知'} · RPKI 状态 {rpki_status}"},
        {"name": "PTR 反向解析", "value": "有稳定解析" if has_ptr else "缺失", "delta": "−1.5" if not has_ptr else "", "status": "warn" if not has_ptr else "good", "detail": asn_routing.get("ptr") or overseas.get("reverse") or "未配置规范主机反向解析记录"},
        {"name": "定位一致性", "value": "一致" if overseas.get("geo_consistent") else "存在分歧", "delta": "", "status": "good" if overseas.get("geo_consistent") else "warn", "detail": f"多源地理库返回国家: {', '.join(overseas.get('countries_seen', [])) or overseas_cc}"},
        {"name": "系统与浏览器时区", "value": "一致 (美国)" if tz_ok else "需同步", "delta": "+1.5" if tz_ok else "−6", "status": "good" if tz_ok else "warn", "detail": f"系统 {sys_tz} · 浏览器 {browser_tz} · IP {overseas_tz or '未知'}"},
        {"name": "首选语言匹配", "value": "一致" if lang_ok else "存在偏移", "delta": "" if lang_ok else "−2", "status": "good" if lang_ok else "warn", "detail": f"当前语言 {browser_lang} · 出口 {overseas_cc}"},
        {"name": "DNS-over-TLS / Fake-IP", "value": "Fake-IP 接管" if dns.get("fake_ip_detected") else ("DoT 已启用" if dns.get("dot_enabled") else "常规 DNS"), "delta": "+2" if (dns.get("dot_enabled") or dns.get("fake_ip_detected")) else "", "status": "good" if (dns.get("dot_enabled") or dns.get("fake_ip_detected")) else "warn", "detail": "代理 Fake-IP 或 systemd-resolved 加密传输状态"},
        {"name": "保留 / 私网地址", "value": "是" if asn_routing.get("is_reserved") else "否", "delta": "", "status": "warn" if asn_routing.get("is_reserved") else "good", "detail": "属于正常的公网可路由 IP 地址" if not asn_routing.get("is_reserved") else "检测到非公网保留地址"},
        {"name": "浏览器 WebRTC 策略", "value": "已加固" if sys_env.get("webrtc_policies_applied") else "未加固", "delta": "", "status": "good" if sys_env.get("webrtc_policies_applied") else "warn", "detail": f"已应用 {len(sys_env.get('webrtc_policies_applied', []))} 项官方无篡改策略" if sys_env.get("webrtc_policies_applied") else "未写入防泄漏企业级浏览器策略"},
        {"name": "内核 IPv6 开关", "value": "已禁用 (保留lo)" if (ipv6.get("sysctl_disabled") and ipv6.get("lo_preserved")) else ("已禁用" if ipv6.get("sysctl_disabled") else "已开启"), "delta": "", "status": "good" if ipv6.get("sysctl_disabled") else "warn", "detail": "net.ipv6.conf.all/default.disable_ipv6 状态（保留 lo 环回）"},
        {"name": "国内外分流规则", "value": "已生效" if split_active else "未分流", "delta": "", "status": "good", "detail": f"国内 {domestic_ip or '无'} · 国外 {exit_ip or '无'}"},
        {"name": "Cloudflare WARP", "value": "未开启" if cf.get("warp", "off") == "off" else cf.get("warp"), "delta": "", "status": "good", "detail": "未见多余隧道叠套"},
        {"name": "ASN 宣告规模", "value": f"{asn_routing.get('announced_v4_prefixes')} 个前缀" if asn_routing.get("announced_v4_prefixes") is not None else "未知", "delta": "", "status": "good", "detail": f"所属 {overseas.get('asn') or '未知'} · 注册日期 {asn_routing.get('asn_registered') or '未知'}"},
        {"name": "TLS 协议安全", "value": tcp_tls.get("tls_version", "TLSv1.3"), "delta": "", "status": "good", "detail": f"现代加密握手 ({tcp_tls.get('http_version', 'h2')})"},
    ]

    # === 8. 自动生成一键安全修复清单 ===
    target_us_tz = overseas_tz if overseas_tz in US_TZ_IDS else DEFAULT_US_TIMEZONE
    dns_managed_by_proxy = bool(dns.get("fake_ip_detected")) and not dns.get("leaked")
    remediation_items = [
        {
            "id": "webrtc",
            "title": "无篡改修复 WebRTC 公网 IP 泄漏",
            "needed": webrtc_leaked or not bool(valid_policies) or bool(corrupted_policies),
            "severity": "high" if (webrtc_leaked or corrupted_policies) else "low",
            "status_text": (
                "旧策略文件损坏，需覆盖修复"
                if corrupted_policies
                else ("存在泄漏，强烈建议修复" if webrtc_leaked else ("已合法加固生效" if valid_policies else "未加固，建议修复"))
            ),
            "action_desc": "原子写入并校验 Chrome/Chromium/Brave/Edge/Firefox 官方策略 disable_non_proxied_udp：彻底阻断绕过代理的 UDP 泄漏，同时保留原生 WebRTC API 不触发“高度篡改”。",
        },
        {
            "id": "ipv6",
            "title": "禁用外网 IPv6 防旁路泄漏（强制保留 lo）",
            "needed": ipv6.get("leaked") or not ipv6.get("sysctl_disabled"),
            "severity": "high" if ipv6.get("leaked") else "medium",
            "status_text": "存在 IPv6 旁路风险" if ipv6.get("leaked") else ("已安全禁用" if ipv6.get("sysctl_disabled") else "内核未关闭，建议加固"),
            "action_desc": "通过 /etc/sysctl.d/99-netpure-disable-ipv6.conf 禁用外网 IPv6，同时强制保持 lo (::1) 开启，确保本地代理与回环服务 100% 正常。",
        },
        {
            "id": "dns",
            "title": "智能加固 DNS 防泄漏（兼容代理 Fake-IP）",
            "needed": bool(dns.get("leaked")) or (not dns.get("dot_enabled") and not dns_managed_by_proxy),
            "severity": "high" if dns.get("leaked") else ("low" if dns_managed_by_proxy else "medium"),
            "status_text": "存在 DNS 泄漏" if dns.get("leaked") else ("代理 Fake-IP 已接管（无需改动）" if dns_managed_by_proxy else ("已启用 DoT 加密" if dns.get("dot_enabled") else "建议启用 DoT 加密")),
            "action_desc": "若检测到代理 Fake-IP 已安全接管则自动避让防止冲突；否则以无损 drop-in 为 systemd-resolved 启用 DoT 并关闭 LLMNR/mDNS，修改后自动双路校验，异常秒级回滚。",
        },
        {
            "id": "timezone",
            "title": f"系统级锁定美国时区 ({target_us_tz})",
            "needed": not tz_ok,
            "severity": "medium" if not tz_ok else "low",
            "status_text": f"当前 {sys_tz}，建议锁定 {target_us_tz}" if not tz_ok else f"已锁定美国时区 ({sys_tz})",
            "action_desc": "通过 timedatectl 直接同步操作系统时区，使 OS、浏览器 Date、Intl 与美国出口四位一体原生一致，彻底避免扩展伪造带来的“高度篡改”标记。",
            "recommended_tz": target_us_tz,
        },
    ]

    return {
        "timestamp": raw.get("timestamp"),
        "duration_s": raw.get("duration_s"),
        "summary": {
            "score": overall_score,
            "grade": grade,
            "ip": exit_ip or "未获取到公网 IP",
            "location": " · ".join(p for p in (overseas.get("country"), overseas.get("region"), overseas.get("city")) if p) or "未知地区",
            "isp": overseas.get("org") or overseas.get("isp") or "未知运营商",
            "asn": overseas.get("asn") or "",
            "network_type": network_type,
            "dc_confidence": dc_conf,
            "verdict_title": verdict_title,
            "verdict_desc": verdict_desc,
            "deductions": deductions,
            "bonuses": bonuses,
        },
        "anti_tamper": anti_tamper,
        "scenarios": scenarios,
        "local_tests": local_tests,
        "basic_info": {
            "ip": exit_ip,
            "domestic_ip": domestic_ip,
            "location": " · ".join(p for p in (overseas.get("country"), overseas.get("region"), overseas.get("city")) if p),
            "coords": f"{overseas.get('lat')}, {overseas.get('lon')}" if overseas.get("lat") is not None else "—",
            "timezone": overseas_tz or "—",
            "isp_asn": f"{overseas.get('org') or overseas.get('isp')} · {overseas.get('asn')}".strip(" ·"),
            "ptr": asn_routing.get("ptr") or overseas.get("reverse") or "无",
            "rpki": rpki_status,
            "prefix": asn_routing.get("prefix") or "—",
            "as_name": overseas.get("as_name") or "—",
            "announced_v4_prefixes": asn_routing.get("announced_v4_prefixes"),
            "asn_country": asn_routing.get("asn_country") or "—",
            "asn_registered": asn_routing.get("asn_registered") or "—",
            "is_native_ip": is_native,
            "dc_confidence": dc_conf,
        },
        "indicators": indicators,
        "speed_detail": speed,
        "dns_detail": dns,
        "dnsbl_detail": dnsbl,
        "remediation": {
            "items": remediation_items,
            "us_timezones": US_TIMEZONES,
            "recommended_tz": target_us_tz,
            "proxy": sys_env.get("proxy", ""),
        },
    }
