"""全局配置与代理自动探测模块"""
import os
import socket
from pathlib import Path
from typing import Optional

BASE_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = BASE_DIR / "web"
DATA_DIR = BASE_DIR / "data"
BACKUP_DIR = DATA_DIR / "backups"
LOG_DIR = BASE_DIR / "logs"

DEFAULT_HOST = os.environ.get("NETPURE_HOST", "127.0.0.1")
DEFAULT_PORT = int(os.environ.get("NETPURE_PORT", "18080"))

# 用户固定的美国常用时区列表
US_TIMEZONES = [
    {"id": "America/Los_Angeles", "label": "美国西部 (洛杉矶 / PST/PDT)"},
    {"id": "America/New_York", "label": "美国东部 (纽约 / EST/EDT)"},
    {"id": "America/Chicago", "label": "美国中部 (芝加哥 / CST/CDT)"},
    {"id": "America/Denver", "label": "美国山地 (丹佛 / MST/MDT)"},
    {"id": "America/Phoenix", "label": "美国亚利桑那 (凤凰城 / MST)"},
    {"id": "America/Anchorage", "label": "美国阿拉斯加 (AKST/AKDT)"},
    {"id": "Pacific/Honolulu", "label": "美国夏威夷 (HST)"},
]

DEFAULT_US_TIMEZONE = os.environ.get("NETPURE_US_TIMEZONE", "America/Los_Angeles")

# 16 项公开 DNSBL 邮件与威胁黑名单
DNSBL_PROVIDERS = [
    ("zen.spamhaus.org", "Spamhaus ZEN"),
    ("bl.spamcop.net", "SpamCop"),
    ("b.barracudacentral.org", "Barracuda"),
    ("dnsbl.sorbs.net", "SORBS"),
    ("cbl.abuseat.org", "Abuseat CBL"),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT-1"),
    ("psbl.surriel.com", "PSBL"),
    ("all.s5h.net", "S5H"),
    ("bl.mailspike.net", "Mailspike"),
    ("ix.dnsbl.manitu.net", "Manitu IX"),
    ("rbl.interserver.net", "InterServer"),
    ("ubl.unsubscore.com", "LashBack UBL"),
    ("dnsbl.dronebl.org", "DroneBL"),
    ("tor.dan.me.uk", "Dan.me.uk Tor"),
    ("dnsbl.spfbl.net", "SPFBL"),
    ("spam.dnsbl.anonmails.de", "Anonmails"),
]

# 访问速度与服务连通性测试目标
CN_SPEED_TARGETS = [
    {"name": "百度", "url": "https://www.baidu.com", "direct": True},
    {"name": "腾讯", "url": "https://www.qq.com", "direct": True},
    {"name": "哔哩哔哩", "url": "https://www.bilibili.com", "direct": True},
    {"name": "阿里云", "url": "https://www.aliyun.com", "direct": True},
]

GLOBAL_SPEED_TARGETS = [
    {"name": "Google", "url": "https://www.google.com/generate_204", "category": "基础"},
    {"name": "Cloudflare", "url": "https://www.cloudflare.com/cdn-cgi/trace", "category": "基础"},
    {"name": "GitHub", "url": "https://github.com", "category": "开发"},
    {"name": "YouTube", "url": "https://www.youtube.com", "category": "流媒体"},
]

SERVICE_CONNECTIVITY_TARGETS = [
    {"name": "OpenAI / ChatGPT", "url": "https://chatgpt.com", "category": "AI"},
    {"name": "Claude", "url": "https://claude.ai", "category": "AI"},
    {"name": "Google Gemini", "url": "https://gemini.google.com", "category": "AI"},
    {"name": "GitHub", "url": "https://api.github.com", "category": "开发"},
    {"name": "Reddit", "url": "https://www.reddit.com", "category": "社区"},
    {"name": "Netflix", "url": "https://www.netflix.com", "category": "流媒体"},
    {"name": "Twitch / Steam", "url": "https://store.steampowered.com", "category": "游戏"},
    {"name": "CoinGecko", "url": "https://www.coingecko.com", "category": "加密货币"},
]

# 常见机房 / 云厂商关键词（用于辅助判断机房倾向）
DATACENTER_KEYWORDS = [
    "amazon", "aws", "google cloud", "microsoft", "azure", "digitalocean",
    "linode", "akamai", "vultr", "ovh", "hetzner", "alibaba", "tencent",
    "oracle", "cloudflare", "fastly", "choopa", "psychz", "quadranet",
    "racknerd", "bandwagon", "it7", "dmit", "back waves", "backwaves",
    "zenlayer", "datacamp", "m247", "leaseweb", "contabo", "scaleway",
    "hostinger", "hostwinds", "server", "hosting", "cloud", "vps", "idc",
    "datacenter", "data center", "colocation", "colo", "limited", "llc",
    "cdn77", "packethub", "sharktech", "cogent", "he.net", "hurricane",
    "xtom", "misaka", "hytron", "claw", "fly.io", "render", "heroku",
]

RESIDENTIAL_ISP_KEYWORDS = [
    "comcast", "xfinity", "verizon", "at&t", "charter", "spectrum",
    "cox communications", "t-mobile", "centurylink", "frontier",
    "china telecom", "china unicom", "china mobile", "ntt", "kddi",
    "softbank", "british telecom", "virgin media", "deutsche telekom",
    "orange", "bell canada", "rogers", "telstra", "optus", "singtel",
]


def detect_local_proxy() -> Optional[str]:
    """自动检测当前生效的本地代理地址，保证代理正常使用"""
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy", "PROXY_URL"):
        val = os.environ.get(key, "").strip()
        if val:
            return val

    # 回退扫描常见本地代理端口（Clash/Mihomo/v2ray/sing-box）
    for port in (7890, 7897, 7891, 10808, 10809, 20171, 1080):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return f"http://127.0.0.1:{port}"
        except OSError:
            continue
    return None


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
