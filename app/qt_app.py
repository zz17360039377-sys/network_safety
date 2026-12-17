"""NetPure · 原生 PyQt5 桌面客户端（重塑版）

设计要点
--------
* 纯原生 Qt 控件，不使用任何 HTML / WebView / 浏览器组件。
* 深色 / 浅色双主题 + 三档字号，全部自绘控件跟随主题即时重绘。
* 侧边导航 + 卡片化分区：检测结论、场景评估、本机实测、详细指标、网络画像、
  防篡改审计、修复中心，信息层次清晰，不再用超大字号硬堆。
* 表格统一固定行高 + 单行省略 + 悬浮提示 + 底部详情栏，避免文字被裁切与行高错乱。
* 所有耗时操作运行在 QThread 中，异常统一回传并恢复界面，杜绝假死与按钮永久禁用。
* 修复中心支持：单选/多选修复项、任意历史快照回滚（含原始基线）、日志着色与自动复检。

关键 bug 修复记录
-----------------
1. 旧版通过 QSS `font-family: "A", "B", "C"` 多字体列表设置字体，Qt5 解析失败后回退到衬线
   字体，中文发虚；现改为运行时探测可用字体 + 单一字体名 + QApplication.setFont。
2. 旧版评分数字、元信息、修复项文案大量横向溢出被裁切；现改为省略号 + 完整 tooltip。
3. 旧版 `QTableWidget.setWordWrap(True)` + 逐行 `resizeRowsToContents()` 导致行高忽高忽低、
   滚动卡顿；现改为固定行高 + 单行省略 + 详情栏。
4. 旧版 QCheckBox 指示器被 QSS 覆盖后勾选标记丢失；现改为完全自绘复选框。
5. 旧版 FixWorker / RestoreWorker / WatchdogWorker 未捕获异常，内部抛错时线程静默退出、
   按钮永久卡在禁用状态；现全部 try/except 回传并恢复界面。
6. 旧版无法回滚任意历史快照（只能恢复 baseline），快照表格双击无响应；现已支持选中/双击回滚。
7. 旧版每次重新检测都会覆盖用户手动勾选的修复项与时区选择；现仅在首次检测与修复/回滚后同步。
8. 旧版退出时未等待运行中的工作线程，可能触发 “QThread: Destroyed while thread is still
   running” 崩溃；现于 closeEvent 中断、等待，并保留引用兜底。
9. 旧版密码框占位符包含硬编码密码示例；现改为通用提示，并在成功后清空密码。
10. 旧版 export_json 未处理写入异常，磁盘不可写时直接抛栈；现已捕获并提示。
11. 旧版在信号回调里直接操作 GUI 退出；现改为标志位 + 主线程定时器轮询退出。
12. 旧版修复项/场景文案与状态混在同一行，勾选框文字被状态串挤爆；现拆分为标题 + 状态标签 + 说明。
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from html import escape as html_escape
from pathlib import Path
from string import Template
from typing import Any, Dict, List, Optional, Tuple

from PyQt5.QtCore import QEvent, QRectF, QSize, Qt, QThread, QTimer, pyqtSignal
from PyQt5.QtGui import QKeySequence
from PyQt5.QtGui import QColor, QFont, QFontDatabase, QFontMetrics, QPainter, QPainterPath, QPalette, QPen
from PyQt5.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QShortcut,
    QSizePolicy,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from . import __version__
from .config import BASE_DIR, DATA_DIR, DEFAULT_US_TIMEZONE, US_TIMEZONES, detect_local_proxy, ensure_dirs
from .probes import clear_probe_cache, run_full_scan
from .remediator import apply_remediations, list_snapshots, restore_snapshot, verify_network_and_proxy
from .scoring import build_report

# ======================================================================================
# 主题 · 字体 · 样式
# ======================================================================================

THEMES: Dict[str, Dict[str, str]] = {
    "dark": {
        "bg": "#0E1015",
        "panel": "#161A21",
        "panel_alt": "#1C212B",
        "card": "#161A21",
        "card_alt": "#1B2029",
        "border": "#242A35",
        "border_strong": "#333B49",
        "text": "#EDF1F8",
        "text_muted": "#BDC6D5",
        "text_dim": "#96A1B2",
        "accent": "#4C8DFF",
        "accent_hover": "#6FA4FF",
        "accent_text": "#FFFFFF",
        "ok": "#3ACB80",
        "warn": "#F0B429",
        "bad": "#F2565D",
        "info": "#4C8DFF",
        "track": "#222835",
        "hover": "#202633",
        "input_bg": "#11141A",
        "log_bg": "#0A0C11",
        "log_fg": "#D8DEE9",
    },
    "light": {
        "bg": "#F3F5F9",
        "panel": "#FFFFFF",
        "panel_alt": "#F5F8FC",
        "card": "#FFFFFF",
        "card_alt": "#F7F9FC",
        "border": "#E2E7EF",
        "border_strong": "#C9D2E0",
        "text": "#0E141D",
        "text_muted": "#48545F",
        "text_dim": "#737F90",
        "accent": "#2563EB",
        "accent_hover": "#1D4ED8",
        "accent_text": "#FFFFFF",
        "ok": "#0F8A4A",
        "warn": "#AE6608",
        "bad": "#CE3730",
        "info": "#2563EB",
        "track": "#E3E9F2",
        "hover": "#EDF2F9",
        "input_bg": "#FFFFFF",
        "log_bg": "#F5F8FC",
        "log_fg": "#1B2430",
    },
}

FONT_CHOICES: List[Tuple[str, int]] = [
    ("字号 标准", 16),
    ("字号 较大", 18),
    ("字号 特大", 20),
]
DEFAULT_FONT_PX = 16

# 界面缩放档位（0 表示自动探测桌面缩放比例）
SCALE_CHOICES: List[Tuple[str, float]] = [
    ("自动", 0.0),
    ("100%", 1.0),
    ("125%", 1.25),
    ("150%", 1.5),
    ("200%", 2.0),
    ("250%", 2.5),
]

_UI: Dict[str, Any] = {
    "theme": "dark",
    "base_px": DEFAULT_FONT_PX,
    "sans": "Sans Serif",
    "mono": "Monospace",
    "fonts_ready": False,
    "scale_pref": 0.0,   # 0 = 自动
    "scale_active": 1.0,  # 实际生效的 QT_SCALE_FACTOR
}

SANS_CANDIDATES = [
    "Noto Sans CJK SC",
    "Noto Sans SC",
    "Source Han Sans SC",
    "Microsoft YaHei UI",
    "Microsoft YaHei",
    "PingFang SC",
    "WenQuanYi Micro Hei",
    "Droid Sans Fallback",
    "Noto Sans",
]
MONO_CANDIDATES = [
    "JetBrains Mono",
    "Noto Sans Mono CJK SC",
    "DejaVu Sans Mono",
    "Noto Mono",
    "Menlo",
    "Consolas",
]

# 修复项说明的展示上限（完整文案放在 tooltip 中，卡片内只显示可读的短句，避免文本被挤压裁切）
FIX_DESC_MAX_CHARS = 54
FIX_STATUS_MAX_CHARS = 18


def _t(theme_name: Optional[str] = None) -> Dict[str, str]:
    return THEMES[theme_name or _UI["theme"]]


def _ui_prefs_path() -> Path:
    return DATA_DIR / "ui_state.json"


def _read_ui_prefs() -> Dict[str, Any]:
    try:
        data = json.loads(_ui_prefs_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def load_ui_prefs() -> None:
    """读取上次选择的主题、字号、缩放与窗口尺寸（文件不存在或损坏时保持默认）"""
    data = _read_ui_prefs()
    theme = data.get("theme")
    if theme in THEMES:
        _UI["theme"] = str(theme)
    px = data.get("base_px")
    if isinstance(px, int) and px in [p for _, p in FONT_CHOICES]:
        _UI["base_px"] = px
    scale_pref = data.get("scale_pref")
    if isinstance(scale_pref, (int, float)) and 0.0 <= float(scale_pref) <= 4.0:
        _UI["scale_pref"] = float(scale_pref)
    geometry = data.get("geometry")
    if isinstance(geometry, list) and len(geometry) == 4 and all(isinstance(v, int) for v in geometry):
        _UI["geometry"] = geometry


def save_ui_prefs() -> None:
    """持久化主题、字号、缩放与窗口尺寸，下次启动自动恢复"""
    try:
        ensure_dirs()
        payload: Dict[str, Any] = {
            "theme": _UI["theme"],
            "base_px": _UI["base_px"],
            "scale_pref": _UI["scale_pref"],
        }
        geometry = _UI.get("geometry")
        if isinstance(geometry, list) and len(geometry) == 4:
            payload["geometry"] = geometry
        _ui_prefs_path().write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    except OSError:
        pass


# ---------------------------------------------------------------------------------------
# 界面缩放（必须在创建 QApplication 之前决定，否则高分屏会被 Qt 按整数倍错误放大）
# ---------------------------------------------------------------------------------------


def _query_xft_dpi() -> Optional[float]:
    """读取 X11 的 Xft.dpi（GNOME/KDE 的桌面缩放基准，240 表示 250% 缩放）"""
    if not os.environ.get("DISPLAY"):
        return None
    try:
        proc = subprocess.run(
            ["xrdb", "-query"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=1.5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    for line in proc.stdout.splitlines():
        if line.strip().lower().startswith("xft.dpi:"):
            try:
                return float(line.split(":", 1)[1].strip())
            except (IndexError, ValueError):
                return None
    return None


def _is_wayland() -> bool:
    return bool(os.environ.get("WAYLAND_DISPLAY")) or os.environ.get("XDG_SESSION_TYPE", "").lower() == "wayland"


def _auto_scale() -> float:
    """自动探测桌面缩放比例（Wayland 交给 Qt 原生处理）"""
    if _is_wayland():
        return 1.0
    dpi = _query_xft_dpi()
    if dpi and dpi > 110:
        return max(1.0, min(3.0, round(dpi / 96.0, 2)))
    return 1.0


def resolve_scale(use_env: bool = True) -> float:
    """决定界面缩放因子：环境变量 > 用户设置 > 桌面自动探测 > 1.0"""
    if use_env:
        for key in ("NETPURE_SCALE", "QT_SCALE_FACTOR"):
            raw = os.environ.get(key, "").strip()
            if raw:
                try:
                    value = float(raw)
                except ValueError:
                    continue
                if 0.5 <= value <= 4.0:
                    return value
    pref = float(_UI.get("scale_pref") or 0.0)
    if pref > 0:
        return max(1.0, min(4.0, pref))
    return _auto_scale()


def configure_scale_before_app() -> float:
    """把缩放因子写入 QT_SCALE_FACTOR（须在 QApplication 之前调用）"""
    if os.environ.get("NETPURE_SCALE_APPLIED") == "1":
        try:
            _UI["scale_active"] = float(os.environ.get("QT_SCALE_FACTOR", "1") or 1)
        except ValueError:
            _UI["scale_active"] = 1.0
        return _UI["scale_active"]
    scale = resolve_scale()
    os.environ["QT_SCALE_FACTOR"] = f"{scale:g}"
    os.environ["NETPURE_SCALE_APPLIED"] = "1"
    # 关闭 Qt 的自动缩放：Qt5 会把非整数 DPI 四舍五入（2.5 → 3），界面会被放大到装不下屏幕
    os.environ.setdefault("QT_AUTO_SCREEN_SCALE_FACTOR", "0")
    _UI["scale_active"] = scale
    return scale


def _init_fonts() -> None:
    """运行时探测可用字体，避免 QSS 多字体列表回退到衬线字体"""
    if _UI.get("fonts_ready"):
        return
    try:
        families = set(QFontDatabase().families())
    except Exception:
        families = set()
    _UI["sans"] = next((c for c in SANS_CANDIDATES if c in families), "Sans Serif")
    _UI["mono"] = next((c for c in MONO_CANDIDATES if c in families), "Monospace")
    _UI["fonts_ready"] = True


def _blend(color_a: str, color_b: str, ratio: float) -> str:
    """把 color_a 以 ratio 比例混入 color_b，得到柔和的语义底色"""
    a, b = QColor(color_a), QColor(color_b)
    ratio = max(0.0, min(1.0, ratio))
    r = int(a.red() * ratio + b.red() * (1 - ratio))
    g = int(a.green() * ratio + b.green() * (1 - ratio))
    bl = int(a.blue() * ratio + b.blue() * (1 - ratio))
    return QColor(r, g, bl).name()


_LEVEL_KEY = {
    "good": "ok",
    "warn": "warn",
    "bad": "bad",
    "info": "info",
    "accent": "accent",
    "neutral": "text_muted",
    "dim": "text_dim",
}


def level_color(level: str, theme_name: Optional[str] = None) -> str:
    t = _t(theme_name)
    return t.get(_LEVEL_KEY.get(level or "", "text_muted"), t["text_muted"])


def _severity_level(severity: str, needed: bool) -> str:
    if not needed:
        return "good"
    return {"high": "bad", "medium": "warn"}.get((severity or "").lower(), "info")


def _score_level(score: Any) -> str:
    if not isinstance(score, (int, float)):
        return "neutral"
    if score >= 85:
        return "good"
    if score >= 70:
        return "info"
    if score >= 55:
        return "warn"
    return "bad"


def _net_level(network_type: str) -> str:
    if network_type in ("住宅宽带", "移动宽带"):
        return "good"
    if network_type == "商业宽带":
        return "warn"
    if network_type == "机房":
        return "bad"
    return "neutral"


def _scenario_level(score: Any) -> str:
    if not isinstance(score, (int, float)):
        return "neutral"
    if score >= 85:
        return "good"
    if score >= 70:
        return "info"
    if score >= 50:
        return "warn"
    return "bad"


def _badge_level(badge: str) -> str:
    return {"推荐": "good", "可以": "info", "看情况": "warn", "不建议": "bad"}.get(badge, "neutral")


def _shorten(text: str, limit: int, prefer_comma: bool = True) -> str:
    """把过长文案压缩成一行短句：优先在中文逗号处断开，其次在标点/空格处断开"""
    text = (text or "").strip()
    if len(text) <= limit:
        return text
    if prefer_comma:
        head = text.split("，")[0].strip()
        if 0 < len(head) <= limit:
            return head
    cut = text[:limit]
    for sep in ("：", "，", "；", "。", "、", "（", " "):
        idx = cut.rfind(sep)
        if idx >= max(0, limit - 16):
            return cut[:idx].rstrip() + "…"
    return cut[: limit - 1].rstrip() + "…"


QSS_TEMPLATE = Template(
    """
* { outline: 0; }
QWidget {
    color: $text;
    font-family: "$sans";
    font-size: ${bp}px;
}
QMainWindow, QDialog { background-color: $bg; }
QDialog { border: 1px solid $border; }
QWidget#Page, QStackedWidget { background-color: $bg; }
QScrollArea { background: transparent; border: none; }
QLabel { background: transparent; }
QToolTip {
    background-color: $panel_alt;
    color: $text;
    border: 1px solid $border_strong;
    border-radius: 6px;
    padding: 5px 8px;
    font-size: ${sm}px;
}

/* ---------- 框架 ---------- */
QFrame#Header { background-color: $panel; border-bottom: 1px solid $border; }
QFrame#Sidebar { background-color: $panel; border-right: 1px solid $border; }
QFrame#Strip { background-color: $bg; }
QFrame#Card { background-color: $card; border: 1px solid $border; border-radius: 12px; }
QFrame#FixCard { background-color: $card_alt; border: 1px solid $border; border-radius: 10px; }
QFrame#FixCard[selected="true"] { border: 1px solid $accent; background-color: $fix_active; }
QFrame#ScenarioCard { background-color: $card_alt; border: 1px solid $border; border-radius: 10px; }

/* ---------- 文本 ---------- */
QLabel#Brand { font-size: ${title_px}px; font-weight: 700; }
QLabel#BrandSub { color: $text_dim; font-size: ${xs}px; }
QLabel#Logo {
    background-color: $accent;
    color: $accent_text;
    border-radius: 10px;
    font-size: ${lg}px;
    font-weight: 700;
}
QLabel#CardTitle { font-size: ${lg}px; font-weight: 700; }
QLabel#CardSub { color: $text_dim; font-size: ${xs}px; }
QLabel#VerdictTitle { font-size: ${lg}px; font-weight: 700; }
QLabel#IpValue { font-family: "$mono"; font-size: ${xl}px; font-weight: 700; }
QLabel#Value { font-weight: 600; }
QLabel#Muted { color: $text_muted; font-size: ${sm}px; }
QLabel#Dim { color: $text_dim; font-size: ${xs}px; }
QLabel#FieldLabel { color: $text_muted; font-size: ${sm}px; }
QLabel#SectionLabel {
    color: $text_dim;
    font-size: ${xs}px;
    font-weight: 700;
    padding: 10px 14px 4px 14px;
}

/* ---------- 按钮 ---------- */
QPushButton {
    background-color: $panel_alt;
    color: $text;
    border: 1px solid $border_strong;
    border-radius: 8px;
    padding: 6px 12px;
    font-size: ${bp}px;
    font-weight: 600;
}
QPushButton:hover { background-color: $hover; border-color: $accent; }
QPushButton:pressed { background-color: $card_alt; }
QPushButton:disabled {
    color: $text_dim;
    background-color: $card_alt;
    border-color: $border;
}
QPushButton#Primary {
    background-color: $accent;
    color: $accent_text;
    border-color: $accent;
}
QPushButton#Primary:hover { background-color: $accent_hover; border-color: $accent_hover; }
QPushButton#Primary:disabled {
    background-color: $card_alt;
    color: $text_dim;
    border-color: $border;
}
QPushButton#Ghost {
    background-color: transparent;
    border-color: $border;
    color: $text_muted;
}
QPushButton#Ghost:hover { background-color: $hover; color: $text; border-color: $border_strong; }
QPushButton#Ghost:disabled { color: $text_dim; border-color: $border; }
QPushButton#SegBtn {
    background-color: transparent;
    border-color: $border;
    color: $text_muted;
    padding: 6px 16px;
}
QPushButton#SegBtn:hover { background-color: $hover; color: $text; }
QPushButton#SegBtn:checked {
    background-color: $accent;
    color: $accent_text;
    border-color: $accent;
}
QPushButton#NavBtn {
    text-align: left;
    padding: 8px 14px;
    border: none;
    border-left: 3px solid transparent;
    border-radius: 0;
    background-color: transparent;
    color: $text_muted;
    font-weight: 600;
}
QPushButton#NavBtn:hover { background-color: $hover; color: $text; }
QPushButton#NavBtn:checked {
    background-color: $hover;
    color: $text;
    border-left: 3px solid $accent;
    font-weight: 700;
}

/* ---------- 输入 ---------- */
QLineEdit, QComboBox {
    background-color: $input_bg;
    color: $text;
    border: 1px solid $border_strong;
    border-radius: 8px;
    padding: 6px 9px;
    font-size: ${bp}px;
    selection-background-color: $accent;
    selection-color: $accent_text;
}
QLineEdit:focus, QComboBox:focus { border-color: $accent; }
QLineEdit:disabled, QComboBox:disabled {
    color: $text_dim;
    background-color: $card_alt;
    border-color: $border;
}
QComboBox::drop-down { border: none; width: 22px; }
QComboBox QAbstractItemView {
    background-color: $panel_alt;
    color: $text;
    border: 1px solid $border_strong;
    border-radius: 8px;
    padding: 4px;
    outline: 0;
    selection-background-color: $accent;
    selection-color: $accent_text;
}

/* ---------- 表格 ---------- */
QTableWidget {
    background-color: $card;
    alternate-background-color: $card_alt;
    color: $text;
    border: 1px solid $border;
    border-radius: 10px;
    gridline-color: transparent;
    selection-background-color: $hover;
    selection-color: $text;
    font-size: ${sm}px;
}
QTableWidget::item { padding: 4px 8px; border: none; }
QHeaderView { background-color: transparent; }
QHeaderView::section {
    background-color: $card_alt;
    color: $text_dim;
    font-size: ${xs}px;
    font-weight: 700;
    padding: 8px 10px;
    border: none;
    border-bottom: 1px solid $border;
}
QTableCornerButton::section { background-color: $card_alt; border: none; }

/* ---------- 其它 ---------- */
QProgressBar {
    background-color: $track;
    border: none;
    border-radius: 2px;
    min-height: 4px;
    max-height: 4px;
}
QProgressBar::chunk { background-color: $accent; border-radius: 2px; }
QTextEdit {
    background-color: $log_bg;
    color: $log_fg;
    border: 1px solid $border;
    border-radius: 10px;
    padding: 10px;
    font-family: "$mono";
    font-size: ${sm}px;
}
QScrollBar:vertical { background: transparent; width: 10px; margin: 2px; }
QScrollBar::handle:vertical {
    background-color: $border_strong;
    border-radius: 5px;
    min-height: 32px;
}
QScrollBar::handle:vertical:hover { background-color: $text_dim; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 2px; }
QScrollBar::handle:horizontal {
    background-color: $border_strong;
    border-radius: 5px;
    min-width: 32px;
}
QScrollBar::handle:horizontal:hover { background-color: $text_dim; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
"""
)


def build_qss(theme_name: Optional[str] = None, base_px: Optional[int] = None) -> str:
    """按当前主题与字号生成全局 QSS（不使用多字体列表，避免 Qt5 解析失败）"""
    _init_fonts()
    t = _t(theme_name)
    bp = int(base_px or _UI["base_px"])
    mapping = dict(t)
    mapping.update(
        {
            "bp": bp,
            "sm": max(11, bp - 2),
            "xs": max(10, bp - 3),
            "lg": bp + 2,
            "xl": bp + 4,
            "title_px": bp + 5,
            "sans": _UI["sans"],
            "mono": _UI["mono"],
            "fix_active": _blend(t["accent"], t["card_alt"], 0.12),
        }
    )
    return QSS_TEMPLATE.safe_substitute(mapping)


def _apply_app_style(app: QApplication) -> None:
    """统一设置调色板、默认字体与全局样式表"""
    t = _t()
    pal = app.palette()
    pal.setColor(QPalette.Window, QColor(t["bg"]))
    pal.setColor(QPalette.WindowText, QColor(t["text"]))
    pal.setColor(QPalette.Base, QColor(t["input_bg"]))
    pal.setColor(QPalette.AlternateBase, QColor(t["card_alt"]))
    pal.setColor(QPalette.Text, QColor(t["text"]))
    pal.setColor(QPalette.Button, QColor(t["panel_alt"]))
    pal.setColor(QPalette.ButtonText, QColor(t["text"]))
    pal.setColor(QPalette.Highlight, QColor(t["accent"]))
    pal.setColor(QPalette.HighlightedText, QColor(t["accent_text"]))
    pal.setColor(QPalette.ToolTipBase, QColor(t["panel_alt"]))
    pal.setColor(QPalette.ToolTipText, QColor(t["text"]))
    app.setPalette(pal)

    font = QFont(_UI["sans"])
    font.setPixelSize(int(_UI["base_px"]))
    app.setFont(font)
    app.setStyleSheet(build_qss())


# ======================================================================================
# 自绘基础控件
# ======================================================================================


class Chip(QWidget):
    """语义化圆角状态标签（自绘：无 QSS 重排开销，超长文本自动省略并保留完整 tooltip）"""

    def __init__(
        self,
        text: str = "",
        level: str = "neutral",
        tooltip: str = "",
        max_chars: int = 22,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(parent)
        self._level = level or "neutral"
        self._full = ""
        self._shown = ""
        self._max_chars = max_chars
        self._tooltip = tooltip
        self.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)
        self.set_state(text, level, tooltip)

    # ---- 数据 ----
    def set_state(self, text: str, level: str = "neutral", tooltip: str = "") -> None:
        full = text or ""
        shown = full
        if self._max_chars and len(shown) > self._max_chars:
            shown = shown[: self._max_chars - 1].rstrip() + "…"
        if shown == self._shown and self._level == (level or "neutral") and self._tooltip == tooltip:
            return
        self._full = full
        self._shown = shown
        self._level = level or "neutral"
        self._tooltip = tooltip
        self.setToolTip(self._tooltip or self._full or "")
        self.updateGeometry()
        self.update()

    def apply_theme(self) -> None:
        """主题切换后重绘（自绘控件无需重设样式表）"""
        self.update()

    # ---- 尺寸 ----
    def _font(self) -> QFont:
        f = QFont(_UI["sans"])
        f.setPixelSize(max(12, int(_UI["base_px"]) - 2))
        f.setWeight(QFont.DemiBold)
        return f

    def sizeHint(self) -> QSize:  # noqa: N802
        fm = QFontMetrics(self._font())
        width = fm.width(self._shown) + 20
        height = max(fm.height() + 6, 22)
        return QSize(width, height)

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return self.sizeHint()

    # ---- 绘制 ----
    def paintEvent(self, _event) -> None:
        t = _t()
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        fg_hex = level_color(self._level)
        fg = QColor(fg_hex)
        bg = QColor(_blend(fg_hex, t["card_alt"], 0.18))
        border = QColor(_blend(fg_hex, t["card_alt"], 0.46))
        rect = QRectF(0.5, 0.5, max(1.0, self.width() - 1.0), max(1.0, self.height() - 1.0))
        radius = rect.height() / 2.0
        p.setPen(QPen(border, 1.0))
        p.setBrush(bg)
        p.drawRoundedRect(rect, radius, radius)
        p.setFont(self._font())
        p.setPen(fg)
        p.drawText(self.rect(), Qt.AlignCenter, self._shown)
        p.end()


class BarMeter(QWidget):
    """细长进度条（自绘，随主题重绘）"""

    def __init__(self, height: int = 6, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._value = 0.0
        self._max = 100.0
        self._level = "info"
        self.setFixedHeight(height)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set_value(self, value: Any, maximum: float = 100.0, level: str = "info") -> None:
        try:
            self._value = float(value)
        except (TypeError, ValueError):
            self._value = 0.0
        self._max = float(maximum) or 100.0
        self._level = level or "info"
        self.update()

    def paintEvent(self, _event) -> None:
        t = _t()
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        r = QRectF(0.0, 0.0, float(self.width()), float(self.height()))
        radius = r.height() / 2.0
        path = QPainterPath()
        path.addRoundedRect(r, radius, radius)
        p.fillPath(path, QColor(t["track"]))
        ratio = 0.0 if self._max <= 0 else max(0.0, min(1.0, self._value / self._max))
        if ratio > 0:
            width = max(r.height(), r.width() * ratio)
            fill = QRectF(0.0, 0.0, min(width, r.width()), r.height())
            fpath = QPainterPath()
            fpath.addRoundedRect(fill, radius, radius)
            p.fillPath(fpath, QColor(level_color(self._level)))
        p.end()


class ScoreGauge(QWidget):
    """环形综合评分表盘（自绘）"""

    def __init__(self, diameter: int = 188, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._d = diameter
        self._score: Optional[float] = None
        self._grade = "待检测"
        self._caption = "综合评分"
        self.setFixedSize(diameter, diameter)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)

    def set_value(self, score: Any, grade: str = "待检测", caption: str = "综合评分") -> None:
        self._score = float(score) if isinstance(score, (int, float)) else None
        self._grade = grade or "—"
        self._caption = caption
        self.update()

    def paintEvent(self, _event) -> None:
        t = _t()
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        d = float(min(self.width(), self.height()))
        thick = max(9.0, d * 0.085)
        margin = thick / 2.0 + 2.0
        rect = QRectF(margin, margin, d - 2 * margin, d - 2 * margin)

        p.setPen(QPen(QColor(t["track"]), thick, Qt.SolidLine, Qt.RoundCap))
        p.drawArc(rect, 225 * 16, -270 * 16)

        level = _score_level(self._score)
        color = QColor(level_color(level))
        if self._score is not None:
            span = int(-270 * 16 * max(0.0, min(100.0, float(self._score))) / 100.0)
            p.setPen(QPen(color, thick, Qt.SolidLine, Qt.RoundCap))
            p.drawArc(rect, 225 * 16, span)

        num = f"{self._score:.0f}" if self._score is not None else "--"
        num_font = QFont(_UI["sans"])
        num_font.setPixelSize(int(d * 0.29))
        num_font.setWeight(QFont.Bold)
        p.setFont(num_font)
        p.setPen(color if self._score is not None else QColor(t["text_dim"]))
        p.drawText(QRectF(0, d * 0.20, d, d * 0.34), Qt.AlignCenter, num)

        sub_font = QFont(_UI["sans"])
        sub_font.setPixelSize(max(11, int(d * 0.115)))
        sub_font.setWeight(QFont.DemiBold)
        p.setFont(sub_font)
        p.setPen(QColor(t["text_muted"]))
        p.drawText(QRectF(0, d * 0.525, d, d * 0.16), Qt.AlignCenter, self._grade)

        cap_font = QFont(_UI["sans"])
        cap_font.setPixelSize(max(10, int(d * 0.085)))
        p.setFont(cap_font)
        p.setPen(QColor(t["text_dim"]))
        p.drawText(QRectF(0, d * 0.685, d, d * 0.13), Qt.AlignCenter, self._caption)
        p.end()


class CheckBox(QWidget):
    """自绘复选框：旧版 QSS 覆盖指示器后勾选标记丢失，这里完全自绘保证清晰可见"""

    toggled = pyqtSignal(bool)

    def __init__(self, text: str = "", checked: bool = False, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._text = text or ""
        self._checked = bool(checked)
        self._hover = False
        self._enabled = True
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAttribute(Qt.WA_Hover, True)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    # ---- 属性和开关 ----
    def text(self) -> str:
        return self._text

    def setText(self, text: str, tooltip: str = "") -> None:  # noqa: N802 - Qt 命名
        self._text = text or ""
        self.setToolTip(tooltip or self._text)
        self.updateGeometry()
        self.update()

    def isChecked(self) -> bool:  # noqa: N802
        return self._checked

    def setChecked(self, value: bool, notify: bool = True) -> None:  # noqa: N802
        value = bool(value)
        if value == self._checked:
            return
        self._checked = value
        self.update()
        if notify:
            self.toggled.emit(self._checked)

    def setEnabled(self, enabled: bool) -> None:  # noqa: N802
        self._enabled = bool(enabled)
        super().setEnabled(enabled)
        self.update()

    # ---- 尺寸 ----
    def _font(self) -> QFont:
        f = QFont(_UI["sans"])
        f.setPixelSize(int(_UI["base_px"]))
        f.setWeight(QFont.DemiBold)
        return f

    def _fm(self) -> QFontMetrics:
        return QFontMetrics(self._font())

    def _box_size(self) -> int:
        return max(16, int(_UI["base_px"]) + 4)

    def sizeHint(self) -> QSize:  # noqa: N802
        fm = self._fm()
        width = self._box_size() + 12 + fm.width(self._text) + 4
        return QSize(min(width, 430), max(24, fm.height() + 6))

    def minimumSizeHint(self) -> QSize:  # noqa: N802
        return QSize(110, max(24, self._fm().height() + 6))

    # ---- 事件 ----
    def enterEvent(self, event) -> None:
        self._hover = True
        self.update()
        super().enterEvent(event)

    def leaveEvent(self, event) -> None:
        self._hover = False
        self.update()
        super().leaveEvent(event)

    def mouseReleaseEvent(self, event) -> None:
        if self._enabled and event.button() == Qt.LeftButton and self.rect().contains(event.pos()):
            self.setChecked(not self._checked)
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event) -> None:
        if self._enabled and event.key() in (Qt.Key_Space, Qt.Key_Return, Qt.Key_Enter):
            self.setChecked(not self._checked)
            event.accept()
            return
        super().keyPressEvent(event)

    # ---- 绘制 ----
    def paintEvent(self, _event) -> None:
        t = _t()
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        box = float(self._box_size())
        cy = self.height() / 2.0
        rect = QRectF(0.5, cy - box / 2.0, box, box)

        if not self._enabled:
            border = QColor(t["border"])
            fill = QColor(t["card_alt"])
        elif self._checked:
            border = QColor(t["accent"])
            fill = QColor(t["accent"])
        else:
            border = QColor(t["accent"] if self._hover else t["border_strong"])
            fill = QColor(t["hover"] if self._hover else t["input_bg"])

        p.setPen(QPen(border, 1.4))
        p.setBrush(fill)
        p.drawRoundedRect(rect, 5.0, 5.0)

        if self._checked:
            pen = QPen(
                QColor(t["accent_text"]),
                max(1.8, box * 0.13),
                Qt.SolidLine,
                Qt.RoundCap,
                Qt.RoundJoin,
            )
            p.setPen(pen)
            path = QPainterPath()
            path.moveTo(rect.left() + box * 0.26, rect.top() + box * 0.53)
            path.lineTo(rect.left() + box * 0.44, rect.top() + box * 0.71)
            path.lineTo(rect.left() + box * 0.75, rect.top() + box * 0.30)
            p.drawPath(path)

        font = self._font()
        p.setFont(font)
        fm = p.fontMetrics()
        text_x = int(box + 10.0)
        avail = max(10, self.width() - text_x - 2)
        p.setPen(QColor(t["text"] if self._enabled else t["text_dim"]))
        elided = fm.elidedText(self._text, Qt.ElideRight, avail)
        p.drawText(QRectF(text_x, 0, avail, self.height()), Qt.AlignVCenter | Qt.AlignLeft, elided)
        p.end()


class Card(QFrame):
    """带标题区的卡片容器"""

    def __init__(self, title: str = "", subtitle: str = "", parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(14, 12, 14, 12)
        outer.setSpacing(9)
        self.header = QHBoxLayout()
        self.header.setSpacing(10)
        if title:
            col = QVBoxLayout()
            col.setSpacing(2)
            head = QLabel(title)
            head.setObjectName("CardTitle")
            head.setToolTip(title)
            col.addWidget(head)
            if subtitle:
                sub = QLabel(subtitle)
                sub.setObjectName("CardSub")
                sub.setToolTip(subtitle)
                col.addWidget(sub)
            self.header.addLayout(col)
            self.header.addStretch(1)
            outer.addLayout(self.header)
        self.body = QVBoxLayout()
        self.body.setSpacing(10)
        outer.addLayout(self.body, 1)


class FixItemCard(QFrame):
    """修复中心的可勾选卡片：整块可点击，标题 / 状态 / 说明分离，避免文案挤爆"""

    toggled = pyqtSignal()

    def __init__(self, fid: str, title: str, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.fid = fid
        self._locked = False
        self.setObjectName("FixCard")
        self.setProperty("selected", "false")
        self.setCursor(Qt.PointingHandCursor)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(8)

        self.check = CheckBox(title)
        self.check.toggled.connect(self._on_check_toggled)
        lay.addWidget(self.check)

        chip_row = QHBoxLayout()
        chip_row.setContentsMargins(0, 0, 0, 0)
        self.chip = Chip("待检测", "neutral", max_chars=20)
        self.chip.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        chip_row.addWidget(self.chip, 0, Qt.AlignLeft)
        chip_row.addStretch(1)
        lay.addLayout(chip_row)

        self.desc = QLabel("等待检测结果…")
        self.desc.setObjectName("Muted")
        self.desc.setWordWrap(True)
        self.desc.setMinimumWidth(0)
        self.desc.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        self.chip.setAttribute(Qt.WA_TransparentForMouseEvents, True)
        lay.addWidget(self.desc)
        self.apply_style()

    # ---- 样式 ----
    def apply_style(self) -> None:
        """按当前字号预留 2 行说明高度，避免文本在布局挤压时被裁切"""
        f = QFont(_UI["sans"])
        f.setPixelSize(max(11, int(_UI["base_px"]) - 2))
        fm = QFontMetrics(f)
        self.desc.setMinimumHeight(int(fm.lineSpacing() * 2 + 4))

    # ---- 状态同步 ----
    def _on_check_toggled(self, _checked: bool) -> None:
        self._sync_selected_property()
        self.toggled.emit()

    def set_title(self, text: str, tooltip: str = "") -> None:
        self.check.setText(text, tooltip=tooltip)

    def set_status(self, text: str, level: str, tooltip: str = "") -> None:
        self.chip.set_state(text, level, tooltip)

    def set_desc(self, text: str, tooltip: str = "") -> None:
        full = (text or "").strip()
        self.desc.setText(_shorten(full, FIX_DESC_MAX_CHARS, prefer_comma=False))
        self.desc.setToolTip(tooltip or full)

    def is_checked(self) -> bool:
        return self.check.isChecked()

    def set_checked(self, value: bool, notify: bool = False) -> None:
        self.check.setChecked(value, notify)
        self._sync_selected_property()

    def set_locked(self, locked: bool) -> None:
        self._locked = bool(locked)
        self.check.setEnabled(not locked)

    def mouseReleaseEvent(self, event) -> None:
        if not self._locked and event.button() == Qt.LeftButton and self.rect().contains(event.pos()):
            self.check.setChecked(not self.check.isChecked())
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def _sync_selected_property(self) -> None:
        self.setProperty("selected", "true" if self.check.isChecked() else "false")
        style = self.style()
        if style is not None:
            style.unpolish(self)
            style.polish(self)
        self.update()


class DeltaRow(QWidget):
    """评分构成中的单条加/扣分记录"""

    def __init__(self, name: str, delta: str, reason: str, level: str, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(2)
        top = QHBoxLayout()
        top.setSpacing(8)
        name_lbl = QLabel(name)
        name_lbl.setObjectName("Value")
        name_lbl.setWordWrap(True)
        delta_lbl = QLabel(delta)
        delta_lbl.setStyleSheet(f"color: {level_color(level)}; font-weight: 700;")
        delta_lbl.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        top.addWidget(name_lbl, 1)
        top.addWidget(delta_lbl, 0)
        lay.addLayout(top)
        if reason:
            reason_lbl = QLabel(reason)
            reason_lbl.setObjectName("Dim")
            reason_lbl.setWordWrap(True)
            lay.addWidget(reason_lbl)


class StatBlock(QWidget):
    """概要信息块：小号标题 + 加粗取值"""

    def __init__(self, caption: str, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(3)
        self.cap = QLabel(caption)
        self.cap.setObjectName("Dim")
        self.val = QLabel("—")
        self.val.setObjectName("Value")
        self.val.setWordWrap(True)
        self.val.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.val.setMinimumWidth(0)
        self.val.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        lay.addWidget(self.cap)
        lay.addWidget(self.val)

    def set_value(self, text: Any) -> None:
        self.val.setText(str(text) if text not in (None, "") else "—")


class ScenarioCard(QFrame):
    """场景评估卡片（场景评估页）"""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self.setObjectName("ScenarioCard")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        top = QHBoxLayout()
        top.setSpacing(10)
        self.name_lbl = QLabel("—")
        self.name_lbl.setObjectName("CardTitle")
        self.badge = Chip("待评估", "neutral", max_chars=8)
        top.addWidget(self.name_lbl, 1)
        top.addWidget(self.badge, 0, Qt.AlignVCenter)
        lay.addLayout(top)

        score_row = QHBoxLayout()
        score_row.setSpacing(6)
        self.score_lbl = QLabel("--")
        self.score_lbl.setObjectName("IpValue")
        unit = QLabel("/ 100")
        unit.setObjectName("Dim")
        score_row.addWidget(self.score_lbl, 0, Qt.AlignBottom)
        score_row.addWidget(unit, 0, Qt.AlignBottom)
        score_row.addStretch(1)
        lay.addLayout(score_row)

        self.meter = BarMeter(6)
        lay.addWidget(self.meter)

        self.reason_lbl = QLabel("")
        self.reason_lbl.setObjectName("Muted")
        self.reason_lbl.setWordWrap(True)
        self.reason_lbl.setMinimumWidth(0)
        lay.addWidget(self.reason_lbl)

    def set_data(self, sc: Dict[str, Any]) -> None:
        score = sc.get("score")
        level = _scenario_level(score)
        self.name_lbl.setText(str(sc.get("name") or "—"))
        self.score_lbl.setText(str(score) if score is not None else "--")
        self.score_lbl.setStyleSheet(f"color: {level_color(level)};")
        badge = str(sc.get("badge") or "")
        self.badge.set_state(badge or "—", _badge_level(badge))
        self.meter.set_value(score or 0, 100, level)
        self.reason_lbl.setText(str(sc.get("reason") or ""))


class ScenarioMini(QWidget):
    """总览页的场景速览块"""

    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(6)
        top = QHBoxLayout()
        top.setSpacing(8)
        self.name_lbl = QLabel("—")
        self.name_lbl.setObjectName("Value")
        self.score_lbl = QLabel("--")
        self.score_lbl.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        top.addWidget(self.name_lbl, 1)
        top.addWidget(self.score_lbl, 0)
        lay.addLayout(top)

        self.meter = BarMeter(5)
        lay.addWidget(self.meter)

        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        self.badge = Chip("待评估", "neutral", max_chars=6)
        row.addWidget(self.badge, 0, Qt.AlignLeft)
        row.addStretch(1)
        lay.addLayout(row)

    def set_data(self, sc: Dict[str, Any]) -> None:
        score = sc.get("score")
        level = _scenario_level(score)
        self.name_lbl.setText(str(sc.get("name") or "—"))
        self.score_lbl.setText(str(score) if score is not None else "--")
        self.score_lbl.setStyleSheet(f"color: {level_color(level)}; font-weight: 700;")
        self.meter.set_value(score or 0, 100, level)
        badge = str(sc.get("badge") or "")
        self.badge.set_state(badge or "—", _badge_level(badge))


class DataTable(QTableWidget):
    """统一风格的数据表：固定行高、单行省略、悬浮提示、行选中回调"""

    rowSelected = pyqtSignal(int)

    def __init__(
        self,
        headers: List[str],
        stretch_col: int = -1,
        fit_content: bool = False,
        parent: Optional[QWidget] = None,
    ) -> None:
        super().__init__(0, len(headers), parent)
        self._headers = list(headers)
        self._stretch_col = stretch_col if stretch_col >= 0 else len(headers) - 1
        self._fit_content = bool(fit_content)
        self._details: List[str] = []
        self.setHorizontalHeaderLabels(self._headers)
        vh = self.verticalHeader()
        vh.setVisible(False)
        vh.setSectionResizeMode(QHeaderView.Fixed)
        self.setAlternatingRowColors(True)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setTextElideMode(Qt.ElideRight)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setSelectionMode(QAbstractItemView.SingleSelection)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollPerPixel)
        self.setVerticalScrollMode(QAbstractItemView.ScrollPerPixel)
        hdr = self.horizontalHeader()
        hdr.setHighlightSections(False)
        hdr.setMinimumSectionSize(72)
        for i in range(len(headers)):
            mode = QHeaderView.Stretch if i == self._stretch_col else QHeaderView.ResizeToContents
            hdr.setSectionResizeMode(i, mode)
        self.apply_style()
        self.itemSelectionChanged.connect(self._on_selection_changed)

    def apply_style(self) -> None:
        bp = int(_UI["base_px"])
        self.verticalHeader().setDefaultSectionSize(max(32, bp + 21))
        self.horizontalHeader().setFixedHeight(max(32, bp + 20))
        if self._fit_content:
            self._fit_height()

    def _fit_height(self) -> None:
        """让表格高度随行数变化（用于滚动页内的长表格，避免出现嵌套滚动条）"""
        bp = int(_UI["base_px"])
        row_h = max(32, bp + 21)
        header_h = max(32, bp + 20)
        rows = max(1, self.rowCount())
        self.setFixedHeight(header_h + row_h * rows + 4)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

    def set_rows(self, rows: List[Dict[str, Any]]) -> None:
        self.blockSignals(True)
        self.clearSelection()
        self.setRowCount(len(rows))
        self._details = []
        theme = _UI["theme"]
        for r, row in enumerate(rows):
            cells = row.get("cells") or []
            self._details.append(str(row.get("detail") or ""))
            levels = row.get("levels") or {}
            bold = set(row.get("bold") or [])
            aligns = row.get("aligns") or {}
            for c, text in enumerate(cells[: self.columnCount()]):
                item = QTableWidgetItem(str(text))
                item.setToolTip(str(text))
                level = levels.get(c)
                if level:
                    item.setForeground(QColor(level_color(level, theme)))
                if c in bold:
                    f = item.font()
                    f.setBold(True)
                    item.setFont(f)
                align = aligns.get(c)
                if align:
                    item.setTextAlignment(align)
                self.setItem(r, c, item)
        self.blockSignals(False)
        if self._fit_content:
            self._fit_height()
        self._emit_selection()

    def row_detail(self, row: int) -> str:
        if 0 <= row < len(self._details):
            return self._details[row]
        return ""

    def selected_row_index(self) -> int:
        model = self.selectionModel()
        if model is None:
            return -1
        rows = model.selectedRows()
        return rows[0].row() if rows else -1

    def _on_selection_changed(self) -> None:
        self._emit_selection()

    def _emit_selection(self) -> None:
        self.rowSelected.emit(self.selected_row_index())


class SettingsDialog(QDialog):
    """设置面板：主题 / 字号 / 界面缩放 / 窗口大小（由顶栏「设置」按钮打开）"""

    def __init__(self, window: "NetPureWindow") -> None:
        super().__init__(window)
        self._win = window
        self.setWindowTitle("设置")
        self.setModal(True)
        self.setMinimumWidth(480)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(18, 16, 18, 16)
        lay.setSpacing(12)

        head = QLabel("界面设置")
        head.setObjectName("CardTitle")
        lay.addWidget(head)
        sub = QLabel("主题与字号立即生效；界面缩放切换后会自动重启界面。所有设置自动保存，下次启动恢复。")
        sub.setObjectName("CardSub")
        sub.setWordWrap(True)
        lay.addWidget(sub)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(10)

        # 主题
        grid.addWidget(self._field("主题"), 0, 0)
        grid.addWidget(self._theme_buttons(), 0, 1)

        # 字号
        grid.addWidget(self._field("字号"), 1, 0)
        self.font_combo = QComboBox()
        for label, px in FONT_CHOICES:
            self.font_combo.addItem(label, px)
        self.font_combo.setCurrentIndex(
            next((i for i, (_, px) in enumerate(FONT_CHOICES) if px == int(_UI["base_px"])), 0)
        )
        self.font_combo.currentIndexChanged.connect(self._on_font)
        grid.addWidget(self.font_combo, 1, 1)

        # 界面缩放
        grid.addWidget(self._field("界面缩放"), 2, 0)
        self.scale_combo = QComboBox()
        auto_pct = int(round(_auto_scale() * 100))
        for label, value in SCALE_CHOICES:
            self.scale_combo.addItem(f"自动 ({auto_pct}%)" if value == 0.0 else label, value)
        pref = float(_UI.get("scale_pref") or 0.0)
        self.scale_combo.setCurrentIndex(
            next((i for i, (_, v) in enumerate(SCALE_CHOICES) if abs(v - pref) < 1e-6), 0)
        )
        self.scale_combo.currentIndexChanged.connect(self._on_scale)
        grid.addWidget(self.scale_combo, 2, 1)

        # 窗口大小
        grid.addWidget(self._field("窗口大小"), 3, 0)
        size_row = QHBoxLayout()
        size_row.setSpacing(8)
        self.size_lbl = QLabel("—")
        self.size_lbl.setObjectName("Value")
        btn_fit = QPushButton("自适应屏幕")
        btn_fit.setObjectName("Ghost")
        btn_fit.setToolTip("按当前屏幕可用区域重新计算最合适的窗口大小并居中")
        btn_fit.clicked.connect(self._fit_screen)
        btn_max = QPushButton("最大化")
        btn_max.setObjectName("Ghost")
        btn_max.clicked.connect(self._maximize)
        size_row.addWidget(self.size_lbl, 1)
        size_row.addWidget(btn_fit, 0)
        size_row.addWidget(btn_max, 0)
        grid.addLayout(size_row, 3, 1)

        grid.setColumnStretch(1, 1)
        lay.addLayout(grid)

        self.info_lbl = QLabel("")
        self.info_lbl.setObjectName("Dim")
        self.info_lbl.setWordWrap(True)
        lay.addWidget(self.info_lbl)

        btn_row = QHBoxLayout()
        btn_row.addStretch(1)
        ok_btn = QPushButton("完成")
        ok_btn.setObjectName("Primary")
        ok_btn.clicked.connect(self.accept)
        btn_row.addWidget(ok_btn)
        lay.addLayout(btn_row)

        self._sync()
        window.installEventFilter(self)

    # ---- 内部构件 ----
    def _field(self, text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setObjectName("FieldLabel")
        return lbl

    def _theme_buttons(self) -> QWidget:
        box = QWidget()
        row = QHBoxLayout(box)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        self.btn_dark = QPushButton("深色")
        self.btn_light = QPushButton("浅色")
        for btn, name in ((self.btn_dark, "dark"), (self.btn_light, "light")):
            btn.setObjectName("SegBtn")
            btn.setCheckable(True)
            btn.clicked.connect(lambda _=False, n=name: self._select_theme(n))
            row.addWidget(btn)
        row.addStretch(1)
        return box

    # ---- 状态同步 ----
    def _sync(self) -> None:
        self.btn_dark.setChecked(_UI["theme"] == "dark")
        self.btn_light.setChecked(_UI["theme"] == "light")
        geo = self._win.geometry()
        self.size_lbl.setText(f"{geo.width()} × {geo.height()}")
        auto_w, auto_h = self._win.auto_size()
        screen = QApplication.primaryScreen()
        avail = screen.availableGeometry() if screen is not None else None
        parts = [f"桌面缩放 {int(round(_auto_scale() * 100))}%", f"当前生效缩放 {int(round(float(_UI['scale_active']) * 100))}%"]
        if avail is not None:
            parts.append(f"屏幕可用区域 {avail.width()} × {avail.height()}")
        parts.append(f"推荐窗口 {auto_w} × {auto_h}")
        self.info_lbl.setText(" · ".join(parts))

    def eventFilter(self, obj, event) -> bool:  # noqa: N802
        if obj is self._win and event.type() == QEvent.Resize:
            self._sync()
        return False

    # ---- 交互 ----
    def _select_theme(self, name: str) -> None:
        self._win.set_theme_name(name)
        self._sync()

    def _on_font(self, index: int) -> None:
        px = self.font_combo.itemData(index)
        if px:
            self._win.set_font_px(int(px))

    def _on_scale(self, index: int) -> None:
        value = float(self.scale_combo.itemData(index) or 0.0)
        self._win.apply_scale_pref(value)
        # 若用户取消或缩放已生效，则把下拉框同步回当前偏好
        pref = float(_UI.get("scale_pref") or 0.0)
        idx = next((i for i, (_, v) in enumerate(SCALE_CHOICES) if abs(v - pref) < 1e-6), 0)
        if idx != self.scale_combo.currentIndex():
            self.scale_combo.blockSignals(True)
            self.scale_combo.setCurrentIndex(idx)
            self.scale_combo.blockSignals(False)

    def _fit_screen(self) -> None:
        self._win.apply_auto_size()
        self._sync()

    def _maximize(self) -> None:
        self._win.showMaximized()
        self.accept()


# ======================================================================================
# 后台工作线程
# ======================================================================================


class ScanWorker(QThread):
    progress = pyqtSignal(int, str)
    done = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, force_refresh: bool = False) -> None:
        super().__init__()
        self.force_refresh = force_refresh

    def run(self) -> None:
        try:
            if self.force_refresh:
                clear_probe_cache()
            raw = run_full_scan(client_data={}, progress_cb=lambda p, m: self.progress.emit(int(p), str(m)))
            report = build_report(raw)
            self.done.emit(report)
        except Exception as exc:  # 任何异常都必须回传，否则界面会永久停在“检测中”
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class FixWorker(QThread):
    done = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, password: str, actions: List[str], us_tz: str) -> None:
        super().__init__()
        self.password = password
        self.actions = actions
        self.us_tz = us_tz

    def run(self) -> None:
        try:
            clear_probe_cache()
            self.done.emit(apply_remediations(self.password, self.actions, self.us_tz))
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class RestoreWorker(QThread):
    done = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, password: str, snap_id: str) -> None:
        super().__init__()
        self.password = password
        self.snap_id = snap_id

    def run(self) -> None:
        try:
            clear_probe_cache()
            self.done.emit(restore_snapshot(self.password, self.snap_id))
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


class WatchdogWorker(QThread):
    done = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def run(self) -> None:
        try:
            self.done.emit(verify_network_and_proxy(detect_local_proxy()))
        except Exception as exc:
            self.failed.emit(f"{type(exc).__name__}: {exc}")


# 退出瞬间仍在运行的线程需保留引用，避免 QThread 在运行中被 GC 销毁而崩溃
_ORPHAN_THREADS: List[QThread] = []

# ======================================================================================
# 主窗口
# ======================================================================================

FIX_ORDER: List[Tuple[str, str]] = [
    ("webrtc", "无篡改修复 WebRTC 公网 IP 泄漏"),
    ("ipv6", "禁用外网 IPv6 防旁路泄漏（保留 lo）"),
    ("dns", "智能加固 DNS 防泄漏（兼容代理 Fake-IP）"),
    ("timezone", "系统级锁定美国时区"),
]

ACTION_LABELS = {
    "webrtc": "WebRTC 策略",
    "ipv6": "IPv6 切换",
    "dns": "DNS 加固",
    "timezone": "系统时区",
}

# 修复卡片内的紧凑标题（完整标题始终放在 tooltip 中）
FIX_SHORT_TITLES = {
    "webrtc": "修复 WebRTC 公网 IP 泄漏",
    "ipv6": "禁用外网 IPv6（保留 lo）",
    "dns": "智能加固 DNS 防泄漏",
    "timezone": "锁定美国时区",
}

SIDEBAR_WIDTH = 184          # 常规侧栏宽度
SIDEBAR_WIDTH_NARROW = 140   # 窄窗口侧栏宽度
NARROW_WINDOW_WIDTH = 900    # 小于该宽度：单列布局
COMPACT_WINDOW_WIDTH = 1120  # 小于该宽度：并列表格改为纵向堆叠

NAV_ITEMS: List[Tuple[str, str]] = [
    ("overview", "总览"),
    ("scenarios", "场景评估"),
    ("local", "本机实测"),
    ("indicators", "详细指标"),
    ("profile", "网络画像"),
    ("tamper", "防篡改审计"),
    ("fix", "修复中心"),
]


def _watchdog_summary(health: Dict[str, Any]) -> str:
    route = "默认路由正常" if health.get("has_default_route") else "默认路由异常"
    dns = f"DNS 正常 ({health.get('dns_latency_ms')} ms)" if health.get("dns_ok") else "DNS 异常"
    if health.get("proxy"):
        if health.get("proxy_alive"):
            proxy = f"代理正常 ({health.get('proxy')}, {health.get('proxy_latency_ms')} ms)"
        else:
            proxy = f"代理不可达 ({health.get('proxy')})"
    else:
        proxy = "当前直连"
    return f"{route} · {dns} · {proxy}"


class NetPureWindow(QMainWindow):
    def auto_size(self) -> Tuple[int, int]:
        """根据屏幕可用区域自动推算最合适的窗口尺寸（既放得下内容，也不会一打开就铺满屏幕）"""
        screen = QApplication.primaryScreen()
        if screen is None:
            return (1000, 660)
        avail = screen.availableGeometry()
        width = int(min(1280, max(880, avail.width() * 0.82)))
        height = int(min(860, max(600, avail.height() * 0.82)))
        return (min(width, avail.width()), min(height, avail.height()))

    def _apply_minimum_size(self, avail) -> None:
        """最小尺寸只保证窗口还能显示，且绝不超过可用区域——用户可以把窗口拖得更小"""
        self.setMinimumSize(int(min(560, avail.width())), int(min(400, avail.height())))

    def apply_auto_size(self) -> None:
        """立刻按屏幕可用区域调整到推荐尺寸并居中"""
        screen = QApplication.primaryScreen()
        if screen is None:
            return
        avail = screen.availableGeometry()
        self._apply_minimum_size(avail)
        if self.isMaximized() or self.isFullScreen():
            self.showNormal()
        width, height = self.auto_size()
        self.resize(width, height)
        self.move(
            avail.x() + max(0, (avail.width() - width) // 2),
            avail.y() + max(0, (avail.height() - height) // 2),
        )
        self._remember_geometry()
        save_ui_prefs()
        self._set_status(f"已按屏幕可用区域调整为 {width} × {height}", "good")

    def _initial_geometry(self) -> None:
        """默认使用自动推算尺寸；若上次有合法窗口尺寸则恢复（高分屏下也绝不超出屏幕）"""
        screen = QApplication.primaryScreen()
        if screen is None:
            self.resize(1040, 700)
            self.setMinimumSize(560, 400)
            return
        avail = screen.availableGeometry()
        self._apply_minimum_size(avail)
        width, height = self.auto_size()

        saved = _UI.get("geometry")
        if isinstance(saved, list) and len(saved) == 4:
            try:
                sx, sy, sw, sh = (int(v) for v in saved)
            except (TypeError, ValueError):
                sx = sy = sw = sh = 0
            if sw >= 560 and sh >= 400 and sw <= avail.width() + 8 and sh <= avail.height() + 8:
                width, height = sw, sh
                if avail.x() - 40 <= sx <= avail.x() + avail.width() - 120 and avail.y() - 10 <= sy <= avail.y() + avail.height() - 80:
                    self.resize(width, height)
                    self.move(sx, sy)
                    return

        self.resize(width, height)
        self.move(
            avail.x() + max(0, (avail.width() - width) // 2),
            avail.y() + max(0, (avail.height() - height) // 2),
        )

    def __init__(self) -> None:
        super().__init__()
        _init_fonts()
        self.setWindowTitle(f"NetPure v{__version__} · 网络纯净度检测与无损修复")
        self._initial_geometry()

        self.latest_report: Optional[Dict[str, Any]] = None
        self.scan_worker: Optional[ScanWorker] = None
        self.fix_worker: Optional[FixWorker] = None
        self.restore_worker: Optional[RestoreWorker] = None
        self.watchdog_worker: Optional[WatchdogWorker] = None

        self.fix_cards: Dict[str, FixItemCard] = {}
        self.stat_blocks: Dict[str, StatBlock] = {}
        self.scenario_minis: List[ScenarioMini] = []
        self.scenario_cards: List[ScenarioCard] = []
        self.nav_buttons: Dict[str, QPushButton] = {}

        self._busy = False
        self._layout_mode: Optional[str] = None
        self._reset_fix_selection = False
        self._status_text = "就绪"
        self._status_level = "neutral"
        self._log_lines: List[Tuple[str, str]] = []

        self._build_ui()
        app = QApplication.instance()
        if app is not None:
            _apply_app_style(app)
        self._apply_responsive_layout(self.width())
        self._set_page("overview")
        self._install_shortcuts()
        self.refresh_snapshots()
        self.start_scan(force_refresh=False, reset_fix_selection=True)

    def _install_shortcuts(self) -> None:
        """常用快捷键：F5 / Ctrl+R 重新检测，Ctrl+T 切换主题，Ctrl+, 打开设置"""
        for keys in ("F5", "Ctrl+R"):
            sc = QShortcut(QKeySequence(keys), self)
            sc.activated.connect(lambda: self.start_scan(force_refresh=True, reset_fix_selection=True))
        sc_theme = QShortcut(QKeySequence("Ctrl+T"), self)
        sc_theme.activated.connect(self.toggle_theme)
        sc_settings = QShortcut(QKeySequence("Ctrl+,"), self)
        sc_settings.activated.connect(self.open_settings)

    # ------------------------------------------------------------------ 外壳
    def _build_ui(self) -> None:
        root = QWidget()
        self.setCentralWidget(root)
        root_lay = QVBoxLayout(root)
        root_lay.setContentsMargins(0, 0, 0, 0)
        root_lay.setSpacing(0)

        root_lay.addWidget(self._build_header())
        root_lay.addWidget(self._build_strip())

        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(self._build_sidebar())

        self.stack = QStackedWidget()
        for builder in (
            self._build_page_overview,
            self._build_page_scenarios,
            self._build_page_local,
            self._build_page_indicators,
            self._build_page_profile,
            self._build_page_tamper,
            self._build_page_fix,
        ):
            self.stack.addWidget(builder())
        body.addWidget(self.stack, 1)

        body_wrap = QWidget()
        body_wrap.setObjectName("Page")
        body_wrap.setLayout(body)
        root_lay.addWidget(body_wrap, 1)

    def _build_header(self) -> QWidget:
        header = QFrame()
        header.setObjectName("Header")
        lay = QHBoxLayout(header)
        lay.setContentsMargins(16, 10, 16, 10)
        lay.setSpacing(10)

        logo = QLabel("N")
        logo.setObjectName("Logo")
        logo.setFixedSize(34, 34)
        logo.setAlignment(Qt.AlignCenter)
        lay.addWidget(logo)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        brand = QLabel("NetPure")
        brand.setObjectName("Brand")
        self.brand_sub = QLabel("网络纯净度检测 · 泄漏诊断 · 无损安全修复")
        self.brand_sub.setObjectName("BrandSub")
        title_col.addWidget(brand)
        title_col.addWidget(self.brand_sub)
        lay.addLayout(title_col)
        lay.addStretch(1)

        self.proxy_chip = Chip("代理探测中…", "neutral", max_chars=26)
        lay.addWidget(self.proxy_chip)

        self.btn_watchdog = QPushButton("网络体检")
        self.btn_watchdog.setObjectName("Ghost")
        self.btn_watchdog.setToolTip("实时校验默认路由、本地代理与 DNS 解析是否健康")
        self.btn_watchdog.clicked.connect(self.run_watchdog)
        lay.addWidget(self.btn_watchdog)

        self.btn_export = QPushButton("导出报告")
        self.btn_export.setObjectName("Ghost")
        self.btn_export.setToolTip("把本次检测结果导出为 JSON 文件")
        self.btn_export.setEnabled(False)
        self.btn_export.clicked.connect(self.export_json)
        lay.addWidget(self.btn_export)

        self.btn_settings = QPushButton("设置")
        self.btn_settings.setObjectName("Ghost")
        self.btn_settings.setToolTip("主题、字号、界面缩放与窗口大小（Ctrl+,）")
        self.btn_settings.clicked.connect(self.open_settings)
        lay.addWidget(self.btn_settings)

        self.btn_scan = QPushButton("重新检测")
        self.btn_scan.setObjectName("Primary")
        self.btn_scan.setToolTip("清空探测缓存后重新执行全链路检测（F5）")
        self.btn_scan.clicked.connect(lambda: self.start_scan(force_refresh=True, reset_fix_selection=True))
        lay.addWidget(self.btn_scan)
        return header

    def _build_strip(self) -> QWidget:
        strip = QFrame()
        strip.setObjectName("Strip")
        lay = QVBoxLayout(strip)
        lay.setContentsMargins(16, 6, 16, 6)
        lay.setSpacing(6)

        row = QHBoxLayout()
        row.setSpacing(10)
        self.status_lbl = QLabel("就绪")
        self.status_lbl.setObjectName("Muted")
        self.pct_lbl = QLabel("")
        self.pct_lbl.setObjectName("Dim")
        row.addWidget(self.status_lbl, 1)
        row.addWidget(self.pct_lbl, 0)
        lay.addLayout(row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        lay.addWidget(self.progress_bar)
        return strip

    def _build_sidebar(self) -> QWidget:
        side = QFrame()
        side.setObjectName("Sidebar")
        self.sidebar = side
        side.setFixedWidth(SIDEBAR_WIDTH)
        lay = QVBoxLayout(side)
        lay.setContentsMargins(0, 6, 0, 12)
        lay.setSpacing(0)

        sec1 = QLabel("检测结果")
        sec1.setObjectName("SectionLabel")
        lay.addWidget(sec1)
        for key, label in NAV_ITEMS[:6]:
            lay.addWidget(self._make_nav_button(key, label))

        sec2 = QLabel("修复与回滚")
        sec2.setObjectName("SectionLabel")
        lay.addWidget(sec2)
        lay.addWidget(self._make_nav_button("fix", "修复中心"))

        lay.addStretch(1)

        ver = QLabel(f"v{__version__} · 本地运行")
        ver.setObjectName("Dim")
        ver.setAlignment(Qt.AlignCenter)
        ver.setToolTip(f"NetPure v{__version__} · 完全本地运行 · 零第三方依赖")
        ver.setContentsMargins(8, 2, 8, 0)
        lay.addWidget(ver)
        return side

    def _make_nav_button(self, key: str, label: str) -> QPushButton:
        btn = QPushButton(label)
        btn.setObjectName("NavBtn")
        btn.setCheckable(True)
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(lambda _checked=False, k=key: self._set_page(k))
        self.nav_buttons[key] = btn
        return btn

    def _set_page(self, key: str) -> None:
        keys = [k for k, _ in NAV_ITEMS]
        if key not in keys:
            return
        self.stack.setCurrentIndex(keys.index(key))
        for k, btn in self.nav_buttons.items():
            btn.setChecked(k == key)

    # ------------------------------------------------------------------ 总览页
    def _build_page_overview(self) -> QWidget:
        page = QWidget()
        page.setObjectName("Page")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        body = QWidget()
        body.setObjectName("Page")
        scroll.setWidget(body)
        grid = QGridLayout(body)
        grid.setContentsMargins(12, 10, 12, 12)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(10)
        self.overview_grid = grid

        # --- 检测结论 ---
        verdict_card = Card("检测结论", "综合评分与风险判定")
        self.gauge = ScoreGauge(170)
        verdict_card.body.addWidget(self.gauge, 0, Qt.AlignHCenter)
        self.verdict_title = QLabel("等待检测…")
        self.verdict_title.setObjectName("VerdictTitle")
        self.verdict_title.setWordWrap(True)
        self.verdict_title.setAlignment(Qt.AlignCenter)
        self.verdict_desc = QLabel("正在并发探测出口、DNS、IPv6 与黑名单…")
        self.verdict_desc.setObjectName("Muted")
        self.verdict_desc.setWordWrap(True)
        self.verdict_desc.setAlignment(Qt.AlignCenter)
        verdict_card.body.addWidget(self.verdict_title)
        verdict_card.body.addWidget(self.verdict_desc)
        verdict_card.body.addStretch(1)
        grid.addWidget(verdict_card, 0, 0)
        self.verdict_card = verdict_card

        # --- 出口与身份 ---
        id_card = Card("出口与身份", "当前公网出口、分流与归属信息")
        ip_row = QHBoxLayout()
        ip_row.setSpacing(10)
        self.ip_lbl = QLabel("—")
        self.ip_lbl.setObjectName("IpValue")
        self.ip_lbl.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.ip_lbl.setMinimumWidth(0)
        self.ip_lbl.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.copy_btn = QPushButton("复制")
        self.copy_btn.setObjectName("Ghost")
        self.copy_btn.setToolTip("复制出口 IP")
        self.copy_btn.setFixedWidth(64)
        self.copy_btn.clicked.connect(self._copy_ip)
        ip_row.addWidget(self.ip_lbl, 1)
        ip_row.addWidget(self.copy_btn, 0, Qt.AlignVCenter)
        id_card.body.addLayout(ip_row)

        chips_row = QHBoxLayout()
        chips_row.setSpacing(8)
        self.net_type_chip = Chip("待检测", "neutral")
        self.dc_chip = Chip("—", "neutral")
        self.proxy_chip2 = Chip("—", "neutral", max_chars=24)
        chips_row.addWidget(self.net_type_chip)
        chips_row.addWidget(self.dc_chip)
        chips_row.addWidget(self.proxy_chip2)
        chips_row.addStretch(1)
        id_card.body.addLayout(chips_row)

        info_grid = QGridLayout()
        info_grid.setHorizontalSpacing(20)
        info_grid.setVerticalSpacing(12)
        for idx, (key, caption) in enumerate(
            (
                ("location", "地理位置"),
                ("isp", "运营商 / ASN"),
                ("domestic", "国内直连出口"),
                ("tz", "IP 归属时区"),
                ("duration", "本次检测耗时"),
                ("scanned", "检测时间"),
            )
        ):
            block = StatBlock(caption)
            self.stat_blocks[key] = block
            info_grid.addWidget(block, idx // 2, idx % 2)
        for c in range(2):
            info_grid.setColumnStretch(c, 1)
        id_card.body.addLayout(info_grid)
        id_card.body.addStretch(1)
        grid.addWidget(id_card, 0, 1)
        self.id_card = id_card

        # --- 评分构成 ---
        score_card = Card("评分构成", "基准 88 分，按检测结果逐项加减")
        ded_row = QHBoxLayout()
        ded_row.setSpacing(8)
        ded_title = QLabel("扣分项")
        ded_title.setObjectName("CardSub")
        self.ded_chip = Chip("0 项", "neutral", max_chars=8)
        ded_row.addWidget(ded_title)
        ded_row.addWidget(self.ded_chip)
        ded_row.addStretch(1)
        score_card.body.addLayout(ded_row)
        self.deduct_box = QVBoxLayout()
        self.deduct_box.setSpacing(8)
        score_card.body.addLayout(self.deduct_box)

        bon_row = QHBoxLayout()
        bon_row.setSpacing(8)
        bon_title = QLabel("加分项")
        bon_title.setObjectName("CardSub")
        self.bon_chip = Chip("0 项", "neutral", max_chars=8)
        bon_row.addWidget(bon_title)
        bon_row.addWidget(self.bon_chip)
        bon_row.addStretch(1)
        score_card.body.addLayout(bon_row)
        self.bonus_box = QVBoxLayout()
        self.bonus_box.setSpacing(8)
        score_card.body.addLayout(self.bonus_box)
        score_card.body.addStretch(1)
        grid.addWidget(score_card, 1, 0)
        self.score_card = score_card

        # --- 场景速览 ---
        sc_card = Card("场景速览", "6 大应用场景独立评分，详见「场景评估」")
        sc_grid = QGridLayout()
        sc_grid.setHorizontalSpacing(20)
        sc_grid.setVerticalSpacing(14)
        for idx in range(6):
            mini = ScenarioMini()
            self.scenario_minis.append(mini)
            sc_grid.addWidget(mini, idx // 2, idx % 2)
        for c in range(2):
            sc_grid.setColumnStretch(c, 1)
        sc_card.body.addLayout(sc_grid)
        sc_card.body.addStretch(1)
        grid.addWidget(sc_card, 1, 1)
        self.sc_card = sc_card

        # --- 建议操作 ---
        todo_card = Card("建议操作", "根据本次检测结果自动生成的修复清单")
        self.todo_box = QVBoxLayout()
        self.todo_box.setSpacing(8)
        todo_card.body.addLayout(self.todo_box)
        self.btn_goto_fix = QPushButton("前往修复中心")
        self.btn_goto_fix.setObjectName("Primary")
        self.btn_goto_fix.setMaximumWidth(170)
        self.btn_goto_fix.clicked.connect(lambda: self._set_page("fix"))
        todo_card.body.addWidget(self.btn_goto_fix, 0, Qt.AlignLeft)
        grid.addWidget(todo_card, 2, 0, 1, 2)
        self.todo_card = todo_card

        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        grid.setRowStretch(3, 1)
        return page

    # ------------------------------------------------------------------ 场景评估页
    def _build_page_scenarios(self) -> QWidget:
        page = QWidget()
        page.setObjectName("Page")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        body = QWidget()
        body.setObjectName("Page")
        scroll.setWidget(body)
        lay = QVBoxLayout(body)
        lay.setContentsMargins(12, 10, 12, 12)
        lay.setSpacing(10)

        head_row = QHBoxLayout()
        title = QLabel("适用场景评估")
        title.setObjectName("CardTitle")
        self.scenario_summary = Chip("等待检测", "neutral", max_chars=30)
        head_row.addWidget(title)
        head_row.addStretch(1)
        head_row.addWidget(self.scenario_summary)
        lay.addLayout(head_row)

        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(14)
        self.scenario_grid = grid
        for idx in range(6):
            card = ScenarioCard()
            self.scenario_cards.append(card)
            grid.addWidget(card, idx // 2, idx % 2)
        for c in range(2):
            grid.setColumnStretch(c, 1)
        lay.addLayout(grid)
        lay.addStretch(1)
        return page

    # ------------------------------------------------------------------ 本机实测页
    def _build_page_local(self) -> QWidget:
        page = QWidget()
        page.setObjectName("Page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(12, 10, 12, 12)
        lay.setSpacing(10)

        card = Card("本机连接实测", "12 项本机实测结果与判定依据")
        self.local_count = Chip("0 项", "neutral", max_chars=18)
        card.header.addWidget(self.local_count)
        self.tbl_local = DataTable(["检测项", "结果", "分值", "实测详情"], stretch_col=3)
        self.tbl_local.setMinimumHeight(120)
        self.tbl_local.rowSelected.connect(self._on_local_row)
        card.body.addWidget(self.tbl_local, 1)
        self.local_detail = QLabel("选择任意一行查看完整实测详情。")
        self.local_detail.setObjectName("Muted")
        self.local_detail.setWordWrap(True)
        self.local_detail.setMinimumHeight(34)
        card.body.addWidget(self.local_detail)
        lay.addWidget(card, 1)
        return page

    # ------------------------------------------------------------------ 详细指标页
    def _build_page_indicators(self) -> QWidget:
        page = QWidget()
        page.setObjectName("Page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(12, 10, 12, 12)
        lay.setSpacing(10)

        card = Card("详细检测指标", "全量 23 项指标，可按状态筛选")
        self.filter_combo = QComboBox()
        self.filter_combo.addItem("全部指标", "all")
        self.filter_combo.addItem("仅异常 / 关注", "issue")
        self.filter_combo.addItem("仅正常", "good")
        self.filter_combo.setMinimumWidth(150)
        self.filter_combo.currentIndexChanged.connect(self._render_indicators)
        card.header.addWidget(self.filter_combo)
        self.ind_count = Chip("0 项", "neutral", max_chars=18)
        card.header.addWidget(self.ind_count)

        self.tbl_indicators = DataTable(["指标", "结论", "分值", "详细说明"], stretch_col=3)
        self.tbl_indicators.setMinimumHeight(120)
        self.tbl_indicators.rowSelected.connect(self._on_indicator_row)
        card.body.addWidget(self.tbl_indicators, 1)
        self.ind_detail = QLabel("选择任意一行查看完整说明。")
        self.ind_detail.setObjectName("Muted")
        self.ind_detail.setWordWrap(True)
        self.ind_detail.setMinimumHeight(34)
        card.body.addWidget(self.ind_detail)
        lay.addWidget(card, 1)
        return page

    # ------------------------------------------------------------------ 网络画像页
    def _build_page_profile(self) -> QWidget:
        page = QWidget()
        page.setObjectName("Page")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        body = QWidget()
        body.setObjectName("Page")
        scroll.setWidget(body)
        grid = QGridLayout(body)
        grid.setContentsMargins(12, 10, 12, 12)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(10)

        self.profile_grid = grid
        basic_card = Card("基础信息 / ASN 画像", "多源定位、RDAP 归属、RPKI 路由签名与反向解析")
        self.profile_basic_card = basic_card
        self.tbl_basic = DataTable(["项目", "实测值"], stretch_col=1, fit_content=True)
        basic_card.body.addWidget(self.tbl_basic, 1)
        grid.addWidget(basic_card, 0, 0)

        speed_card = Card("站点与服务测速", "国内直连 4 站 + 国外 4 站 + 8 项主流服务")
        self.profile_speed_card = speed_card
        self.tbl_speed = DataTable(["站点 / 服务", "分组", "延迟"], stretch_col=0, fit_content=True)
        speed_card.body.addWidget(self.tbl_speed, 1)
        grid.addWidget(speed_card, 0, 1)

        dnsbl_card = Card("DNSBL 黑名单核验", "16 项公开邮件与威胁黑名单实时查询")
        self.profile_dnsbl_card = dnsbl_card
        self.dnsbl_summary = Chip("等待检测", "neutral", max_chars=28)
        dnsbl_card.header.addWidget(self.dnsbl_summary)
        self.dnsbl_grid = QGridLayout()
        self.dnsbl_grid.setHorizontalSpacing(10)
        self.dnsbl_grid.setVerticalSpacing(10)
        dnsbl_card.body.addLayout(self.dnsbl_grid)
        dnsbl_card.body.addStretch(1)
        grid.addWidget(dnsbl_card, 1, 0, 1, 2)

        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        return page

    # ------------------------------------------------------------------ 防篡改页
    def _build_page_tamper(self) -> QWidget:
        page = QWidget()
        page.setObjectName("Page")
        lay = QVBoxLayout(page)
        lay.setContentsMargins(12, 10, 12, 12)
        lay.setSpacing(10)

        head_card = Card("防篡改真实度审计", "所有修复保持系统级一致，绝不伪造互相矛盾的浏览器指纹")
        row = QHBoxLayout()
        row.setSpacing(18)
        self.tamper_gauge = ScoreGauge(112)
        row.addWidget(self.tamper_gauge, 0, Qt.AlignVCenter)
        right = QVBoxLayout()
        right.setSpacing(8)
        self.tamper_chip = Chip("待评估", "neutral", max_chars=28)
        chip_row = QHBoxLayout()
        chip_row.addWidget(self.tamper_chip, 0, Qt.AlignLeft)
        chip_row.addStretch(1)
        right.addLayout(chip_row)
        hint = QLabel(
            "审计项覆盖：自动化控制特征、时区 API 自洽性、OS/TCP/UA 协议栈一致、WebRTC 原生接口自然度、"
            "浏览器 API 原型完整性、语言列表自洽、窗口几何与 TCP 协议栈自然度。"
        )
        hint.setObjectName("Muted")
        hint.setWordWrap(True)
        right.addWidget(hint)
        right.addStretch(1)
        row.addLayout(right, 1)
        head_card.body.addLayout(row)
        lay.addWidget(head_card)

        table_card = Card("审计明细", "逐项检查结论与处理建议")
        self.tbl_tamper = DataTable(["审计项", "结论", "说明"], stretch_col=2)
        self.tbl_tamper.setMinimumHeight(120)
        self.tbl_tamper.rowSelected.connect(self._on_tamper_row)
        table_card.body.addWidget(self.tbl_tamper, 1)
        self.tamper_detail = QLabel("选择任意一行查看完整说明。")
        self.tamper_detail.setObjectName("Muted")
        self.tamper_detail.setWordWrap(True)
        self.tamper_detail.setMinimumHeight(34)
        table_card.body.addWidget(self.tamper_detail)
        lay.addWidget(table_card, 1)
        return page

    # ------------------------------------------------------------------ 修复中心页
    def _build_page_fix(self) -> QWidget:
        page = QWidget()
        page.setObjectName("Page")
        outer = QVBoxLayout(page)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        body = QWidget()
        body.setObjectName("Page")
        scroll.setWidget(body)
        lay = QVBoxLayout(body)
        lay.setContentsMargins(12, 10, 12, 12)
        lay.setSpacing(10)

        fix_card = Card("一键安全修复", "原子写入 · 自动快照 · 保护代理 · 看门狗异常自动回滚")
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)
        for idx, (fid, title) in enumerate(FIX_ORDER):
            card = FixItemCard(fid, title)
            card.toggled.connect(self._update_fix_actions)
            self.fix_cards[fid] = card
            grid.addWidget(card, idx // 2, idx % 2)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        fix_card.body.addLayout(grid)

        ctrl = QHBoxLayout()
        ctrl.setSpacing(10)
        tz_lbl = QLabel("美国时区")
        tz_lbl.setObjectName("FieldLabel")
        ctrl.addWidget(tz_lbl)
        self.tz_combo = QComboBox()
        self.tz_combo.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.tz_combo.setMinimumWidth(150)
        for idx, tz in enumerate(US_TIMEZONES):
            full_label = str(tz["label"])
            # 下拉框内使用紧凑写法（美国西部 · 洛杉矶），完整说明放 tooltip
            head, _, tail = full_label.partition(" (")
            city = tail.rstrip(")").split(" /")[0].strip() if tail else ""
            shown = f"{head} · {city}" if city else head
            self.tz_combo.addItem(shown, tz["id"])
            self.tz_combo.setItemData(idx, full_label, Qt.ToolTipRole)
        ctrl.addWidget(self.tz_combo, 3)

        pwd_lbl = QLabel("本机密码")
        pwd_lbl.setObjectName("FieldLabel")
        ctrl.addWidget(pwd_lbl)
        self.pass_input = QLineEdit()
        self.pass_input.setEchoMode(QLineEdit.Password)
        self.pass_input.setPlaceholderText("本机 sudo 密码")
        self.pass_input.setMinimumWidth(140)
        self.pass_input.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.pass_input.returnPressed.connect(self.run_fix)
        ctrl.addWidget(self.pass_input, 2)

        self.btn_fix = QPushButton("开始安全修复")
        self.btn_fix.setObjectName("Primary")
        self.btn_fix.setEnabled(False)
        self.btn_fix.clicked.connect(self.run_fix)
        ctrl.addWidget(self.btn_fix)

        self.btn_restore = QPushButton("恢复原始基线")
        self.btn_restore.setObjectName("Ghost")
        self.btn_restore.setToolTip("把 IPv6、DNS、WebRTC 策略与系统时区回滚到初始基线快照")
        self.btn_restore.clicked.connect(lambda: self.run_restore("baseline"))
        ctrl.addWidget(self.btn_restore)
        fix_card.body.addLayout(ctrl)

        self.fix_log = QTextEdit()
        self.fix_log.setReadOnly(True)
        self.fix_log.setMinimumHeight(88)
        self.fix_log.setPlaceholderText("修复过程与看门狗校验结果将在此实时显示…")
        fix_card.body.addWidget(self.fix_log, 1)
        lay.addWidget(fix_card, 3)

        snap_card = Card("历史网络快照", "选中快照即可无损回滚，双击行同样触发")
        self.btn_refresh_snaps = QPushButton("刷新")
        self.btn_refresh_snaps.setObjectName("Ghost")
        self.btn_refresh_snaps.clicked.connect(self.refresh_snapshots)
        self.btn_restore_sel = QPushButton("回滚选中快照")
        self.btn_restore_sel.setObjectName("Ghost")
        self.btn_restore_sel.setEnabled(False)
        self.btn_restore_sel.clicked.connect(self._restore_selected_snapshot)
        snap_card.header.addWidget(self.btn_refresh_snaps)
        snap_card.header.addWidget(self.btn_restore_sel)

        self.tbl_snaps = DataTable(["快照 ID", "说明", "创建时间", "原时区"], stretch_col=1)
        self.tbl_snaps.setMinimumHeight(96)
        self.tbl_snaps.rowSelected.connect(self._on_snapshot_row)
        self.tbl_snaps.doubleClicked.connect(self._restore_selected_snapshot)
        snap_card.body.addWidget(self.tbl_snaps, 1)
        lay.addWidget(snap_card, 2)
        return page

    # ------------------------------------------------------------------ 响应式布局
    def _apply_responsive_layout(self, window_width: int) -> None:
        """按窗口宽度自适应：宽 → 双列；中 → 画像页堆叠；窄 → 全部单列并收窄侧栏"""
        if window_width < NARROW_WINDOW_WIDTH:
            mode = "narrow"
        elif window_width < COMPACT_WINDOW_WIDTH:
            mode = "compact"
        else:
            mode = "wide"
        if mode == self._layout_mode:
            return
        self._layout_mode = mode
        narrow = mode == "narrow"

        # 侧栏宽度
        if hasattr(self, "sidebar"):
            self.sidebar.setFixedWidth(SIDEBAR_WIDTH_NARROW if narrow else SIDEBAR_WIDTH)

        # 网络画像页：中/窄都改为纵向堆叠
        stack_profile = mode in ("compact", "narrow")
        grid = self.profile_grid
        for card in (self.profile_basic_card, self.profile_speed_card, self.profile_dnsbl_card):
            grid.removeWidget(card)
        if stack_profile:
            grid.addWidget(self.profile_basic_card, 0, 0, 1, 2)
            grid.addWidget(self.profile_speed_card, 1, 0, 1, 2)
            grid.addWidget(self.profile_dnsbl_card, 2, 0, 1, 2)
        else:
            grid.addWidget(self.profile_basic_card, 0, 0)
            grid.addWidget(self.profile_speed_card, 0, 1)
            grid.addWidget(self.profile_dnsbl_card, 1, 0, 1, 2)

        # 总览页：窄窗口改为单列
        ogrid = self.overview_grid
        overview_cards = (self.verdict_card, self.id_card, self.score_card, self.sc_card, self.todo_card)
        for card in overview_cards:
            ogrid.removeWidget(card)
        if narrow:
            for idx, card in enumerate(overview_cards):
                ogrid.addWidget(card, idx, 0, 1, 2)
        else:
            ogrid.addWidget(self.verdict_card, 0, 0)
            ogrid.addWidget(self.id_card, 0, 1)
            ogrid.addWidget(self.score_card, 1, 0)
            ogrid.addWidget(self.sc_card, 1, 1)
            ogrid.addWidget(self.todo_card, 2, 0, 1, 2)

        # 场景评估页：窄窗口改为单列
        sgrid = self.scenario_grid
        for card in self.scenario_cards:
            sgrid.removeWidget(card)
        if narrow:
            for idx, card in enumerate(self.scenario_cards):
                sgrid.addWidget(card, idx, 0, 1, 2)
        else:
            for idx, card in enumerate(self.scenario_cards):
                sgrid.addWidget(card, idx // 2, idx % 2)
        self._settle_layout()

    def resizeEvent(self, event) -> None:  # noqa: N802
        super().resizeEvent(event)
        width = self.width()
        self._apply_responsive_layout(width)
        # 窄窗口下收敛顶栏信息，保证窗口可以继续拖窄而不被顶栏卡住
        if hasattr(self, "brand_sub"):
            self.brand_sub.setVisible(width >= 900)
        if hasattr(self, "proxy_chip"):
            self.proxy_chip.setVisible(width >= 780)

    # ------------------------------------------------------------------ 设置面板
    def open_settings(self) -> None:
        dialog = SettingsDialog(self)
        dialog.exec_()

    def set_theme_name(self, name: str) -> None:
        if name not in THEMES or name == _UI["theme"]:
            return
        _UI["theme"] = name
        self._refresh_style()
        save_ui_prefs()

    def toggle_theme(self) -> None:
        self.set_theme_name("light" if _UI["theme"] == "dark" else "dark")

    def set_font_px(self, px: int) -> None:
        px = int(px)
        if px == int(_UI["base_px"]):
            return
        _UI["base_px"] = px
        self._refresh_style()
        save_ui_prefs()

    def apply_scale_pref(self, value: float) -> None:
        """设置界面缩放偏好；与当前生效值不同时询问并自动重启界面"""
        previous_pref = float(_UI.get("scale_pref") or 0.0)
        _UI["scale_pref"] = float(value)
        target = resolve_scale(use_env=False)
        active = float(_UI.get("scale_active") or 1.0)
        if abs(target - active) < 0.01:
            save_ui_prefs()
            self._set_status(f"界面缩放已设为 {target * 100:.0f}%（当前已生效）", "good")
            return
        reply = QMessageBox.question(
            self,
            "切换界面缩放",
            f"界面缩放将由 {active * 100:.0f}% 切换到 {target * 100:.0f}%，需要重启界面（约 1 秒）。\n\n"
            "正在进行的检测会被中断，是否继续？",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes,
        )
        if reply != QMessageBox.Yes:
            _UI["scale_pref"] = previous_pref
            return
        self._restart_with_scale(target)

    def _restart_with_scale(self, scale: float) -> None:
        """保存偏好后以新的 QT_SCALE_FACTOR 重启自身（PID 不变，start.sh 的进程跟踪仍然有效）"""
        self._remember_geometry()
        save_ui_prefs()
        os.environ["QT_SCALE_FACTOR"] = f"{scale:g}"
        os.environ["NETPURE_SCALE_APPLIED"] = "1"
        existing = os.environ.get("PYTHONPATH", "")
        os.environ["PYTHONPATH"] = str(BASE_DIR) + (os.pathsep + existing if existing else "")
        try:
            os.chdir(str(BASE_DIR))
            os.execv(sys.executable, [sys.executable, "-m", "app.qt_app"] + sys.argv[1:])
        except OSError as exc:
            self._set_status(f"重启失败：{exc}", "bad")

    def _refresh_style(self) -> None:
        self.setUpdatesEnabled(False)  # 主题 / 字号切换期间挂起重绘，避免中间态反复绘制
        try:
            app = QApplication.instance()
            if app is not None:
                _apply_app_style(app)
            for tbl in self.findChildren(DataTable):
                tbl.apply_style()
            for card in self.findChildren(FixItemCard):
                card.apply_style()
            if self.latest_report:
                self._render_report(self.latest_report, reset_fix=False)
            self._render_log()
            self._set_status(self._status_text, self._status_level)
        finally:
            self.setUpdatesEnabled(True)
            self._settle_layout()
            self.update()

    # ------------------------------------------------------------------ 扫描流程
    def start_scan(self, force_refresh: bool = False, reset_fix_selection: bool = False) -> None:
        if self._busy:
            return
        if self.scan_worker is not None and self.scan_worker.isRunning():
            return
        self._reset_fix_selection = reset_fix_selection
        self._set_busy(True)
        self._set_status("正在并发探测出口 IP、分流、IPv6、DNS 与黑名单…", "info")
        self.pct_lbl.setText("")
        self.progress_bar.setValue(6)

        worker = ScanWorker(force_refresh=force_refresh)
        worker.progress.connect(self._on_scan_progress)
        worker.done.connect(self._on_scan_done)
        worker.failed.connect(self._on_scan_failed)
        self.scan_worker = worker
        worker.start()

    def _on_scan_progress(self, pct: int, msg: str) -> None:
        self.progress_bar.setValue(max(0, min(100, pct)))
        self.pct_lbl.setText(f"{pct}%")
        self._set_status(msg or "正在检测…", "info")

    def _on_scan_failed(self, err: str) -> None:
        self._set_busy(False)
        self._set_status(f"检测失败：{err}", "bad")
        self.pct_lbl.setText("")
        self.progress_bar.setValue(0)
        QMessageBox.warning(self, "检测异常", f"本次检测未能完成：\n\n{err}")

    def _on_scan_done(self, report: Dict[str, Any]) -> None:
        self.latest_report = report
        self.btn_export.setEnabled(True)
        self.progress_bar.setValue(100)
        self.pct_lbl.setText("")
        self._set_busy(False)
        self._render_report(report, reset_fix=self._reset_fix_selection)
        self.refresh_snapshots()
        duration = report.get("duration_s", "—")
        self._set_status(f"检测完成 · 耗时 {duration} 秒 · {report.get('timestamp', '')}", "good")
        QTimer.singleShot(1500, self._idle_progress)

    def _idle_progress(self) -> None:
        if not self._busy:
            self.progress_bar.setValue(0)

    # ------------------------------------------------------------------ 报告渲染
    def _render_report(self, r: Dict[str, Any], reset_fix: bool = False) -> None:
        self.setUpdatesEnabled(False)
        try:
            self._render_report_inner(r, reset_fix)
        finally:
            self.setUpdatesEnabled(True)
            self._settle_layout()
            self.update()

    def _settle_layout(self) -> None:
        """立刻结算尚未处理的布局请求（新建/被移动的控件需要先拿到正确几何再绘制）"""
        try:
            QApplication.sendPostedEvents(None, QEvent.LayoutRequest)
        except (TypeError, RuntimeError):
            pass

    def _render_report_inner(self, r: Dict[str, Any], reset_fix: bool = False) -> None:
        s = r.get("summary") or {}
        rem = r.get("remediation") or {}

        self.gauge.set_value(s.get("score"), str(s.get("grade") or "待检测"), "综合评分")
        self.verdict_title.setText(str(s.get("verdict_title") or "等待检测"))
        self.verdict_desc.setText(str(s.get("verdict_desc") or ""))
        self.ip_lbl.setText(str(s.get("ip") or "—"))
        self.ip_lbl.setToolTip(str(s.get("ip") or ""))

        net_type = str(s.get("network_type") or "未知")
        self.net_type_chip.set_state(net_type, _net_level(net_type))
        dc_conf = s.get("dc_confidence", 0)
        if net_type == "机房":
            dc_level = "bad" if isinstance(dc_conf, (int, float)) and dc_conf >= 75 else "warn"
        elif net_type == "商业宽带":
            dc_level = "warn"
        else:
            dc_level = "good"
        self.dc_chip.set_state(f"机房倾向 {dc_conf}%", dc_level)

        proxy = str(rem.get("proxy") or "")
        if proxy:
            self.proxy_chip.set_state(f"代理保护 · {proxy}", "good", tooltip=f"本地代理：{proxy}")
            self.proxy_chip2.set_state(f"代理 {proxy}", "good", tooltip=f"本地代理：{proxy}")
        else:
            self.proxy_chip.set_state("当前直连", "neutral", tooltip="未检测到本地代理，流量经直连出口")
            self.proxy_chip2.set_state("未检测到本地代理", "neutral")

        bi = r.get("basic_info") or {}
        self.stat_blocks["location"].set_value(s.get("location") or "未知地区")
        self.stat_blocks["isp"].set_value(f"{s.get('isp') or '—'} · {s.get('asn') or '—'}")
        self.stat_blocks["domestic"].set_value(bi.get("domestic_ip") or "未探测到")
        self.stat_blocks["tz"].set_value(bi.get("timezone") or "—")
        self.stat_blocks["duration"].set_value(f"{r.get('duration_s', '—')} 秒")
        self.stat_blocks["scanned"].set_value(r.get("timestamp") or "—")

        self._render_breakdown(s)
        self._render_scenarios(r)
        self._render_todo(rem)
        self._render_local(r)
        self._render_indicators()
        self._render_profile(r)
        self._render_tamper(r)
        self._render_fix_items(r, reset_fix)

    def _render_breakdown(self, s: Dict[str, Any]) -> None:
        deductions = s.get("deductions") or []
        bonuses = s.get("bonuses") or []
        self.ded_chip.set_state(f"{len(deductions)} 项", "bad" if deductions else "good")
        self.bon_chip.set_state(f"{len(bonuses)} 项", "good" if bonuses else "neutral")

        self._clear_layout(self.deduct_box)
        if deductions:
            for d in deductions:
                delta = d.get("delta", 0)
                try:
                    text = f"{float(delta):.1f}".replace(".0", "") if isinstance(delta, (int, float)) else str(delta)
                except (TypeError, ValueError):
                    text = str(delta)
                self.deduct_box.addWidget(
                    DeltaRow(str(d.get("label") or "—"), text, str(d.get("reason") or ""), "bad")
                )
        else:
            self.deduct_box.addWidget(self._empty_label("未发现扣分项，环境表现良好。"))

        self._clear_layout(self.bonus_box)
        if bonuses:
            for b in bonuses:
                delta = b.get("delta", 0)
                try:
                    text = f"+{float(delta):.1f}".replace(".0", "") if isinstance(delta, (int, float)) else str(delta)
                except (TypeError, ValueError):
                    text = str(delta)
                self.bonus_box.addWidget(
                    DeltaRow(str(b.get("label") or "—"), text, str(b.get("reason") or ""), "good")
                )
        else:
            self.bonus_box.addWidget(self._empty_label("暂无加分项。"))

    def _render_scenarios(self, r: Dict[str, Any]) -> None:
        scenarios = r.get("scenarios") or []
        for mini, sc in zip(self.scenario_minis, scenarios):
            mini.set_data(sc)
        for card, sc in zip(self.scenario_cards, scenarios):
            card.set_data(sc)
        if scenarios:
            best = max(scenarios, key=lambda x: x.get("score") or 0)
            worst = min(scenarios, key=lambda x: x.get("score") or 0)
            self.scenario_summary.set_state(
                f"最佳：{best.get('name')} {best.get('score')} 分 · 最弱：{worst.get('name')} {worst.get('score')} 分",
                "info",
                tooltip="场景评分越高代表越适合该用途",
            )
        else:
            self.scenario_summary.set_state("等待检测", "neutral")

    def _render_todo(self, rem: Dict[str, Any]) -> None:
        self._clear_layout(self.todo_box)
        items = rem.get("items") or []
        pending = [i for i in items if i.get("needed")]
        if not pending:
            self.todo_box.addWidget(self._empty_label("当前无需修复，所有检查项均已处于安全状态。"))
            return
        for item in pending:
            level = _severity_level(str(item.get("severity") or ""), True)
            row = QWidget()
            row_lay = QHBoxLayout(row)
            row_lay.setContentsMargins(0, 0, 0, 0)
            row_lay.setSpacing(10)
            dot = QLabel("●")
            dot.setStyleSheet(f"color: {level_color(level)};")
            title = QLabel(str(item.get("title") or "—"))
            title.setObjectName("Value")
            title.setWordWrap(True)
            status = Chip(str(item.get("status_text") or ""), level, max_chars=24)
            row_lay.addWidget(dot, 0, Qt.AlignTop)
            row_lay.addWidget(title, 1)
            row_lay.addWidget(status, 0, Qt.AlignTop)
            self.todo_box.addWidget(row)

    def _render_local(self, r: Dict[str, Any]) -> None:
        tests = r.get("local_tests") or []
        rows = []
        attention = 0
        for t in tests:
            level = str(t.get("level") or "neutral")
            if level in ("bad", "warn"):
                attention += 1
            rows.append(
                {
                    "cells": [
                        t.get("name") or "—",
                        t.get("status") or "—",
                        t.get("delta") or "—",
                        t.get("detail") or "",
                    ],
                    "levels": {1: level, 2: level},
                    "bold": [1],
                    "detail": str(t.get("detail") or ""),
                }
            )
        self.tbl_local.set_rows(rows)
        self.local_count.set_state(f"{len(tests)} 项 · 关注 {attention} 项", "warn" if attention else "good",
                                   tooltip="关注项指 warn / bad 级别的实测项目")
        self.local_detail.setText("选择任意一行查看完整实测详情。" if tests else "等待检测…")

    def _render_indicators(self) -> None:
        if not self.latest_report:
            return
        indicator_list = self.latest_report.get("indicators") or []
        flt = self.filter_combo.currentData() or "all"
        if flt == "issue":
            shown = [i for i in indicator_list if str(i.get("status")) != "good"]
        elif flt == "good":
            shown = [i for i in indicator_list if str(i.get("status")) == "good"]
        else:
            shown = list(indicator_list)
        rows = []
        for ind in shown:
            level = str(ind.get("status") or "neutral")
            rows.append(
                {
                    "cells": [
                        ind.get("name") or "—",
                        ind.get("value") or "—",
                        ind.get("delta") or "—",
                        ind.get("detail") or "",
                    ],
                    "levels": {1: level, 2: level},
                    "bold": [1],
                    "detail": str(ind.get("detail") or ""),
                }
            )
        self.tbl_indicators.set_rows(rows)
        issue_cnt = sum(1 for i in indicator_list if str(i.get("status")) != "good")
        self.ind_count.set_state(
            f"{len(shown)}/{len(indicator_list)} 项 · 关注 {issue_cnt}",
            "warn" if issue_cnt else "good",
            tooltip=f"按当前筛选条件显示 {len(shown)} 项，共 {len(indicator_list)} 项，其中 {issue_cnt} 项需要关注",
        )
        self.ind_detail.setText("选择任意一行查看完整说明。" if shown else "当前筛选条件下没有指标。")

    def _render_profile(self, r: Dict[str, Any]) -> None:
        bi = r.get("basic_info") or {}
        is_native = bi.get("is_native_ip")
        native_text = "原生 IP" if is_native is True else ("广播 IP" if is_native is False else "待确认")
        native_level = "good" if is_native is True else ("warn" if is_native is False else "neutral")
        rpki = str(bi.get("rpki") or "unknown")
        rpki_text = {"valid": "有效", "invalid": "无效"}.get(rpki, "未配置")
        rpki_level = "good" if rpki == "valid" else ("bad" if rpki == "invalid" else "neutral")
        ptr = str(bi.get("ptr") or "无")
        kv = [
            ("国外出口 IP", bi.get("ip") or "—", "neutral"),
            ("国内直连 IP", bi.get("domestic_ip") or "未探测到", "neutral"),
            ("地理位置", bi.get("location") or "—", "neutral"),
            ("坐标", bi.get("coords") or "—", "neutral"),
            ("IP 归属时区", bi.get("timezone") or "—", "neutral"),
            ("运营商 / ASN", bi.get("isp_asn") or "—", "neutral"),
            ("AS 名称", bi.get("as_name") or "—", "neutral"),
            ("BGP 前缀", bi.get("prefix") or "—", "neutral"),
            ("RPKI 路由签名", rpki_text, rpki_level),
            ("PTR 反向解析", ptr, "good" if ptr not in ("无", "", "—") else "warn"),
            ("RDAP 注册地", bi.get("asn_country") or "—", "neutral"),
            ("原生 / 广播判定", native_text, native_level),
            ("ASN 注册日期", bi.get("asn_registered") or "—", "neutral"),
            (
                "AS 宣告前缀数",
                str(bi.get("announced_v4_prefixes")) if bi.get("announced_v4_prefixes") is not None else "—",
                "neutral",
            ),
            ("机房倾向", f"{bi.get('dc_confidence', '—')}%", "neutral"),
        ]
        basic_rows = [{"cells": [k, str(v)], "levels": {1: lvl}, "bold": [1], "detail": ""} for k, v, lvl in kv]
        self.tbl_basic.set_rows(basic_rows)

        sp = r.get("speed_detail") or {}
        speed_rows: List[Dict[str, Any]] = []
        for group_key, group_name in (("cn", "国内直连"), ("global", "国外代理"), ("services", "主流服务")):
            for item in sp.get(group_key) or []:
                reachable = bool(item.get("reachable"))
                latency = item.get("latency_ms")
                if reachable and isinstance(latency, (int, float)):
                    text = f"{latency} ms"
                    level = "good" if latency <= 150 else ("warn" if latency <= 320 else "bad")
                else:
                    text = "不可达"
                    level = "bad"
                speed_rows.append(
                    {
                        "cells": [item.get("name") or "—", item.get("category") or group_name, text],
                        "levels": {2: level},
                        "bold": [2],
                        "detail": "",
                    }
                )
        self.tbl_speed.set_rows(speed_rows)
        self._render_dnsbl(r)

    def _render_dnsbl(self, r: Dict[str, Any]) -> None:
        d = r.get("dnsbl_detail") or {}
        details = d.get("details") or []
        listed = d.get("listed_count", 0)
        self.dnsbl_summary.set_state(
            f"已核验 {d.get('checked', 0)} 项 · 命中 {listed} 项",
            "bad" if listed else "good",
            tooltip="命中黑名单会显著影响邮件送达与账号风控评定",
        )
        self._clear_layout(self.dnsbl_grid)
        if not details:
            self.dnsbl_grid.addWidget(
                self._empty_label("本次未取得黑名单明细（通常为 IP 非 IPv4 或查询超时），可重新检测后再查看。"),
                0, 0, 1, 4,
            )
            return
        for idx, item in enumerate(details):
            is_listed = bool(item.get("listed"))
            chip = Chip(
                str(item.get("label") or item.get("zone") or "—"),
                "bad" if is_listed else "good",
                tooltip=f"{item.get('zone', '')} · {'已收录' if is_listed else '未收录'}",
                max_chars=20,
            )
            self.dnsbl_grid.addWidget(chip, idx // 4, idx % 4, Qt.AlignLeft | Qt.AlignVCenter)
        for c in range(4):
            self.dnsbl_grid.setColumnStretch(c, 1)

    def _render_tamper(self, r: Dict[str, Any]) -> None:
        at = r.get("anti_tamper") or {}
        score = at.get("score")
        level = str(at.get("level") or "neutral")
        label = str(at.get("label") or "待评估")
        self.tamper_gauge.set_value(score, label.split(" · ")[0], "真实度评分")
        self.tamper_chip.set_state(label, level, tooltip=label)
        rows = []
        for chk in at.get("checks") or []:
            lvl = str(chk.get("status") or "neutral")
            rows.append(
                {
                    "cells": [chk.get("name") or "—", chk.get("value") or "—", chk.get("detail") or ""],
                    "levels": {1: lvl},
                    "bold": [1],
                    "detail": str(chk.get("detail") or ""),
                }
            )
        self.tbl_tamper.set_rows(rows)
        self.tamper_detail.setText("选择任意一行查看完整说明。" if rows else "等待检测…")

    def _render_fix_items(self, r: Dict[str, Any], reset_fix: bool) -> None:
        rem = r.get("remediation") or {}
        for item in rem.get("items") or []:
            fid = str(item.get("id") or "")
            card = self.fix_cards.get(fid)
            if card is None:
                continue
            title = str(item.get("title") or fid)
            short_title = FIX_SHORT_TITLES.get(fid, title)
            card.set_title(short_title, tooltip=title)
            level = _severity_level(str(item.get("severity") or ""), bool(item.get("needed")))
            status_full = str(item.get("status_text") or "")
            card.set_status(_shorten(status_full, FIX_STATUS_MAX_CHARS), level, tooltip=status_full)
            desc_full = str(item.get("action_desc") or "")
            card.set_desc(desc_full, tooltip=desc_full)
            if reset_fix:
                card.set_checked(bool(item.get("needed")), notify=False)
        if reset_fix:
            rec_tz = str(rem.get("recommended_tz") or DEFAULT_US_TIMEZONE)
            idx = self.tz_combo.findData(rec_tz)
            if idx >= 0:
                self.tz_combo.setCurrentIndex(idx)
        self._update_fix_actions()

    def _render_log(self) -> None:
        if self._log_lines:
            self.fix_log.setHtml(self._log_html())

    # ------------------------------------------------------------------ 小工具
    def _empty_label(self, text: str) -> QLabel:
        lbl = QLabel(text)
        lbl.setObjectName("Muted")
        lbl.setWordWrap(True)
        return lbl

    def _clear_layout(self, layout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.setParent(None)
                widget.deleteLater()
            else:
                child = item.layout()
                if child is not None:
                    self._clear_layout(child)
                    child.setParent(None)

    def _set_status(self, text: str, level: str = "neutral") -> None:
        self._status_text = text
        self._status_level = level
        if level in ("good", "warn", "bad", "info"):
            self.status_lbl.setStyleSheet(f"color: {level_color(level)};")
        else:
            self.status_lbl.setStyleSheet("")
        self.status_lbl.setText(text or "就绪")

    def _copy_ip(self) -> None:
        ip = self.ip_lbl.text().strip()
        if not ip or ip == "—":
            return
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(ip)
            self._set_status(f"已复制出口 IP：{ip}", "info")

    # ------------------------------------------------------------------ 表格联动
    def _on_local_row(self, row: int) -> None:
        text = self.tbl_local.row_detail(row) if row >= 0 else ""
        self.local_detail.setText(text or "选择任意一行查看完整实测详情。")

    def _on_indicator_row(self, row: int) -> None:
        text = self.tbl_indicators.row_detail(row) if row >= 0 else ""
        self.ind_detail.setText(text or "选择任意一行查看完整说明。")

    def _on_tamper_row(self, row: int) -> None:
        text = self.tbl_tamper.row_detail(row) if row >= 0 else ""
        self.tamper_detail.setText(text or "选择任意一行查看完整说明。")

    def _on_snapshot_row(self, row: int) -> None:
        if not self._busy:
            self.btn_restore_sel.setEnabled(row >= 0 and self.tbl_snaps.rowCount() > 0)

    def _selected_snapshot_id(self) -> Optional[str]:
        row = self.tbl_snaps.selected_row_index()
        if row < 0:
            return None
        item = self.tbl_snaps.item(row, 0)
        if item is None:
            return None
        return item.text().replace("（原始基线）", "").strip() or None

    # ------------------------------------------------------------------ 忙碌状态
    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for btn in (self.btn_scan, self.btn_fix, self.btn_restore, self.btn_restore_sel, self.btn_watchdog):
            btn.setEnabled(not busy)
        self.pass_input.setEnabled(not busy)
        self.tz_combo.setEnabled(not busy)
        self.filter_combo.setEnabled(not busy)
        for card in self.fix_cards.values():
            card.set_locked(busy)
        if not busy:
            self._update_fix_actions()

    def _update_fix_actions(self) -> None:
        if self._busy:
            self.btn_fix.setEnabled(False)
            return
        self.btn_fix.setEnabled(any(card.is_checked() for card in self.fix_cards.values()))
        self.btn_restore.setEnabled(True)
        self.btn_restore_sel.setEnabled(self.tbl_snaps.selected_row_index() >= 0)

    # ------------------------------------------------------------------ 修复 / 回滚 / 体检
    def run_watchdog(self) -> None:
        if self._busy:
            return
        self.btn_watchdog.setEnabled(False)
        self.btn_watchdog.setText("体检中…")
        worker = WatchdogWorker()
        worker.done.connect(self._on_watchdog_done)
        worker.failed.connect(self._on_watchdog_failed)
        self.watchdog_worker = worker
        worker.start()

    def _reset_watchdog_button(self) -> None:
        self.btn_watchdog.setEnabled(not self._busy)
        self.btn_watchdog.setText("网络体检")

    def _on_watchdog_done(self, health: Dict[str, Any]) -> None:
        self._reset_watchdog_button()
        summary = _watchdog_summary(health)
        healthy = bool(health.get("healthy"))
        self._set_status(f"网络体检 · {summary}", "good" if healthy else "warn")
        proxy_line = health.get("proxy") or "未检测到"
        if health.get("proxy_alive") and health.get("proxy_latency_ms") is not None:
            proxy_line = f"{proxy_line}（可达 {health.get('proxy_latency_ms')} ms）"
        dns_line = "正常" if health.get("dns_ok") else "异常"
        if health.get("dns_ok") and health.get("dns_latency_ms") is not None:
            dns_line = f"正常（{health.get('dns_latency_ms')} ms）"
        QMessageBox.information(
            self,
            "网络看门狗实时体检",
            f"默认路由：{'正常' if health.get('has_default_route') else '异常'}\n"
            f"本地代理：{proxy_line}\n"
            f"DNS 解析：{dns_line}",
        )

    def _on_watchdog_failed(self, err: str) -> None:
        self._reset_watchdog_button()
        self._set_status(f"网络体检失败：{err}", "bad")
        QMessageBox.warning(self, "网络体检异常", err)

    def run_fix(self) -> None:
        if self._busy:
            return
        actions = [fid for fid, card in self.fix_cards.items() if card.is_checked()]
        if not actions:
            QMessageBox.warning(self, "未选择修复项", "请至少勾选一项需要修复的内容（点击卡片即可勾选）。")
            return
        password = self.pass_input.text().strip()
        if not password:
            QMessageBox.warning(self, "需要本机密码", "请输入本机 sudo 密码后再执行修复。")
            self.pass_input.setFocus()
            return
        label = "、".join(ACTION_LABELS.get(a, a) for a in actions)
        self._set_busy(True)
        self._set_status(f"正在备份快照并修复：{label}", "info")
        self._set_log([(f"正在校验 sudo 权限、创建网络快照并修复：{label}", "info")])
        worker = FixWorker(password, actions, str(self.tz_combo.currentData() or DEFAULT_US_TIMEZONE))
        worker.done.connect(self._on_fix_done)
        worker.failed.connect(self._on_fix_failed)
        self.fix_worker = worker
        worker.start()

    def _on_fix_failed(self, err: str) -> None:
        self._set_busy(False)
        self._set_status(f"修复流程异常：{err}", "bad")
        self._set_log([("修复流程异常中断", "bad"), (err, "bad")])
        QMessageBox.warning(self, "修复异常", f"修复流程未能完成：\n\n{err}")

    def _on_fix_done(self, res: Dict[str, Any]) -> None:
        self._set_busy(False)
        lines: List[Tuple[str, str]] = []
        if res.get("error"):
            lines.append((f"✗ {res['error']}", "bad"))
        elif res.get("auto_rolled_back"):
            lines.append(("⚠ 看门狗检测到连通性异常，已自动回滚至修复前快照", "warn"))
        else:
            lines.append((f"✓ 修复流程完成 · 快照 {res.get('snapshot_id', '—')}", "good"))
        for item in res.get("results") or []:
            ok = bool(item.get("ok"))
            action = ACTION_LABELS.get(str(item.get("action")), str(item.get("action")))
            lines.append((f"{'✓' if ok else '✗'} {action} · {item.get('message', '')}", "good" if ok else "bad"))
        post = res.get("post_health") or {}
        if post:
            lines.append((f"看门狗 · {_watchdog_summary(post)}", "good" if post.get("healthy") else "warn"))
        self._set_log(lines)

        auth_passed = bool(res.get("ok")) or bool(res.get("results"))
        if auth_passed:
            self.pass_input.clear()
        if res.get("error"):
            # 修复未真正执行（如密码错误），系统配置没有任何改动，因此不触发复检，
            # 保持错误状态与日志可见，避免刚弹出的错误提示被“正在探测”覆盖。
            self._set_status("修复未执行，请检查密码与 sudo 权限", "bad")
            self.refresh_snapshots()
            QMessageBox.warning(self, "修复未执行", str(res.get("error")))
            return
        self._set_status("修复流程完成，正在重新检测验证效果…", "good" if res.get("ok") else "warn")
        self.refresh_snapshots()
        self.start_scan(force_refresh=True, reset_fix_selection=True)

    def run_restore(self, snap_id: Optional[str]) -> None:
        if self._busy or not snap_id:
            return
        password = self.pass_input.text().strip()
        if not password:
            QMessageBox.warning(self, "需要本机密码", "请先输入本机 sudo 密码再执行回滚。")
            self.pass_input.setFocus()
            return
        reply = QMessageBox.question(
            self,
            "确认无损回滚",
            f"确定把 IPv6 / DNS / WebRTC 策略与系统时区回滚到快照：\n\n{snap_id}\n\n回滚不会影响当前代理运行。",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        self._set_busy(True)
        self._set_status(f"正在回滚到快照 {snap_id}…", "info")
        self._set_log([(f"正在无损回滚到快照：{snap_id}", "info")])
        worker = RestoreWorker(password, snap_id)
        worker.done.connect(self._on_restore_done)
        worker.failed.connect(self._on_restore_failed)
        self.restore_worker = worker
        worker.start()

    def _on_restore_failed(self, err: str) -> None:
        self._set_busy(False)
        self._set_status(f"回滚异常：{err}", "bad")
        self._set_log([("回滚流程异常中断", "bad"), (err, "bad")])
        QMessageBox.warning(self, "回滚异常", f"回滚流程未能完成：\n\n{err}")

    def _on_restore_done(self, res: Dict[str, Any]) -> None:
        self._set_busy(False)
        if not res.get("ok"):
            err = str(res.get("error") or "未知错误")
            self._set_log([(f"✗ 回滚失败 · {err}", "bad")])
            self._set_status("回滚失败", "bad")
            QMessageBox.warning(self, "回滚失败", err)
            return
        lines: List[Tuple[str, str]] = [(f"✓ 已回滚至快照 {res.get('snapshot_id', '—')}", "good")]
        for step in res.get("steps") or []:
            lines.append((f"  · {step}", "neutral"))
        post = res.get("post_health") or {}
        if post:
            lines.append((f"看门狗 · {_watchdog_summary(post)}", "good" if post.get("healthy") else "warn"))
        self._set_log(lines)
        self.pass_input.clear()
        self._set_status("回滚完成，正在重新检测验证…", "good")
        self.start_scan(force_refresh=True, reset_fix_selection=True)

    def _restore_selected_snapshot(self, *_args: Any) -> None:
        snap_id = self._selected_snapshot_id()
        if not snap_id:
            QMessageBox.information(self, "未选择快照", "请先在快照列表中选中一行，再执行回滚。")
            return
        self.run_restore(snap_id)

    # ------------------------------------------------------------------ 日志
    def _set_log(self, lines: List[Tuple[str, str]]) -> None:
        self._log_lines = list(lines)
        self.fix_log.setHtml(self._log_html())

    def _log_html(self) -> str:
        parts = []
        for text, level in self._log_lines:
            color = level_color(level) if level in ("good", "warn", "bad", "info") else _t()["text"]
            parts.append('<div style="color:%s; white-space:pre-wrap;">%s</div>' % (color, html_escape(str(text))))
        if not parts:
            return ""
        return '<div style="white-space:pre-wrap;">' + "".join(parts) + "</div>"

    # ------------------------------------------------------------------ 快照 / 导出
    def refresh_snapshots(self) -> None:
        try:
            snaps = list_snapshots()
        except Exception as exc:  # 快照目录不可读时不阻断界面
            snaps = []
            self._set_status(f"读取快照失败：{exc}", "warn")
        rows = []
        for s in snaps:
            sid = str(s.get("id") or "")
            is_baseline = sid == "baseline"
            rows.append(
                {
                    "cells": [
                        "baseline（原始基线）" if is_baseline else sid,
                        s.get("label") or "—",
                        s.get("created_at") or "—",
                        s.get("timezone") or "—",
                    ],
                    "levels": {0: "info" if is_baseline else "neutral"},
                    "bold": [0],
                    "detail": "",
                }
            )
        self.tbl_snaps.set_rows(rows)
        self._update_fix_actions()

    def export_json(self) -> None:
        if not self.latest_report:
            return
        stamp = str(self.latest_report.get("timestamp") or "report").replace(" ", "_").replace(":", "")
        path, _ = QFileDialog.getSaveFileName(self, "导出检测报告", f"netpure-report-{stamp}.json", "JSON (*.json)")
        if not path:
            return
        try:
            Path(path).write_text(json.dumps(self.latest_report, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            self._set_status(f"导出失败：{exc}", "bad")
            QMessageBox.warning(self, "导出失败", f"无法写入文件：\n\n{path}\n\n{exc}")
            return
        self._set_status(f"报告已导出：{path}", "good")

    # ------------------------------------------------------------------ 关闭处理
    def _remember_geometry(self) -> None:
        geo = self.geometry()
        _UI["geometry"] = [int(geo.x()), int(geo.y()), int(geo.width()), int(geo.height())]

    def closeEvent(self, event) -> None:  # noqa: N802
        self._remember_geometry()
        save_ui_prefs()
        self.pass_input.clear()
        for worker in (self.scan_worker, self.fix_worker, self.restore_worker, self.watchdog_worker):
            if worker is None or not worker.isRunning():
                continue
            for sig_name in ("progress", "done", "failed"):
                sig = getattr(worker, sig_name, None)
                if sig is None:
                    continue
                try:
                    sig.disconnect()
                except (TypeError, RuntimeError):
                    pass
            try:
                worker.requestInterruption()
            except RuntimeError:
                pass
            if not worker.wait(1200):
                _ORPHAN_THREADS.append(worker)
        event.accept()


# ======================================================================================
# 入口
# ======================================================================================


def main() -> None:
    ensure_dirs()
    load_ui_prefs()
    # 界面缩放必须在 QApplication 之前确定：Qt5 的自动高分屏缩放会把 250% 桌面取整成 300%，
    # 导致窗口巨大、超出屏幕且软件渲染卡顿，因此这里改用精确的 QT_SCALE_FACTOR。
    configure_scale_before_app()
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)

    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    _init_fonts()
    _apply_app_style(app)

    # 信号安全退出：只置标志位，由主线程定时器轮询退出，避免在信号回调中操作 GUI
    stop_requested = {"flag": False}

    def _request_stop(*_args: Any) -> None:
        stop_requested["flag"] = True

    signal.signal(signal.SIGINT, _request_stop)
    signal.signal(signal.SIGTERM, _request_stop)

    watcher = QTimer()
    watcher.timeout.connect(lambda: app.quit() if stop_requested["flag"] else None)
    watcher.start(200)

    window = NetPureWindow()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
