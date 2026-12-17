# NetPure · 网络纯净度检测与无损安全修复工具

精简、高速的本地网络纯净度检测与安全修复软件：检测与修复内核零第三方依赖（仅用 Python 3 标准库与 Linux 系统命令），
界面提供**原生 PyQt5 桌面客户端**（默认）与**内置 Web 控制台**（无桌面或未装 PyQt5 时自动回退），支持任意 Python 3 / Conda / venv 环境直接运行。

---

## 适用系统与支持范围

NetPure 面向 **Linux** 系统设计，依赖 `ip`、`sysctl`、`systemd`（`timedatectl` / `systemctl` / `resolvectl`）与 `/proc` 文件系统：

| 系统 / 环境 | 检测功能 | 一键修复与回滚 | 推荐运行模式 | 说明 |
|---|---|---|---|---|
| **Ubuntu 20.04+ / Debian 11+**（桌面版） | 完全支持 | 完全支持 | `--qt`（默认）或 `--web` | 完整支持全部检测、PyQt5 桌面端与无损修复 |
| **Arch / Manjaro / Fedora / RHEL 系**（桌面版） | 完全支持 | 完全支持 | `--qt`（默认）或 `--web` | 需安装 `curl`、`dig`、`iproute2` 等系统命令 |
| **Linux 服务器 / 无头终端（SSH）** | 完全支持 | 完全支持 | `--web`（自动回退） | 通过 SSH 端口转发本地浏览器访问 `127.0.0.1:18080` |
| **WSL2 (Linux)** | 部分支持 | 部分支持 | `--web` | 网络探测可用；未启用 systemd 时 DNS/时区修复会安全跳过 |
| **macOS / Windows（原生）** | 不支持 | 不支持 | — | 强依赖 Linux `/proc`、`iproute2`、`sysctl` 与 `systemd` |

> **权限说明**：全部**检测功能均不需要 root 权限**；仅在执行「一键修复」或「快照回滚」时通过 `sudo` 请求本机管理员密码，密码仅用于当次提权验证，绝不写入日志或配置文件。

---

## 环境要求与安装

### 1. 系统依赖（Linux）

| 命令 | Debian / Ubuntu 包 | Fedora / RHEL 包 | Arch 包 | 用途 |
|---|---|---|---|---|
| `curl` | `curl` | `curl` | `curl` | 出口 IP、地理/ASN 情报、国内外测速与服务连通性 |
| `dig` | `dnsutils` | `bind-utils` | `bind` | DNS 泄漏检测、16 项 DNSBL 黑名单核验 |
| `ip` | `iproute2` | `iproute` | `iproute2` | 默认路由、网卡地址（IPv6 旁路判定）与看门狗体检 |
| `sysctl` | `procps` | `procps-ng` | `procps-ng` | IPv6 内核开关读写（修复与快照回滚） |
| `timedatectl` / `systemctl` | `systemd` | `systemd` | `systemd` | 时区锁定、`systemd-resolved` 状态查询与重载 |
| `install` / `sudo` / `flock` | `coreutils` `sudo` `util-linux` | 同左 | 同左 | 原子写入策略文件、提权、防重复启动 |
| `xrdb`（可选） | `x11-xserver-utils` | `xrdb` | `xorg-xrdb` | 读取 `Xft.dpi`，自动匹配高分屏缩放 |
| `xdg-open`（可选） | `xdg-utils` | `xdg-utils` | `xdg-utils` | 仅 Web 模式自动打开默认浏览器 |

常见发行版一键安装系统依赖：

```bash
# Ubuntu / Debian
sudo apt update && sudo apt install -y curl dnsutils iproute2 procps x11-xserver-utils

# Fedora / CentOS / RHEL
sudo dnf install -y curl bind-utils iproute procps-ng xrdb

# Arch Linux / Manjaro
sudo pacman -S --needed curl bind iproute2 procps-ng xorg-xrdb
```

### 2. Python 依赖

- **Python 3.7+**（推荐 3.8+）：核心检测、评分、修复与 Web 控制台**零第三方依赖**。
- **PyQt5 >= 5.15（仅桌面客户端需要）**：可通过 `requirements.txt` 或系统包管理器安装。

```bash
# 方式 A：使用 pip / 虚拟环境 / Conda 安装（推荐）
pip install -r requirements.txt

# 方式 B：Ubuntu / Debian 直接安装系统级 PyQt5（无需 pip）
sudo apt install -y python3-pyqt5
```

> 若仅使用 Web 控制台模式（`./start.sh --web`），可跳过 `pip install -r requirements.txt`，直接运行即可。

---

## 快速开始与使用演示

### 基础启动与管理

```bash
# 1. 赋予脚本可执行权限（首次克隆后如无执行权限）
chmod +x start.sh status.sh stop.sh

# 2. 默认启动（检测到桌面环境且已装 PyQt5 时启动 Qt 桌面客户端，否则自动回退 Web 控制台）
./start.sh

# 3. 查看运行状态（显示模式、PID、内存占用与日志路径）
./status.sh

# 4. 优雅关闭（自动清理残留进程）
./stop.sh
```

### 常用启动选项

```bash
# 强制启动原生 PyQt5 桌面客户端
./start.sh --qt

# 强制启动本地 Web 控制台（默认监听 http://127.0.0.1:18080 并自动打开浏览器）
./start.sh --web

# Web 模式自定义监听端口，且不自动打开浏览器（适合服务器/SSH 场景）
./start.sh --web --host 127.0.0.1 --port 18080 --no-browser

# 指定 Conda 环境启动
./start.sh --env base
# 或通过环境变量指定
CONDA_ENV=my_env ./start.sh

# 临时指定桌面端高分屏缩放倍率（也可在桌面端右上角「设置」中永久调整）
NETPURE_SCALE=1.5 ./start.sh --qt

# 查看脚本完整帮助
./start.sh --help
```

### 远程 Linux 服务器（SSH）使用示例

```bash
# 1. 在远程服务器上以 Web 模式启动
./start.sh --web --no-browser

# 2. 在本机建立 SSH 端口转发
ssh -L 18080:127.0.0.1:18080 user@your-server-ip

# 3. 在本机浏览器打开
# http://127.0.0.1:18080
```

### 环境变量配置（可选）

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `NETPURE_HOST` | `127.0.0.1` | Web 模式默认监听地址 |
| `NETPURE_PORT` | `18080` | Web 模式默认监听端口 |
| `NETPURE_US_TIMEZONE` | `America/Los_Angeles` | 一键修复默认锁定的美国时区 |
| `NETPURE_SCALE` | 自动检测 `Xft.dpi` | 桌面端强制界面缩放倍率（如 `1.25`、`1.5`、`2.0`） |
| `CONDA_ENV` / `NETPURE_CONDA_ENV` | 空 | 指定用于启动的 Conda 环境名称 |
| `HTTPS_PROXY` / `HTTP_PROXY` | 自动探测常见本地端口 | 代理地址（未设置时自动扫描 7890/7897/10808 等端口） |

---

## 核心功能

1. **全面纯净度评分与 6 大场景评估**
   - 综合评分（0–100 · S/A/B/C/D/F 级）及加扣分明细
   - 6 大适用场景独立评分：流媒体访问、AI 服务、网站人机验证、账号注册与支付、直连发邮件、社交媒体
2. **深度泄漏与指纹检测**
   - **WebRTC 泄漏**：浏览器原生 STUN ICE（Web 模式）与纯 Python RFC 5389 UDP STUN（桌面模式）实时捕获与比对
   - **IPv6 旁路泄漏**：内核状态、全局网卡地址及直连/代理双路 IPv6 探测
   - **DNS 解析泄漏**：本机解析器、DoT 加密状态、代理 Fake-IP 与递归解析器归属检测
   - **国内外分流与连通性**：国内 4 站直连 + 国外 4 站 + 8 项主流服务并发测速
   - **IP/ASN 画像与 16 项黑名单**：多源定位、机房/住宅识别、PTR 反向解析、RDAP 原生/广播判定、RIPE RPKI 路由签名、16 项公开 DNSBL 并发核验
   - **防篡改真实度审计**：检测 WebDriver、时区自洽性、OS/TCP/UA 协议栈一致性及原生 API 原型完整性
3. **无损安全一键修复（不损网 · 保代理 · 固定美国时区 · 可回滚）**
   - 修复前自动保存完整网络快照（含初始原始基线 `baseline`）至本地 `data/backups/`
   - **WebRTC 修复**：为 Chrome / Chromium / Brave / Edge / Firefox 原子写入官方防泄漏策略（`disable_non_proxied_udp`）
   - **IPv6 修复**：通过 `/etc/sysctl.d/99-netpure-disable-ipv6.conf` 禁用外网 IPv6，同时强制保留 `lo (::1)` 防止本地代理及服务异常
   - **DNS 修复**：对 `systemd-resolved` 以 drop-in 方式启用 DoT 加密并关闭 LLMNR/mDNS，修改后自动执行 DNS 与代理看门狗自检，异常秒级自动回滚
   - **美国时区固定**：支持一键同步并锁定美西/美东/美中等美国时区
   - **一键回滚**：随时可恢复至任意历史快照或初始原始网络基线

---

## 桌面端特性（PyQt5 原生客户端）

主界面为纯原生 Qt 桌面客户端（`app/qt_app.py`，不使用任何 HTML / WebView 组件）：

- **「设置」按钮（顶栏，或 `Ctrl+,`）**：统一管理主题（深色/浅色，支持 `Ctrl+T` 切换）、字号（标准/较大/特大）、界面缩放与窗口大小，配置自动持久化到 `data/ui_state.json`。
- **响应式窗口布局**：启动时按屏幕可用区域自动计算最佳尺寸并居中，窗口可自由缩放（最小 560×400），变窄时自动单列降级。
- **侧边导航 + 卡片式分区**：总览、场景评估、本机实测、详细指标、网络画像、防篡改审计、修复中心。
- **流畅与健壮**：全部耗时探测与修复任务运行在后台工作线程中，界面不卡顿、退出时安全中断回收。

---

## 目录结构

```text
network_safety/
├── app/
│   ├── __init__.py       # 版本号定义
│   ├── config.py         # 全局配置、测试目标与本地代理自动探测
│   ├── probes.py         # 高并发防卡死网络探测引擎
│   ├── scoring.py        # 综合评分、防篡改审计与 6 大场景评估
│   ├── remediator.py     # 事务型无损安全修复与快照回滚引擎
│   ├── qt_app.py         # PyQt5 原生桌面客户端
│   └── server.py         # 本地 HTTP API 与静态 Web 控制台服务
├── web/                  # 内置 Web 控制台静态资源（HTML / CSS / JS）
├── start.sh              # 启动脚本（自动选择 Qt / Web 模式与 Conda 环境）
├── status.sh             # 运行状态查询脚本
├── stop.sh               # 优雅停止脚本
├── requirements.txt      # Python 依赖清单
├── .gitignore            # Git 忽略规则（自动排除日志、快照、缓存与隐私数据）
├── LICENSE               # MIT 开源协议
└── README.md             # 项目说明与使用指南
```

> **隐私与安全提示**：运行过程中产生的 `logs/`、`run/`、`data/`（含本机网络快照与界面配置）以及导出的 `netpure_report*.json` 均已加入 `.gitignore`，不会被提交到 Git 仓库。

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
