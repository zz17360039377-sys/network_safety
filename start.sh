#!/usr/bin/env bash
set -euo pipefail

# NetPure 启动脚本：默认优先启动 PyQt5 原生桌面客户端（深/浅双主题），--web 可切换内置 Web 控制台
# 支持自由选择 Conda 环境、flock 防重复启动、端口冲突检测与日志轮转
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="${SCRIPT_DIR}/run"
LOG_DIR="${SCRIPT_DIR}/logs"
PID_FILE="${RUN_DIR}/netpure.pid"
MODE_FILE="${RUN_DIR}/netpure.mode"
LOCK_FILE="${RUN_DIR}/netpure.lock"
LOG_FILE="${LOG_DIR}/netpure.log"

HOST="${NETPURE_HOST:-127.0.0.1}"
PORT="${NETPURE_PORT:-18080}"
CONDA_ENV="${CONDA_ENV:-${NETPURE_CONDA_ENV:-}}"
MODE="auto"   # auto | qt | web
OPEN_BROWSER=1

usage() {
  cat <<EOF
用法: ./start.sh [选项]
选项:
  --qt              强制启动 PyQt5 原生桌面客户端（深/浅双主题，零卡顿）
  --web             强制启动本地 Web 控制台兼容模式
  --env <名称>      指定要使用的 Conda 环境名（也可用环境变量 CONDA_ENV=...）
  --port <端口>     Web 模式监听端口（默认: 18080）
  --host <地址>     Web 模式监听地址（默认: 127.0.0.1）
  --no-browser      Web 模式启动后不自动打开浏览器
  -h, --help        显示帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --qt)
      MODE="qt"
      shift
      ;;
    --web)
      MODE="web"
      shift
      ;;
    --env)
      CONDA_ENV="${2:-}"
      shift 2
      ;;
    --port)
      PORT="${2:-18080}"
      shift 2
      ;;
    --host)
      HOST="${2:-127.0.0.1}"
      shift 2
      ;;
    --no-browser)
      OPEN_BROWSER=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[错误] 未知参数: $1"
      usage
      exit 1
      ;;
  esac
done

mkdir -p "${RUN_DIR}" "${LOG_DIR}"

# 1. flock 防并发重复启动
exec 9>"${LOCK_FILE}"
if ! flock -n 9; then
  echo "[提示] 另一个 NetPure 启动流程正在进行中，请稍候。"
  exit 0
fi

is_netpure_pid() {
  local pid="$1"
  [[ -n "${pid}" && -d "/proc/${pid}" ]] || return 1
  local state
  state="$(awk '/^State:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || echo "")"
  [[ -n "${state}" && "${state}" != "Z" ]] || return 1
  tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null | grep -qE "app\.(qt_app|server)"
}

# 2. 防重复启动检查
if [[ -f "${PID_FILE}" ]]; then
  OLD_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
  if is_netpure_pid "${OLD_PID}"; then
    OLD_MODE="$(cat "${MODE_FILE}" 2>/dev/null || echo "unknown")"
    echo "[NetPure] 程序已在运行中 (PID=${OLD_PID}, 模式=${OLD_MODE})，无需重复启动。"
    [[ "${OLD_MODE}" == "web" ]] && echo "[NetPure] 访问地址: http://${HOST}:${PORT}"
    exit 0
  else
    rm -f "${PID_FILE}" "${MODE_FILE}"
  fi
fi

# 3. 解析 Python / Conda 解释器
resolve_python() {
  if [[ -n "${CONDA_ENV}" ]]; then
    local bases=(
      "${CONDA_PREFIX:-}"
      "${HOME}/miniconda3"
      "${HOME}/anaconda3"
      "${HOME}/miniforge3"
      "${HOME}/mambaforge"
      "/opt/conda"
      "/opt/miniconda3"
    )
    for b in "${bases[@]}"; do
      [[ -z "${b}" ]] && continue
      if [[ "${CONDA_ENV}" == "base" && -x "${b}/bin/python" ]]; then
        echo "${b}/bin/python"
        return 0
      fi
      if [[ -x "${b}/envs/${CONDA_ENV}/bin/python" ]]; then
        echo "${b}/envs/${CONDA_ENV}/bin/python"
        return 0
      fi
    done
    if command -v conda >/dev/null 2>&1; then
      local cbase
      cbase="$(conda info --base 2>/dev/null || true)"
      if [[ -n "${cbase}" && -x "${cbase}/envs/${CONDA_ENV}/bin/python" ]]; then
        echo "${cbase}/envs/${CONDA_ENV}/bin/python"
        return 0
      fi
    fi
    echo "[错误] 未找到指定的 Conda 环境: ${CONDA_ENV}" >&2
    return 1
  fi

  if [[ -n "${CONDA_PREFIX:-}" && -x "${CONDA_PREFIX}/bin/python" ]]; then
    echo "${CONDA_PREFIX}/bin/python"
    return 0
  fi

  if command -v python3 >/dev/null 2>&1; then
    command -v python3
    return 0
  fi

  echo "[错误] 未找到可用的 Python 3 解释器。" >&2
  return 1
}

PYTHON_BIN="$(resolve_python)"

# 4. 自动选择模式：有桌面且可用 PyQt5 时默认启动 Qt 桌面版（最流畅）
if [[ "${MODE}" == "auto" ]]; then
  if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]]; then
    if "${PYTHON_BIN}" -c "import PyQt5" >/dev/null 2>&1; then
      MODE="qt"
    elif /usr/bin/python3 -c "import PyQt5" >/dev/null 2>&1 && [[ -z "${CONDA_ENV}" ]]; then
      PYTHON_BIN="/usr/bin/python3"
      MODE="qt"
    else
      MODE="web"
    fi
  else
    MODE="web"
  fi
fi

# 5. 日志大小轮转（>5MB）
if [[ -f "${LOG_FILE}" ]]; then
  LOG_SIZE="$(stat -c%s "${LOG_FILE}" 2>/dev/null || echo 0)"
  if (( LOG_SIZE > 5242880 )); then
    mv -f "${LOG_FILE}" "${LOG_FILE}.1"
  fi
fi

cd "${SCRIPT_DIR}"

if [[ "${MODE}" == "qt" ]]; then
  if ! "${PYTHON_BIN}" -c "import PyQt5" >/dev/null 2>&1; then
    echo "[错误] 当前解释器 (${PYTHON_BIN}) 未安装 PyQt5。可使用系统 python3 或加 --web 启动 Web 模式。"
    exit 1
  fi
  echo "[NetPure] 正在启动 PyQt5 原生桌面客户端..."
  echo "[NetPure] Python 解释器: ${PYTHON_BIN}"
  nohup "${PYTHON_BIN}" -u -m app.qt_app >> "${LOG_FILE}" 2>&1 9>&- &
  NEW_PID=$!
  echo "${NEW_PID}" > "${PID_FILE}"
  echo "qt" > "${MODE_FILE}"
  sleep 0.5
  if is_netpure_pid "${NEW_PID}"; then
    echo "[NetPure] Qt 桌面客户端启动成功！PID=${NEW_PID}"
    echo "[NetPure] 运行日志: ${LOG_FILE}"
    exit 0
  else
    echo "[错误] Qt 桌面客户端启动失败，最近日志："
    tail -n 20 "${LOG_FILE}" 2>/dev/null || true
    rm -f "${PID_FILE}" "${MODE_FILE}"
    exit 1
  fi
fi

# Web 模式
if "${PYTHON_BIN}" -c "import socket, sys; s=socket.socket(); s.settimeout(0.4); rc=s.connect_ex(('${HOST}', int('${PORT}'))); s.close(); sys.exit(0 if rc != 0 else 1)"; then
  :
else
  echo "[错误] 端口 ${HOST}:${PORT} 已被占用！请先执行 ./stop.sh 或用 --port 指定其他端口。"
  exit 1
fi

echo "[NetPure] 正在启动本地 Web 控制台模式..."
echo "[NetPure] Python 解释器: ${PYTHON_BIN}"
nohup "${PYTHON_BIN}" -u -m app.server --host "${HOST}" --port "${PORT}" >> "${LOG_FILE}" 2>&1 9>&- &
NEW_PID=$!
echo "${NEW_PID}" > "${PID_FILE}"
echo "web" > "${MODE_FILE}"

READY=0
for _ in $(seq 1 25); do
  if ! is_netpure_pid "${NEW_PID}"; then
    break
  fi
  if curl -sS --noproxy '*' --max-time 1 "http://${HOST}:${PORT}/api/health" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.2
done

if (( READY == 1 )); then
  echo "[NetPure] Web 服务启动成功！PID=${NEW_PID}"
  echo "[NetPure] 访问地址: http://${HOST}:${PORT}"
  echo "[NetPure] 运行日志: ${LOG_FILE}"
  if (( OPEN_BROWSER == 1 )) && [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && command -v xdg-open >/dev/null 2>&1; then
    nohup xdg-open "http://${HOST}:${PORT}" >/dev/null 2>&1 9>&- &
  fi
  exit 0
else
  echo "[错误] 服务启动失败或健康检查超时，最近日志："
  tail -n 20 "${LOG_FILE}" 2>/dev/null || true
  kill "${NEW_PID}" 2>/dev/null || true
  rm -f "${PID_FILE}" "${MODE_FILE}"
  exit 1
fi
