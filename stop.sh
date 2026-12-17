#!/usr/bin/env bash
set -euo pipefail

# NetPure 优雅关闭脚本：兼容 PyQt5 桌面版与 Web 版，清理残留孤儿进程
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_DIR="${SCRIPT_DIR}/run"
PID_FILE="${RUN_DIR}/netpure.pid"
MODE_FILE="${RUN_DIR}/netpure.mode"

is_pid_alive() {
  local pid="$1"
  [[ -n "${pid}" && -d "/proc/${pid}" ]] || return 1
  local state
  state="$(awk '/^State:/ {print $2}' "/proc/${pid}/status" 2>/dev/null || echo "")"
  [[ -n "${state}" && "${state}" != "Z" ]]
}

is_netpure_pid() {
  local pid="$1"
  is_pid_alive "${pid}" || return 1
  tr '\0' ' ' < "/proc/${pid}/cmdline" 2>/dev/null | grep -qE "app\.(qt_app|server)"
}

stop_pid() {
  local pid="$1"
  echo "[NetPure] 正在优雅停止进程 PID=${pid}..."
  kill -TERM "${pid}" 2>/dev/null || true

  for _ in $(seq 1 25); do
    if ! is_pid_alive "${pid}"; then
      echo "[NetPure] 进程 PID=${pid} 已优雅退出。"
      return 0
    fi
    sleep 0.2
  done

  echo "[NetPure] 进程未在 5 秒内响应 SIGTERM，执行强制终止 (SIGKILL)..."
  kill -KILL "${pid}" 2>/dev/null || true
  sleep 0.2
}

STOPPED=0

if [[ -f "${PID_FILE}" ]]; then
  PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
  if is_netpure_pid "${PID}"; then
    stop_pid "${PID}"
    STOPPED=1
  else
    echo "[NetPure] PID 文件指向的进程已不存在，清理 PID 文件。"
  fi
  rm -f "${PID_FILE}" "${MODE_FILE}"
fi

# 兜底清理本目录残留的 qt_app / server 孤儿进程
for p in /proc/[0-9]*; do
  pid="${p#/proc/}"
  [[ -r "${p}/cmdline" ]] || continue
  cmd="$(tr '\0' ' ' < "${p}/cmdline" 2>/dev/null || true)"
  if [[ "${cmd}" == *"app.server"* || "${cmd}" == *"app.qt_app"* ]]; then
    cwd="$(readlink -f "${p}/cwd" 2>/dev/null || true)"
    if [[ "${cwd}" == "${SCRIPT_DIR}" ]]; then
      stop_pid "${pid}"
      STOPPED=1
    fi
  fi
done

if (( STOPPED == 0 )); then
  echo "[NetPure] 当前没有运行中的 NetPure 进程。"
else
  echo "[NetPure] 所有 NetPure 进程已完全清理。"
fi
