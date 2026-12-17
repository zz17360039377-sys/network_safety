#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID_FILE="${SCRIPT_DIR}/run/netpure.pid"
MODE_FILE="${SCRIPT_DIR}/run/netpure.mode"
LOG_FILE="${SCRIPT_DIR}/logs/netpure.log"
HOST="${NETPURE_HOST:-127.0.0.1}"
PORT="${NETPURE_PORT:-18080}"

if [[ -f "${PID_FILE}" ]]; then
  PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
  if [[ -n "${PID}" && -d "/proc/${PID}" ]] && tr '\0' ' ' < "/proc/${PID}/cmdline" 2>/dev/null | grep -qE "app\.(qt_app|server)"; then
    MODE="$(cat "${MODE_FILE}" 2>/dev/null || echo "unknown")"
    RSS_KB="$(awk '/VmRSS:/ {print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)"
    RSS_MB="$(awk "BEGIN {printf \"%.1f\", ${RSS_KB}/1024}")"
    echo "[NetPure] 状态: 运行中 (Running)"
    echo "  模式:     ${MODE}"
    echo "  PID:      ${PID}"
    echo "  内存占用: ${RSS_MB} MB"
    [[ "${MODE}" == "web" ]] && echo "  访问地址: http://${HOST}:${PORT}"
    echo "  日志文件: ${LOG_FILE}"
    exit 0
  fi
fi

echo "[NetPure] 状态: 未运行 (Stopped)"
exit 1
