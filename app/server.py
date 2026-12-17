"""NetPure 本地 HTTP API 与静态前端服务（无锁防卡死异步任务 + 毫秒级状态轮询 + 优雅退出）"""
import argparse
import json
import mimetypes
import os
import signal
import sys
import threading
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

from . import __version__
from .config import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_US_TIMEZONE, WEB_DIR, detect_local_proxy, ensure_dirs
from .probes import clear_probe_cache, run_full_scan
from .remediator import apply_remediations, list_snapshots, restore_snapshot, verify_network_and_proxy
from .scoring import build_report

_LATEST_REPORT: Optional[Dict[str, Any]] = None
_JOBS_LOCK = threading.Lock()
_SCAN_JOBS: Dict[str, Dict[str, Any]] = {}


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _cleanup_old_jobs() -> None:
    now = time.time()
    with _JOBS_LOCK:
        expired = [jid for jid, job in _SCAN_JOBS.items() if now - job["created_at"] > 180]
        for jid in expired:
            _SCAN_JOBS.pop(jid, None)


def _start_async_scan(client_data: Dict[str, Any], force_refresh: bool = False) -> str:
    """无锁启动异步扫描：绝不因历史慢任务阻塞新请求"""
    _cleanup_old_jobs()
    job_id = uuid.uuid4().hex[:12]
    job: Dict[str, Any] = {
        "id": job_id,
        "created_at": time.time(),
        "status": "running",
        "percent": 6,
        "message": "已启动有界并发检测任务...",
        "report": None,
        "error": "",
    }
    with _JOBS_LOCK:
        _SCAN_JOBS[job_id] = job

    def _worker() -> None:
        global _LATEST_REPORT
        try:
            if force_refresh:
                clear_probe_cache()

            def _progress(pct: int, msg: str) -> None:
                job["percent"] = pct
                job["message"] = msg

            raw = run_full_scan(client_data=client_data, progress_cb=_progress)
            report = build_report(raw)
            _LATEST_REPORT = report

            job["report"] = report
            job["percent"] = 100
            job["message"] = "检测完成"
            job["status"] = "done"
        except Exception as exc:
            job["error"] = str(exc)
            job["status"] = "error"

    threading.Thread(target=_worker, daemon=True, name=f"netpure-scan-{job_id}").start()
    return job_id


class NetPureHandler(BaseHTTPRequestHandler):
    server_version = f"NetPure/{__version__}"
    protocol_version = "HTTP/1.1"

    def setup(self) -> None:
        super().setup()
        # 防止半开连接永久占用服务线程
        self.request.settimeout(12.0)

    def log_message(self, fmt: str, *args: Any) -> None:
        # 过滤高频轮询日志，保持日志精简可读
        msg = fmt % args
        if "/api/scan/status" in msg:
            return
        sys.stdout.write(f"[NetPure] {self.address_string()} - {msg}\n")
        sys.stdout.flush()

    def _send_json(self, payload: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0 or length > 2 * 1024 * 1024:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def _serve_static(self, rel_path: str) -> None:
        if rel_path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
            return

        if rel_path in ("", "/"):
            rel_path = "index.html"
        rel_path = rel_path.lstrip("/")
        target = (WEB_DIR / rel_path).resolve()
        if not str(target).startswith(str(WEB_DIR.resolve())) or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "File Not Found")
            return
        ctype, _ = mimetypes.guess_type(str(target))
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype = f"{ctype}; charset=utf-8"
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/api/health":
            self._send_json(
                {
                    "ok": True,
                    "version": __version__,
                    "pid": os.getpid(),
                    "proxy": detect_local_proxy() or "",
                    "default_us_timezone": DEFAULT_US_TIMEZONE,
                }
            )
            return

        if path == "/api/watchdog":
            proxy = detect_local_proxy()
            self._send_json({"ok": True, "health": verify_network_and_proxy(proxy)})
            return

        if path == "/api/snapshots":
            self._send_json({"ok": True, "snapshots": list_snapshots()})
            return

        if path == "/api/latest":
            self._send_json({"ok": True, "report": _LATEST_REPORT})
            return

        if path == "/api/scan/status":
            job_id = (qs.get("job_id") or [""])[0]
            with _JOBS_LOCK:
                job = _SCAN_JOBS.get(job_id)
            if not job:
                self._send_json({"ok": False, "error": "任务不存在或已过期"}, HTTPStatus.NOT_FOUND)
                return
            self._send_json(
                {
                    "ok": True,
                    "job_id": job["id"],
                    "status": job["status"],
                    "percent": job["percent"],
                    "message": job["message"],
                    "error": job["error"],
                    "report": job["report"] if job["status"] == "done" else None,
                }
            )
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        global _LATEST_REPORT
        parsed = urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/scan/start":
            job_id = _start_async_scan(
                client_data=body.get("client") or {},
                force_refresh=bool(body.get("force_refresh", False)),
            )
            self._send_json({"ok": True, "job_id": job_id})
            return

        if path == "/api/scan":
            if body.get("force_refresh"):
                clear_probe_cache()
            raw = run_full_scan(client_data=body.get("client") or {})
            report = build_report(raw)
            _LATEST_REPORT = report
            self._send_json({"ok": True, "report": report})
            return

        if path == "/api/cache/clear":
            clear_probe_cache()
            self._send_json({"ok": True})
            return

        if path == "/api/remediate":
            password = str(body.get("password") or os.environ.get("NETPURE_SUDO_PASS") or "")
            actions = body.get("actions") or []
            us_tz = str(body.get("us_timezone") or DEFAULT_US_TIMEZONE)
            if not isinstance(actions, list) or not actions:
                self._send_json({"ok": False, "error": "请至少选择一项需要修复的项目"}, HTTPStatus.BAD_REQUEST)
                return
            clear_probe_cache()
            res = apply_remediations(password=password, actions=[str(a) for a in actions], us_timezone=us_tz)
            self._send_json(res, HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST)
            return

        if path == "/api/restore":
            password = str(body.get("password") or os.environ.get("NETPURE_SUDO_PASS") or "")
            snap_id = str(body.get("snapshot_id") or "baseline")
            clear_probe_cache()
            res = restore_snapshot(password=password, snapshot_id=snap_id)
            self._send_json(res, HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST)
            return

        self._send_json({"ok": False, "error": "Not Found"}, HTTPStatus.NOT_FOUND)


def main() -> None:
    parser = argparse.ArgumentParser(description="NetPure 网络纯净度检测与安全修复服务")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()

    ensure_dirs()
    httpd = ReusableThreadingHTTPServer((args.host, args.port), NetPureHandler)

    def _handle_signal(signum: int, _frame: Any) -> None:
        sys.stdout.write(f"[NetPure] 收到退出信号 ({signum})，正在优雅关闭服务...\n")
        sys.stdout.flush()
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    sys.stdout.write(f"[NetPure] 服务已启动: http://{args.host}:{args.port} (PID={os.getpid()})\n")
    sys.stdout.flush()

    try:
        httpd.serve_forever(poll_interval=0.25)
    finally:
        httpd.server_close()
        sys.stdout.write("[NetPure] 服务已安全停止。\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
