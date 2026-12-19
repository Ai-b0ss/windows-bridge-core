"""Persistent Warm Python REPL Daemon for FF Windows Bridge v4.2 (`127.0.0.1:39086`).

Eliminates ~250-350ms python.exe cold-start latency and preserves per-session
Python variables across agent turns with zero visible console windows.
"""
from __future__ import annotations
import ctypes as _repl_ctypes, os as _repl_os, sys as _repl_sys
def _ensure_repl_single_instance():
    k32 = _repl_ctypes.windll.kernel32
    sid = _repl_ctypes.c_uint32(0)
    if k32.ProcessIdToSessionId(_repl_os.getpid(), _repl_ctypes.byref(sid)):
        if sid.value > 1:
            _repl_sys.exit(0)
    hmutex = k32.CreateMutexW(None, False, "Global\\FF_WarmREPL_Daemon_v1")
    if hmutex and k32.GetLastError() == 183:
        _repl_sys.exit(0)
    globals()["_REPL_MUTEX_HANDLE"] = hmutex
if __name__ == "__main__":
    _ensure_repl_single_instance()


import contextlib
import http.server
import io
import json
import os
import re
import secrets
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 39086
MAX_SESSIONS = 32
MAX_OUTPUT_CHARS = 200_000
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
EVAL_LOCK_TIMEOUT_S = 30.0


def _ensure_token(state_dir: Path) -> str:
    state_dir.mkdir(parents=True, exist_ok=True)
    tok_file = state_dir / "repl_token.txt"
    if tok_file.is_file():
        existing = tok_file.read_text(encoding="ascii").strip()
        if len(existing) >= 24:
            return existing
    token = secrets.token_urlsafe(32)
    tok_file.write_text(token + "\n", encoding="ascii")
    return token


class WarmReplEngine:
    """Thread-safe persistent Python execution engine with isolated session namespaces."""

    def __init__(self, preload_ff: bool = True) -> None:
        self._lock = threading.RLock()
        self._state_lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._session_meta: dict[str, dict[str, Any]] = {}
        self._started_at = time.time()
        self._eval_count = 0
        self._active_evals = 0
        self._sessions_count = 0
        self._preload_ff = preload_ff
        self._ff_obj: Any = None
        if preload_ff:
            try:
                from ff_sdk import ff as _ff
                self._ff_obj = _ff
            except Exception:
                self._ff_obj = None

    def _new_namespace(self) -> dict[str, Any]:
        ns: dict[str, Any] = {
            "__name__": "__ff_repl__",
            "json": json,
            "os": os,
            "re": re,
            "sys": sys,
            "time": time,
            "Path": Path,
        }
        if self._ff_obj is not None:
            ns["ff"] = self._ff_obj
        return ns

    def _get_or_create(self, session_id: str, reset: bool = False) -> dict[str, Any]:
        sid = (session_id or "default").strip()[:64] or "default"
        if reset or sid not in self._sessions:
            if sid not in self._sessions and len(self._sessions) >= MAX_SESSIONS:
                # Evict least recently used non-default session
                oldest = sorted(
                    ((k, v["last_used"]) for k, v in self._session_meta.items() if k != "default"),
                    key=lambda x: x[1],
                )
                if oldest:
                    evict_id = oldest[0][0]
                    self._sessions.pop(evict_id, None)
                    self._session_meta.pop(evict_id, None)
            self._sessions[sid] = self._new_namespace()
            self._session_meta[sid] = {
                "created_at": time.time(),
                "last_used": time.time(),
                "evals": 0,
            }
            with self._state_lock:
                self._sessions_count = len(self._sessions)
        return self._sessions[sid]

    def eval_code(self, code: str, *, session_id: str = "default", reset: bool = False) -> dict[str, Any]:
        if not isinstance(code, str) or not code.strip():
            return {"ok": False, "error": "EMPTY_CODE", "stdout": "", "stderr": "", "duration_ms": 0.0}
        t0 = time.perf_counter()
        if not self._lock.acquire(timeout=EVAL_LOCK_TIMEOUT_S):
            return {
                "ok": False,
                "error": "EVAL_BUSY",
                "stdout": "",
                "stderr": "",
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }
        with self._state_lock:
            self._active_evals += 1
        try:
            sid = (session_id or "default").strip()[:64] or "default"
            ns = self._get_or_create(sid, reset=reset)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            ok = True
            err_text = None
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                try:
                    compiled = compile(code, f"<ff_repl:{sid}>", "exec")
                    exec(compiled, ns, ns)
                except Exception:
                    ok = False
                    err_text = traceback.format_exc()
            with self._state_lock:
                self._eval_count += 1
            meta = self._session_meta[sid]
            meta["last_used"] = time.time()
            meta["evals"] += 1
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            stdout = out_buf.getvalue()[:MAX_OUTPUT_CHARS]
            stderr = err_buf.getvalue()[:MAX_OUTPUT_CHARS]
            if err_text:
                stderr = (stderr + "\n" + err_text).strip()[:MAX_OUTPUT_CHARS]
            return {
                "ok": ok,
                "session_id": sid,
                "stdout": stdout,
                "stderr": stderr,
                "duration_ms": duration_ms,
                "vars_count": len([k for k in ns if not k.startswith("_")]),
            }
        finally:
            with self._state_lock:
                self._active_evals = max(0, self._active_evals - 1)
            self._lock.release()

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            out = []
            for sid, meta in self._session_meta.items():
                ns = self._sessions.get(sid, {})
                out.append({
                    "session_id": sid,
                    "evals": meta["evals"],
                    "vars_count": len([k for k in ns if not k.startswith("_")]),
                    "last_used": meta["last_used"],
                })
            return out

    def reset_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            sid = (session_id or "default").strip()[:64] or "default"
            self._get_or_create(sid, reset=True)
            return {"ok": True, "session_id": sid, "reset": True}

    def delete_session(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            sid = (session_id or "").strip()[:64]
            existed = sid in self._sessions
            self._sessions.pop(sid, None)
            self._session_meta.pop(sid, None)
            with self._state_lock:
                self._sessions_count = len(self._sessions)
            return {"ok": True, "session_id": sid, "deleted": existed}

    def health(self) -> dict[str, Any]:
        with self._state_lock:
            return {
                "ok": True,
                "service": "ff-warm-repl",
                "pid": os.getpid(),
                "python": sys.version.split()[0],
                "uptime_s": round(time.time() - self._started_at, 1),
                "eval_count": self._eval_count,
                "sessions_count": self._sessions_count,
                "eval_in_flight": self._active_evals > 0,
                "ff_preloaded": self._ff_obj is not None,
            }


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    token: str,
    engine: WarmReplEngine | None = None,
) -> http.server.ThreadingHTTPServer:
    eng = engine or WarmReplEngine()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Bearer "):
                return False
            return secrets.compare_digest(auth[7:].strip(), token)

        def do_GET(self) -> None:
            if not self._authorized():
                self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                return
            if self.path == "/health":
                self._send_json(200, eng.health())
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._authorized():
                self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"})
                return
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "INVALID_CONTENT_LENGTH"})
                return
            if length < 0:
                self._send_json(400, {"ok": False, "error": "INVALID_CONTENT_LENGTH"})
                return
            if length > MAX_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "PAYLOAD_TOO_LARGE", "max_bytes": MAX_BODY_BYTES})
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            except Exception:
                self._send_json(400, {"ok": False, "error": "INVALID_JSON"})
                return
            if self.path == "/eval":
                res = eng.eval_code(
                    body.get("code", ""),
                    session_id=str(body.get("session_id") or "default"),
                    reset=bool(body.get("reset", False)),
                )
                self._send_json(503 if res.get("error") == "EVAL_BUSY" else 200, res)
                return
            if self.path == "/sessions":
                action = str(body.get("action") or "list")
                sid = str(body.get("session_id") or "default")
                if action == "list":
                    self._send_json(200, {"ok": True, "sessions": eng.list_sessions()})
                elif action == "reset":
                    self._send_json(200, eng.reset_session(sid))
                elif action == "delete":
                    self._send_json(200, eng.delete_session(sid))
                else:
                    self._send_json(400, {"ok": False, "error": "INVALID_ACTION"})
                return
            if self.path == "/shutdown":
                self._send_json(200, {"ok": True, "shutting_down": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

    return http.server.ThreadingHTTPServer((host, port), Handler)


def main() -> int:
    # Ensure K:\AgentInfra is importable
    sdk_parent = str(Path(__file__).resolve().parents[1])
    if sdk_parent not in sys.path:
        sys.path.insert(0, sdk_parent)
    state_dir = Path(__file__).resolve().parent / "state"
    token = _ensure_token(state_dir)
    port = int(os.environ.get("FF_REPL_PORT", str(DEFAULT_PORT)))
    httpd = create_server(DEFAULT_HOST, port, token=token)
    (state_dir / "repl_pid.txt").write_text(str(os.getpid()), encoding="ascii")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
