"""Persistent Warm Python REPL Daemon & Worker Pool for FF Windows Bridge v4.2 (`127.0.0.1:39086`).

Eliminates ~250-350ms python.exe cold-start latency and preserves per-session
Python variables across agent turns with zero visible console windows.

v4.3 (ARCH-1 + ARCH-5):
- WarmReplPoolEngine runs a pool of 2-3 preloaded warm Python worker subprocesses,
  each bound to its own Win32 Job Object (`KILL_ON_JOB_CLOSE`), so a hung eval is
  terminated by `TerminateJobObject` at `timeout_seconds` without blocking other
  concurrent sessions and a replacement warm worker is respawned immediately.
- HTTP/1.1 keep-alive + TCP_NODELAY eliminates the Windows 15.6ms Delayed-ACK quantum.
- WarmReplEngine is preserved for direct in-process unit tests.
"""
from __future__ import annotations

import contextlib
import ctypes
import http.server
import io
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path
from typing import Any

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 39086
DEFAULT_POOL_SIZE = 3
MAX_SESSIONS = 32
MAX_OUTPUT_CHARS = 200_000
MAX_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB
EVAL_LOCK_TIMEOUT_S = 30.0
DEFAULT_EVAL_TIMEOUT_S = 30.0
MAX_EVAL_TIMEOUT_S = 300.0

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
_ZERO_CONSOLE_FLAGS = _CREATE_NO_WINDOW | _CREATE_NEW_PROCESS_GROUP


def _ensure_repl_single_instance() -> None:
    if os.name != "nt":
        return
    k32 = ctypes.windll.kernel32
    sid = ctypes.c_uint32(0)
    if k32.ProcessIdToSessionId(os.getpid(), ctypes.byref(sid)):
        if sid.value > 1:
            sys.exit(0)
    hmutex = k32.CreateMutexW(None, False, "Global\\FF_WarmREPL_Daemon_v1")
    if hmutex and k32.GetLastError() == 183:
        sys.exit(0)
    globals()["_REPL_MUTEX_HANDLE"] = hmutex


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


# ---------------------------------------------------------------------------
# Win32 Job Object helpers for worker isolation (tree-kill on timeout/close)
# ---------------------------------------------------------------------------

if os.name == "nt":
    from ctypes import wintypes

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    _K32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _K32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _K32.CreateJobObjectW.restype = wintypes.HANDLE
    _K32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    _K32.SetInformationJobObject.restype = wintypes.BOOL
    _K32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    _K32.AssignProcessToJobObject.restype = wintypes.BOOL
    _K32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _K32.TerminateJobObject.restype = wintypes.BOOL
    _K32.CloseHandle.argtypes = [wintypes.HANDLE]
    _K32.CloseHandle.restype = wintypes.BOOL


def _create_kill_on_close_job() -> Any:
    if os.name != "nt":
        return None
    job = _K32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    info.BasicLimitInformation.LimitFlags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not _K32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
        _K32.CloseHandle(job)
        return None
    return job


def _assign_process_to_job(job: Any, proc: subprocess.Popen[Any]) -> bool:
    if os.name != "nt" or not job:
        return False
    handle = getattr(proc, "_handle", None)
    if not handle:
        return False
    return bool(_K32.AssignProcessToJobObject(job, int(handle)))


def _terminate_and_close_job(job: Any) -> None:
    if os.name != "nt" or not job:
        return
    try:
        _K32.TerminateJobObject(job, 1)
    except Exception:
        pass
    try:
        _K32.CloseHandle(job)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# In-process WarmReplEngine (preserved for direct unit tests)
# ---------------------------------------------------------------------------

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

    def eval_code(
        self,
        code: str,
        *,
        session_id: str = "default",
        reset: bool = False,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        if not isinstance(code, str) or not code.strip():
            return {"ok": False, "error": "EMPTY_CODE", "stdout": "", "stderr": "", "duration_ms": 0.0}
        t0 = time.perf_counter()
        wait_lock = min(float(timeout_seconds), EVAL_LOCK_TIMEOUT_S) if timeout_seconds else EVAL_LOCK_TIMEOUT_S
        if not self._lock.acquire(timeout=max(0.1, wait_lock)):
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
                "mode": "in_process",
                "pid": os.getpid(),
                "python": sys.version.split()[0],
                "uptime_s": round(time.time() - self._started_at, 1),
                "eval_count": self._eval_count,
                "sessions_count": self._sessions_count,
                "eval_in_flight": self._active_evals > 0,
                "ff_preloaded": self._ff_obj is not None,
            }

    def close(self) -> None:
        return


# ---------------------------------------------------------------------------
# Subprocess Worker Loop (`repl_daemon.py --worker`)
# ---------------------------------------------------------------------------

def _worker_main(preload_ff: bool = True) -> int:
    """Warm worker subprocess reading newline-delimited JSON commands from stdin."""
    sdk_parent = str(Path(__file__).resolve().parents[1])
    if sdk_parent not in sys.path:
        sys.path.insert(0, sdk_parent)

    # Duplicate fd 1 for dedicated IPC so user `print()` / fd writes cannot corrupt protocol frames.
    ipc_fd = os.dup(1)
    ipc_out = os.fdopen(ipc_fd, "w", encoding="utf-8", buffering=1)
    ipc_in = sys.stdin

    engine = WarmReplEngine(preload_ff=preload_ff)
    ipc_out.write(
        json.dumps(
            {
                "ready": True,
                "pid": os.getpid(),
                "ff_preloaded": engine._ff_obj is not None,
            },
            ensure_ascii=True,
        )
        + "\n"
    )
    ipc_out.flush()

    for raw_line in ipc_in:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as exc:
            ipc_out.write(json.dumps({"ok": False, "error": f"BAD_IPC_JSON:{exc}"}, ensure_ascii=True) + "\n")
            ipc_out.flush()
            continue

        cmd = req.get("cmd")
        if cmd == "eval":
            res = engine.eval_code(
                req.get("code", ""),
                session_id=str(req.get("session_id") or "default"),
                reset=bool(req.get("reset", False)),
            )
            res["worker_pid"] = os.getpid()
            ipc_out.write(json.dumps(res, ensure_ascii=True) + "\n")
            ipc_out.flush()
        elif cmd == "list":
            ipc_out.write(json.dumps({"ok": True, "sessions": engine.list_sessions()}, ensure_ascii=True) + "\n")
            ipc_out.flush()
        elif cmd == "reset":
            res = engine.reset_session(str(req.get("session_id") or "default"))
            ipc_out.write(json.dumps(res, ensure_ascii=True) + "\n")
            ipc_out.flush()
        elif cmd == "delete":
            res = engine.delete_session(str(req.get("session_id") or ""))
            ipc_out.write(json.dumps(res, ensure_ascii=True) + "\n")
            ipc_out.flush()
        elif cmd == "ping":
            ipc_out.write(json.dumps({"ok": True, "pid": os.getpid()}, ensure_ascii=True) + "\n")
            ipc_out.flush()
        elif cmd == "quit":
            ipc_out.write(json.dumps({"ok": True, "bye": True}, ensure_ascii=True) + "\n")
            ipc_out.flush()
            break
        else:
            ipc_out.write(json.dumps({"ok": False, "error": "UNKNOWN_CMD"}, ensure_ascii=True) + "\n")
            ipc_out.flush()
    return 0


# ---------------------------------------------------------------------------
# WarmReplPoolEngine (2-3 Win32 Job-isolated warm worker subprocesses)
# ---------------------------------------------------------------------------

def _resolve_worker_python() -> str:
    py = Path(sys.executable)
    if os.name == "nt":
        pyw = py.parent / "pythonw.exe"
        if pyw.is_file():
            return str(pyw)
    return str(py)


class _WarmWorker:
    """Single preloaded worker subprocess bound to a Win32 Job Object."""

    def __init__(self, worker_idx: int, *, preload_ff: bool = True) -> None:
        self.worker_idx = worker_idx
        self.preload_ff = preload_ff
        self.lock = threading.Lock()
        self.busy = False
        self.proc: subprocess.Popen[bytes] | None = None
        self.job: Any = None
        self.pid: int = 0
        self.ff_preloaded: bool = False
        self.dead: bool = False
        self.sessions: dict[str, dict[str, Any]] = {}
        self._resp_lock = threading.Lock()
        self._resp_cond = threading.Condition(self._resp_lock)
        self._resp_queue: list[dict[str, Any] | None] = []
        self._reader_thread: threading.Thread | None = None
        self._start()

    def _start(self) -> None:
        launcher = _resolve_worker_python()
        argv = [launcher, str(Path(__file__).resolve()), "--worker"]
        if not self.preload_ff:
            argv.append("--no-preload-ff")
        env = os.environ.copy()
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.DEVNULL,
            "env": env,
        }
        if os.name == "nt":
            kwargs["creationflags"] = _ZERO_CONSOLE_FLAGS
        self.job = _create_kill_on_close_job()
        self.proc = subprocess.Popen(argv, **kwargs)
        self.pid = int(self.proc.pid)
        if self.job:
            _assign_process_to_job(self.job, self.proc)

        self._reader_thread = threading.Thread(target=self._read_loop, daemon=True)
        self._reader_thread.start()

        # Wait for ready handshake
        ready_msg = self._recv(timeout=15.0)
        if not ready_msg or not ready_msg.get("ready"):
            self.kill()
            raise RuntimeError(f"WARM_WORKER_BOOT_FAILED idx={self.worker_idx}")
        self.ff_preloaded = bool(ready_msg.get("ff_preloaded", False))

    def _read_loop(self) -> None:
        proc = self.proc
        if proc is None or proc.stdout is None:
            return
        try:
            for raw in iter(proc.stdout.readline, b""):
                if not raw:
                    break
                try:
                    msg = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                with self._resp_cond:
                    self._resp_queue.append(msg)
                    self._resp_cond.notify_all()
        except Exception:
            pass
        finally:
            self.dead = True
            with self._resp_cond:
                self._resp_queue.append(None)
                self._resp_cond.notify_all()

    def _recv(self, timeout: float) -> dict[str, Any] | None:
        deadline = time.monotonic() + max(0.05, timeout)
        with self._resp_cond:
            while not self._resp_queue:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self._resp_cond.wait(timeout=remaining)
            return self._resp_queue.pop(0)

    def is_alive(self) -> bool:
        return not self.dead and self.proc is not None and self.proc.poll() is None

    def send_cmd(self, payload: dict[str, Any], timeout: float) -> tuple[bool, dict[str, Any] | None]:
        """Send one JSON command and await reply within `timeout`. Returns (completed, msg)."""
        if not self.is_alive() or self.proc is None or self.proc.stdin is None:
            return False, None
        data = (json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8")
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except Exception:
            self.dead = True
            return False, None
        msg = self._recv(timeout=timeout)
        if msg is None:
            return False, None
        return True, msg

    def kill(self) -> None:
        self.dead = True
        job = self.job
        self.job = None
        if job:
            _terminate_and_close_job(job)
        proc = self.proc
        self.proc = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass
            try:
                proc.wait(timeout=1.0)
            except Exception:
                pass
        with self._resp_cond:
            self._resp_queue.append(None)
            self._resp_cond.notify_all()


class WarmReplPoolEngine:
    """Process-pool Warm Python REPL engine with Win32 Job Object timeout killing."""

    def __init__(self, *, pool_size: int = DEFAULT_POOL_SIZE, preload_ff: bool = True) -> None:
        self.pool_size = max(2, min(int(pool_size), 6))
        self.preload_ff = preload_ff
        self._meta_lock = threading.RLock()
        self._started_at = time.time()
        self._eval_count = 0
        self._timeout_kills = 0
        self._active_evals = 0
        self._closed = False
        self._workers: list[_WarmWorker] = []
        self._session_owner: dict[str, _WarmWorker] = {}
        self._session_meta: dict[str, dict[str, Any]] = {}
        self._next_worker_idx = 0
        for _ in range(self.pool_size):
            self._workers.append(self._spawn_worker())

    def _spawn_worker(self) -> _WarmWorker:
        with self._meta_lock:
            idx = self._next_worker_idx
            self._next_worker_idx += 1
        return _WarmWorker(idx, preload_ff=self.preload_ff)

    def _replace_worker_async(self, old_worker: _WarmWorker) -> None:
        with self._meta_lock:
            for sid, owner in list(self._session_owner.items()):
                if owner is old_worker:
                    self._session_owner.pop(sid, None)
                    self._session_meta.pop(sid, None)
            if old_worker in self._workers:
                self._workers.remove(old_worker)
        old_worker.kill()

        def _respawn() -> None:
            if self._closed:
                return
            try:
                fresh = self._spawn_worker()
            except Exception:
                return
            with self._meta_lock:
                if self._closed:
                    fresh.kill()
                    return
                if len(self._workers) < self.pool_size:
                    self._workers.append(fresh)
                else:
                    fresh.kill()

        threading.Thread(target=_respawn, daemon=True).start()

    def _ensure_pool_floor(self) -> None:
        with self._meta_lock:
            alive = [w for w in self._workers if w.is_alive()]
            dead = [w for w in self._workers if not w.is_alive()]
            self._workers = alive
        for w in dead:
            self._replace_worker_async(w)
        with self._meta_lock:
            need = max(0, 1 - len(self._workers))
        for _ in range(need):
            w = self._spawn_worker()
            with self._meta_lock:
                self._workers.append(w)

    def _pick_worker_for_session(self, sid: str) -> _WarmWorker | None:
        self._ensure_pool_floor()
        with self._meta_lock:
            owner = self._session_owner.get(sid)
            if owner is not None and owner.is_alive() and owner in self._workers:
                return owner
            # Choose an idle alive worker with fewest sessions
            idle_workers = [w for w in self._workers if w.is_alive() and not w.busy]
            if idle_workers:
                chosen = min(idle_workers, key=lambda w: len(w.sessions))
                self._session_owner[sid] = chosen
                return chosen
            alive_workers = [w for w in self._workers if w.is_alive()]
            if not alive_workers:
                return None
            chosen = min(alive_workers, key=lambda w: len(w.sessions))
            self._session_owner[sid] = chosen
            return chosen

    def eval_code(
        self,
        code: str,
        *,
        session_id: str = "default",
        reset: bool = False,
        timeout_seconds: float | None = None,
    ) -> dict[str, Any]:
        if not isinstance(code, str) or not code.strip():
            return {"ok": False, "error": "EMPTY_CODE", "stdout": "", "stderr": "", "duration_ms": 0.0}
        timeout = float(timeout_seconds) if timeout_seconds is not None else DEFAULT_EVAL_TIMEOUT_S
        timeout = max(0.5, min(timeout, MAX_EVAL_TIMEOUT_S))
        sid = (session_id or "default").strip()[:64] or "default"
        t0 = time.perf_counter()

        worker = self._pick_worker_for_session(sid)
        if worker is None:
            return {
                "ok": False,
                "error": "REPL_POOL_EXHAUSTED",
                "stdout": "",
                "stderr": "",
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        wait_lock = min(timeout, 5.0)
        if not worker.lock.acquire(timeout=wait_lock):
            return {
                "ok": False,
                "error": "EVAL_BUSY",
                "session_id": sid,
                "stdout": "",
                "stderr": "",
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            }

        worker.busy = True
        with self._meta_lock:
            self._active_evals += 1
        try:
            if not worker.is_alive():
                self._replace_worker_async(worker)
                return {
                    "ok": False,
                    "error": "WORKER_RESTARTED",
                    "session_id": sid,
                    "stdout": "",
                    "stderr": "",
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            completed, msg = worker.send_cmd(
                {"cmd": "eval", "code": code, "session_id": sid, "reset": bool(reset)},
                timeout=timeout,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            if not completed or msg is None:
                # Timeout or crashed worker: kill whole Job tree immediately & respawn in background!
                with self._meta_lock:
                    self._timeout_kills += 1
                self._replace_worker_async(worker)
                return {
                    "ok": False,
                    "error": "EVAL_TIMEOUT",
                    "error_code": "PROCESS_TIMEOUT",
                    "session_id": sid,
                    "timeout_seconds": timeout,
                    "worker_killed": True,
                    "stdout": "",
                    "stderr": f"Warm REPL worker exceeded timeout ({timeout}s) and was terminated via Job Object.",
                    "duration_ms": elapsed_ms,
                }
            with self._meta_lock:
                self._eval_count += 1
                meta = self._session_meta.setdefault(
                    sid, {"created_at": time.time(), "last_used": time.time(), "evals": 0, "vars_count": 0}
                )
                meta["last_used"] = time.time()
                meta["evals"] = int(meta.get("evals", 0)) + 1
                meta["vars_count"] = int(msg.get("vars_count", 0))
                worker.sessions[sid] = meta
            msg["wall_ms"] = elapsed_ms
            return msg
        finally:
            worker.busy = False
            with self._meta_lock:
                self._active_evals = max(0, self._active_evals - 1)
            worker.lock.release()

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._meta_lock:
            return [
                {
                    "session_id": sid,
                    "evals": meta["evals"],
                    "vars_count": meta.get("vars_count", 0),
                    "last_used": meta["last_used"],
                }
                for sid, meta in self._session_meta.items()
            ]

    def reset_session(self, session_id: str) -> dict[str, Any]:
        sid = (session_id or "default").strip()[:64] or "default"
        with self._meta_lock:
            owner = self._session_owner.get(sid)
        if owner is not None and owner.is_alive():
            if owner.lock.acquire(timeout=2.0):
                try:
                    owner.send_cmd({"cmd": "reset", "session_id": sid}, timeout=2.0)
                finally:
                    owner.lock.release()
        with self._meta_lock:
            self._session_meta[sid] = {"created_at": time.time(), "last_used": time.time(), "evals": 0, "vars_count": 0}
        return {"ok": True, "session_id": sid, "reset": True}

    def delete_session(self, session_id: str) -> dict[str, Any]:
        sid = (session_id or "").strip()[:64]
        with self._meta_lock:
            owner = self._session_owner.pop(sid, None)
            existed = self._session_meta.pop(sid, None) is not None
        if owner is not None and owner.is_alive():
            if owner.lock.acquire(timeout=2.0):
                try:
                    owner.send_cmd({"cmd": "delete", "session_id": sid}, timeout=2.0)
                    owner.sessions.pop(sid, None)
                finally:
                    owner.lock.release()
        return {"ok": True, "session_id": sid, "deleted": existed}

    def health(self) -> dict[str, Any]:
        with self._meta_lock:
            alive = [w for w in self._workers if w.is_alive()]
            idle = [w for w in alive if not w.busy]
            return {
                "ok": True,
                "service": "ff-warm-repl",
                "mode": "worker_pool",
                "pid": os.getpid(),
                "python": sys.version.split()[0],
                "uptime_s": round(time.time() - self._started_at, 1),
                "eval_count": self._eval_count,
                "timeout_kills": self._timeout_kills,
                "sessions_count": len(self._session_meta),
                "eval_in_flight": self._active_evals > 0,
                "pool_size": self.pool_size,
                "workers_alive": len(alive),
                "workers_idle": len(idle),
                "worker_pids": [w.pid for w in alive],
                "ff_preloaded": any(w.ff_preloaded for w in alive),
            }

    def close(self) -> None:
        self._closed = True
        with self._meta_lock:
            workers = list(self._workers)
            self._workers.clear()
            self._session_owner.clear()
        for w in workers:
            w.kill()


class _FastReplHTTPServer(http.server.ThreadingHTTPServer):
    request_queue_size = 64
    allow_reuse_address = True


def create_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    *,
    token: str,
    engine: WarmReplEngine | WarmReplPoolEngine | None = None,
) -> http.server.ThreadingHTTPServer:
    eng = engine if engine is not None else WarmReplPoolEngine()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def _send_json(self, status: int, payload: dict[str, Any], *, close: bool = False) -> None:
            raw = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            if close:
                self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if close:
                self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _authorized(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Bearer "):
                return False
            return secrets.compare_digest(auth[7:].strip(), token)

        def do_GET(self) -> None:
            if not self._authorized():
                self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"}, close=True)
                return
            if self.path == "/health":
                self._send_json(200, eng.health())
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

        def do_POST(self) -> None:
            if not self._authorized():
                self._send_json(401, {"ok": False, "error": "UNAUTHORIZED"}, close=True)
                return
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "INVALID_CONTENT_LENGTH"}, close=True)
                return
            if length < 0:
                self._send_json(400, {"ok": False, "error": "INVALID_CONTENT_LENGTH"}, close=True)
                return
            if length > MAX_BODY_BYTES:
                self._send_json(413, {"ok": False, "error": "PAYLOAD_TOO_LARGE", "max_bytes": MAX_BODY_BYTES}, close=True)
                return
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            except Exception:
                self._send_json(400, {"ok": False, "error": "INVALID_JSON"}, close=True)
                return
            if self.path == "/eval":
                raw_timeout = body.get("timeout_seconds")
                timeout_val = None
                if raw_timeout is not None:
                    try:
                        timeout_val = float(raw_timeout)
                    except (TypeError, ValueError):
                        timeout_val = None
                res = eng.eval_code(
                    body.get("code", ""),
                    session_id=str(body.get("session_id") or "default"),
                    reset=bool(body.get("reset", False)),
                    timeout_seconds=timeout_val,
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
                self._send_json(200, {"ok": True, "shutting_down": True}, close=True)
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            self._send_json(404, {"ok": False, "error": "NOT_FOUND"})

    httpd = _FastReplHTTPServer((host, port), Handler)
    httpd._repl_engine = eng  # type: ignore[attr-defined]
    return httpd


def main() -> int:
    if "--worker" in sys.argv[1:]:
        preload = "--no-preload-ff" not in sys.argv[1:]
        return _worker_main(preload_ff=preload)

    _ensure_repl_single_instance()
    sdk_parent = str(Path(__file__).resolve().parents[1])
    if sdk_parent not in sys.path:
        sys.path.insert(0, sdk_parent)
    state_dir = Path(__file__).resolve().parent / "state"
    token = _ensure_token(state_dir)
    port = int(os.environ.get("FF_REPL_PORT", str(DEFAULT_PORT)))
    pool_size = int(os.environ.get("FF_REPL_POOL_SIZE", str(DEFAULT_POOL_SIZE)))
    eng = WarmReplPoolEngine(pool_size=pool_size, preload_ff=True)
    httpd = create_server(DEFAULT_HOST, port, token=token, engine=eng)
    (state_dir / "repl_pid.txt").write_text(str(os.getpid()), encoding="ascii")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
        eng.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
