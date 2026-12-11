"""Zero-Visible-Console subprocess, PowerShell & Windows Job Object wrapper for agents."""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys
import time
from dataclasses import dataclass
from typing import Any, Sequence

# Windows process creation flags (safe to reference on Linux too).
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
# Strict policy: CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP (NEVER | DETACHED_PROCESS).
ZERO_CONSOLE_FLAGS = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP

# Windows Job Object constants
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100


@dataclass(frozen=True)
class ShellResult:
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float
    command: list[str] | str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "duration_ms": self.duration_ms,
        }


def _create_win_job(max_memory_mb: int | None = None) -> int | None:
    """Create a Windows Job Object with KILL_ON_JOB_CLOSE (+ optional per-process memory cap)."""
    if sys.platform != "win32":
        return None
    kernel32 = ctypes.windll.kernel32
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        return None

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [(f, ctypes.c_uint64) for f in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
        )]

    class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", ctypes.c_uint32),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", ctypes.c_uint32),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", ctypes.c_uint32),
            ("SchedulingClass", ctypes.c_uint32),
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

    info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    flags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if max_memory_mb and max_memory_mb > 0:
        flags |= _JOB_OBJECT_LIMIT_PROCESS_MEMORY
        info.ProcessMemoryLimit = int(max_memory_mb) * 1024 * 1024
    info.BasicLimitInformation.LimitFlags = flags
    ok = kernel32.SetInformationJobObject(
        ctypes.c_void_p(job),
        _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(info),
        ctypes.sizeof(info),
    )
    if not ok:
        kernel32.CloseHandle(ctypes.c_void_p(job))
        return None
    return job


class ShellClient:
    """Runs commands silently with UTF-8 decoding, zero visible consoles, and optional Job Object isolation."""

    def __init__(self, default_timeout: float = 30.0) -> None:
        self.default_timeout = float(default_timeout)

    @staticmethod
    def _win_kwargs() -> dict[str, Any]:
        if sys.platform != "win32":
            return {}
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        return {
            "creationflags": ZERO_CONSOLE_FLAGS,
            "startupinfo": si,
        }

    def run(
        self,
        cmd: Sequence[str] | str,
        *,
        cwd: str | None = None,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
        input_bytes: bytes | None = None,
        check: bool = False,
        shell: bool = False,
    ) -> ShellResult:
        """Run a command silently and capture UTF-8 stdout/stderr."""
        t0 = time.perf_counter()
        merged_env = None
        if env is not None:
            merged_env = os.environ.copy()
            merged_env.update(env)
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=merged_env,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout or self.default_timeout,
            shell=shell,
            **self._win_kwargs(),
        )
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        res = ShellResult(
            returncode=proc.returncode,
            stdout=proc.stdout.decode("utf-8", errors="replace"),
            stderr=proc.stderr.decode("utf-8", errors="replace"),
            duration_ms=duration_ms,
            command=list(cmd) if not isinstance(cmd, str) else cmd,
        )
        if check and not res.ok:
            raise RuntimeError(f"Command failed ({res.returncode}): {res.stderr.strip() or res.stdout.strip()}")
        return res

    def run_sandboxed(
        self,
        cmd: Sequence[str],
        *,
        cwd: str | None = None,
        timeout: float | None = None,
        max_memory_mb: int | None = 512,
        env: dict[str, str] | None = None,
    ) -> ShellResult:
        """Run a command inside a Windows Job Object (KILL_ON_JOB_CLOSE + memory cap; safe fallback on Linux)."""
        t0 = time.perf_counter()
        merged_env = None
        if env is not None:
            merged_env = os.environ.copy()
            merged_env.update(env)
        job = _create_win_job(max_memory_mb=max_memory_mb)
        proc = subprocess.Popen(
            list(cmd),
            cwd=cwd,
            env=merged_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **self._win_kwargs(),
        )
        try:
            if job is not None and sys.platform == "win32":
                ctypes.windll.kernel32.AssignProcessToJobObject(ctypes.c_void_p(job), ctypes.c_void_p(int(proc._handle)))
            try:
                out_b, err_b = proc.communicate(timeout=timeout or self.default_timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                out_b, err_b = proc.communicate()
                raise
        finally:
            if job is not None and sys.platform == "win32":
                ctypes.windll.kernel32.CloseHandle(ctypes.c_void_p(job))
        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return ShellResult(
            returncode=proc.returncode,
            stdout=out_b.decode("utf-8", errors="replace"),
            stderr=err_b.decode("utf-8", errors="replace"),
            duration_ms=duration_ms,
            command=list(cmd),
        )

    def ps(
        self,
        script: str,
        *,
        cwd: str | None = None,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
        check: bool = False,
    ) -> ShellResult:
        """Run a PowerShell command silently with UTF-8 output encoding."""
        wrapped = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$OutputEncoding = [System.Text.Encoding]::UTF8; "
            + script
        )
        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            wrapped,
        ]
        return self.run(cmd, cwd=cwd, timeout=timeout, env=env, check=check)

    def launch_detached(
        self,
        cmd: Sequence[str],
        *,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> int:
        """Launch a silent background process with zero visible console window. Returns PID."""
        merged_env = None
        if env is not None:
            merged_env = os.environ.copy()
            merged_env.update(env)
        proc = subprocess.Popen(
            list(cmd),
            cwd=cwd,
            env=merged_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            **self._win_kwargs(),
        )
        return proc.pid
