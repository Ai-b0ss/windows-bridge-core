"""Client for the Persistent Warm Python REPL Daemon (`ff.repl`)."""
from __future__ import annotations

import http.client
import json
import os
import socket
import sys
import time
from pathlib import Path
from typing import Any

from .errors import FFBridgeError
from .repl_daemon import DEFAULT_PORT


class ReplClient:
    """Talks to the local Warm Python REPL daemon (`127.0.0.1:39086`) with auto-start."""

    def __init__(
        self,
        *,
        base_dir: str | Path | None = None,
        port: int | None = None,
        token: str | None = None,
        shell: ShellClient | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_dir = Path(base_dir) if base_dir else Path(__file__).resolve().parent
        self.state_dir = self.base_dir / "state"
        self.port = port or int(os.environ.get("FF_REPL_PORT", str(DEFAULT_PORT)))
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._token = token
        self._shell = shell
        self.timeout = float(timeout)

    @property
    def shell(self) -> Any:
        if self._shell is None:
            from .shell import ShellClient
            self._shell = ShellClient()
        return self._shell

    @property
    def _auth_token(self) -> str:
        if self._token:
            return self._token
        tok_path = self.state_dir / "repl_token.txt"
        if not tok_path.is_file():
            raise FFBridgeError("REPL_TOKEN_MISSING", f"REPL token not found at {tok_path}")
        self._token = tok_path.read_text(encoding="ascii").strip()
        return self._token

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else b""
        headers = {
            "Authorization": f"Bearer {self._auth_token}",
            "Connection": "close",
        }
        if body is not None:
            headers["Content-Type"] = "application/json; charset=utf-8"
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout or self.timeout)
        try:
            conn.connect()
            if conn.sock is not None:
                try:
                    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            conn.request(method, path, body=data if body is not None else None, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            if resp.status >= 400:
                raise FFBridgeError(f"REPL_HTTP_{resp.status}", raw[:300], status=resp.status)
            return json.loads(raw)
        except FFBridgeError:
            raise
        except Exception as exc:
            raise FFBridgeError("REPL_UNREACHABLE", str(exc)) from None
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def is_running(self) -> bool:
        try:
            st = self._request("GET", "/health", timeout=1.5)
            return bool(st.get("ok"))
        except Exception:
            return False

    def ensure_running(self, wait_s: float = 5.0) -> dict[str, Any]:
        """Ensure the silent Warm REPL daemon is running; start it with pythonw.exe if needed."""
        if self.is_running():
            return self.status()
        py_exe = Path(sys.executable)
        pyw = py_exe.parent / "pythonw.exe"
        launcher = str(pyw if (sys.platform == "win32" and pyw.is_file()) else py_exe)
        daemon_script = str(self.base_dir / "repl_daemon.py")
        self.shell.launch_detached([launcher, daemon_script], cwd=str(self.base_dir))
        deadline = time.time() + wait_s
        while time.time() < deadline:
            time.sleep(0.15)
            self._token = None  # reload token if newly created
            if self.is_running():
                return self.status()
        raise FFBridgeError("REPL_START_TIMEOUT", f"Warm REPL daemon failed to start on port {self.port}")

    def status(self) -> dict[str, Any]:
        return self._request("GET", "/health", timeout=5.0)

    def eval(
        self,
        code: str,
        *,
        session_id: str = "default",
        reset: bool = False,
        auto_start: bool = True,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if auto_start and not self.is_running():
            self.ensure_running()
        payload: dict[str, Any] = {"code": code, "session_id": session_id, "reset": reset}
        if timeout is not None:
            payload["timeout_seconds"] = float(timeout)
        http_timeout = (float(timeout) + 5.0) if timeout is not None else None
        return self._request(
            "POST",
            "/eval",
            payload,
            timeout=http_timeout,
        )

    def sessions(self) -> list[dict[str, Any]]:
        return self._request("POST", "/sessions", {"action": "list"}).get("sessions", [])

    def reset(self, session_id: str = "default") -> dict[str, Any]:
        return self._request("POST", "/sessions", {"action": "reset", "session_id": session_id})

    def delete(self, session_id: str) -> dict[str, Any]:
        return self._request("POST", "/sessions", {"action": "delete", "session_id": session_id})
