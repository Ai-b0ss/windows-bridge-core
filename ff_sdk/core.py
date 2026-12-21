"""Core local loopback RPC client for FF Windows Bridge v3/v4 (127.0.0.1:39073)."""
from __future__ import annotations

import json
import os
import platform
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

DEFAULT_BRIDGE_PORT = 39073
FALLBACK_BRIDGE_PORTS = (39073, 39075)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_INTERACTIVE_ONLY_OPS = frozenset({
    "hub",
    "gui_list_windows",
    "gui_mouse",
    "gui_keyboard",
    "gui_focus_window",
    "gui_action_sequence",
    "set_desktop_mode",
    "desktop_mode_status",
    "computer_use",
})
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _extract_bridge_error(parsed: dict[str, Any], default_code: str, default_msg: str) -> tuple[str, str]:
    """Extract (code, message) from both nested `error:{code,message}` and flat `ff-win-v3-result-v1` envelopes."""
    err = parsed.get("error")
    if isinstance(err, dict) and err:
        code = str(err.get("code") or parsed.get("error_code") or default_code)
        msg = str(err.get("message") or parsed.get("message") or json.dumps(err, ensure_ascii=True))
        return code, msg
    if err and not isinstance(err, dict):
        code = str(parsed.get("error_code") or default_code)
        return code, str(err)
    top_code = parsed.get("error_code")
    top_msg = parsed.get("message")
    if top_code or top_msg:
        code = str(top_code or default_code)
        msg = str(top_msg or top_code or default_msg)
        details = parsed.get("details")
        if isinstance(details, dict) and details and msg == code:
            msg = f"{msg} ({json.dumps(details, ensure_ascii=True)})"
        return code, msg
    return default_code, default_msg


from .errors import FFBridgeError


def _default_secret_path() -> Path:
    override = os.environ.get("FF_BRIDGE_SECRET_PATH")
    if override:
        return Path(override)
    local_app = os.environ.get("LOCALAPPDATA") or str(Path.home())
    return Path(local_app) / "FF-Windows-Bridge" / "bridge-v3" / "secret"


class FFBridgeCore:
    """Direct loopback HTTP client for FF Windows Bridge (:39073/rpc).

    Bypasses Cloudflare MCP round-trips when running locally inside `run_code`
    or on the workstation, achieving <5-20ms per local hop while preserving
    all Bridge v3 / Universal Hub security and audit guarantees.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int | None = None,
        secret: str | None = None,
        secret_path: str | Path | None = None,
        timeout: float = 30.0,
        device: str | None = None,
    ) -> None:
        self._host = host
        env_url = os.environ.get("FF_BRIDGE_URL")
        self._explicit_endpoint = (port is not None) or bool(os.environ.get("FF_BRIDGE_PORT")) or bool(env_url)
        if env_url and port is None:
            self.base_url = env_url.rstrip("/")
            self._port = None
        else:
            p = port or int(os.environ.get("FF_BRIDGE_PORT", DEFAULT_BRIDGE_PORT))
            self._port = p
            self.base_url = f"http://{host}:{p}"
        self._secret = secret or os.environ.get("FF_BRIDGE_SECRET")
        self.secret_path = Path(secret_path) if secret_path else _default_secret_path()
        self.timeout = float(timeout)
        self.device = device or platform.node()

    def __repr__(self) -> str:
        return f"FFBridgeCore(base_url={self.base_url!r}, device={self.device!r})"

    @property
    def _auth_key(self) -> str:
        if self._secret:
            return self._secret
        if not self.secret_path.is_file():
            raise FFBridgeError(
                "BRIDGE_SECRET_MISSING",
                f"Bridge secret file not found at {self.secret_path}",
            )
        self._secret = self.secret_path.read_text(encoding="ascii").strip()
        return self._secret

    def rpc_raw(
        self,
        op: str,
        args: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        """Execute a raw Bridge v3 /rpc call and return the full envelope."""
        payload = {
            "task_id": task_id or f"ffsdk-{uuid.uuid4().hex[:12]}",
            "target_device": self.device,
            "op": op,
            "args": args if args is not None else {},
        }
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if self._explicit_endpoint:
            candidate_urls = [self.base_url]
        else:
            # Always try primary interactive bridge (:39073) first so a transient restart
            # can NEVER permanently pin a long-lived daemon onto background port :39075.
            primary_url = f"http://{self._host}:{DEFAULT_BRIDGE_PORT}"
            candidate_urls = [primary_url]
            if op not in _INTERACTIVE_ONLY_OPS:
                for alt_port in FALLBACK_BRIDGE_PORTS:
                    alt_url = f"http://{self._host}:{alt_port}"
                    if alt_url not in candidate_urls:
                        candidate_urls.append(alt_url)

        opener = _NO_PROXY_OPENER.open if self._host in _LOOPBACK_HOSTS else urllib.request.urlopen
        last_url_exc: urllib.error.URLError | None = None
        for idx, base_url in enumerate(candidate_urls):
            req = urllib.request.Request(
                f"{base_url}/rpc",
                data=raw,
                method="POST",
                headers={
                    "X-FF3-Key": self._auth_key,
                    "Content-Type": "application/json; charset=utf-8",
                },
            )
            try:
                with opener(req, timeout=timeout or self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8-sig"))
            except urllib.error.HTTPError as exc:
                body = exc.read().decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(body)
                    code, msg = _extract_bridge_error(parsed, f"HTTP_{exc.code}", body[:500])
                    raise FFBridgeError(code, msg, parsed, status=exc.code) from None
                except FFBridgeError:
                    raise
                except Exception:
                    raise FFBridgeError(f"HTTP_{exc.code}", body[:500], {"raw": body[:500]}, status=exc.code) from None
            except urllib.error.URLError as exc:
                last_url_exc = exc
                if idx + 1 < len(candidate_urls):
                    continue
        raise FFBridgeError("BRIDGE_UNREACHABLE", str(last_url_exc.reason if last_url_exc else "unreachable")) from None

    def rpc(
        self,
        op: str,
        args: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        task_id: str | None = None,
    ) -> Any:
        """Execute a Bridge v3 /rpc call and unwrap `result`, raising FFBridgeError on `ok=False`."""
        env = self.rpc_raw(op, args, timeout=timeout, task_id=task_id)
        if not env.get("ok"):
            code, msg = _extract_bridge_error(env, "BRIDGE_RPC_ERROR", "Unknown bridge error")
            raise FFBridgeError(code, msg, env)
        return env.get("result")

    def batch(
        self,
        calls: list[dict[str, Any]],
        *,
        stop_on_error: bool = False,
        timeout: float | None = None,
    ) -> list[dict[str, Any]]:
        """Execute multiple local RPC calls sequentially over loopback in one Python call."""
        results: list[dict[str, Any]] = []
        for idx, item in enumerate(calls):
            op = item.get("op")
            args = item.get("args") or {}
            try:
                res = self.rpc(str(op), args, timeout=timeout)
                results.append({"index": idx, "op": op, "ok": True, "result": res})
            except FFBridgeError as exc:
                results.append(
                    {
                        "index": idx,
                        "op": op,
                        "ok": False,
                        "error": {"code": exc.code, "message": exc.message},
                    }
                )
                if stop_on_error:
                    break
        return results

    # --- High-frequency read-only shortcuts ---
    def ping(self) -> dict[str, Any]:
        return self.rpc("ping")

    def device_info(self) -> dict[str, Any]:
        return self.rpc("device_info")

    def desktop_mode(self) -> dict[str, Any]:
        return self.rpc("desktop_mode_status")

    def capabilities(self, profile: str | None = None) -> dict[str, Any]:
        args = {"profile": profile} if profile else {}
        return self.rpc("capabilities", args)

    def usage_stats(self) -> dict[str, Any]:
        return self.rpc("get_usage_stats")

    def list_processes(self) -> Any:
        return self.rpc("list_processes")
