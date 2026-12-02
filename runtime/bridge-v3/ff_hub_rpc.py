"""Opt-in Bridge gateway to the shared Hub; no desktop or browser work at import.

The Hub journal is authoritative for Hub mutations. Forward its request key
unchanged; keep session credentials locally inside protected gateway storage
so remote models never receive or transmit session_secret or resume_token.
Never silently create or resume an agent session.
"""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable
import uuid


class HubGatewayError(RuntimeError):
    def __init__(self, code: str, message: str | None = None, /, **details: Any):
        # Positional-only code/message avoids collisions when upstream error
        # details include keys like "code" or "message".
        super().__init__(code)
        self.code = code
        inner = details.pop("message", None)
        self.message = message or (inner if isinstance(inner, str) and inner else code)
        self.details = details


_LOCAL_ONLY_HUB_OPS = frozenset({
    "owner_chrome_flash_probe",
    "hub_cdp_handover_export",
    "hub_cdp_handover_adopt",
    "hub_cdp_handover_commit",
    "hub_cdp_handover_abort",
    "hub_standby_activate",
    "hub_standby_status",
    "hub_shutdown_idle",
})

_PUBLIC_REQUEST_FIELDS = ("op", "args", "session_id", "request_key")
_ALLOWED_REQUEST_FIELDS = frozenset({"op", "args", "session_id", "session_secret", "request_key"})
_PUBLIC_HUB_OPS = frozenset({"capabilities", "hub_status", "route_plan", "session_open", "session_resume"})

_PRIVATE_RESULT_KEYS = frozenset({
    "session_secret",
    "resume_token",
    "_verified_gateway_principal",
    "_mcp_owner",
    "_mcp_pending",
    "_gateway_attestation",
})

_SESSION_STORE_DIRNAME = "gateway-sessions"
_SESSION_STORE_LOCK_NAME = "store.lock"
_SESSION_STORE_TTL_SECONDS = 7 * 86400.0
_SESSION_LOCK_TIMEOUT_SECONDS = 15.0

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[str, threading.RLock] = {}


def _thread_lock_for(path: Path) -> threading.RLock:
    key = os.path.normcase(str(path.resolve(strict=False)))
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _THREAD_LOCKS[key] = lock
        return lock


def _scrub_text(text: str, secret_values: tuple[str, ...]) -> str:
    out = text
    for secret in secret_values:
        if isinstance(secret, str) and len(secret) >= 6:
            out = out.replace(secret, "<redacted>")
    return out


def _scrub_value(value: Any, secret_values: tuple[str, ...] = ()) -> Any:
    if isinstance(value, dict):
        return {
            key: _scrub_value(item, secret_values)
            for key, item in value.items()
            if key not in _PRIVATE_RESULT_KEYS and str(key).lower() not in _PRIVATE_RESULT_KEYS
        }
    if isinstance(value, list):
        return [_scrub_value(item, secret_values) for item in value]
    if isinstance(value, tuple):
        return [_scrub_value(item, secret_values) for item in value]
    if isinstance(value, str) and secret_values:
        return _scrub_text(value, secret_values)
    return value


def _windows_private_security_descriptor(*, inheritable: bool = False):
    """Build a Windows SECURITY_DESCRIPTOR granting FullControl only to SY, BA and current user."""
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)

    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.OpenProcessToken.restype = wintypes.BOOL
    advapi.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.GetTokenInformation.restype = wintypes.BOOL
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
    ]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p

    def check(ok: object, action: str) -> None:
        if not ok:
            raise OSError(ctypes.get_last_error(), action)

    token = wintypes.HANDLE()
    check(advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x0008, ctypes.byref(token)), "OpenProcessToken")
    try:
        size = wintypes.DWORD()
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        check(size.value > 0, "GetTokenInformation(size)")
        user_info = ctypes.create_string_buffer(size.value)
        check(advapi.GetTokenInformation(token, 1, user_info, size, ctypes.byref(size)), "GetTokenInformation(user)")
        sid = ctypes.c_void_p.from_buffer(user_info).value
        sid_text = wintypes.LPWSTR()
        check(advapi.ConvertSidToStringSidW(ctypes.c_void_p(sid), ctypes.byref(sid_text)), "ConvertSidToStringSid")
        try:
            sid_string = sid_text.value
        finally:
            kernel.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
    finally:
        kernel.CloseHandle(token)

    flags = "OICI" if inheritable else ""
    sddl = f"D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};FA;;;{sid_string})"
    security_descriptor = ctypes.c_void_p()
    check(
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(security_descriptor), None
        ),
        "ConvertStringSecurityDescriptorToSecurityDescriptorW",
    )
    return kernel, security_descriptor


def _ensure_private_dir(path: Path) -> None:
    if path.is_dir():
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        path.mkdir(mode=0o700, exist_ok=True)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        return
    import ctypes
    from ctypes import wintypes

    kernel, security_descriptor = _windows_private_security_descriptor(inheritable=True)

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(SecurityAttributes)]
    kernel.CreateDirectoryW.restype = wintypes.BOOL
    attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), security_descriptor, False)
    try:
        ok = kernel.CreateDirectoryW(str(path), ctypes.byref(attrs))
        if not ok:
            error_code = ctypes.get_last_error()
            if error_code != 183:  # ERROR_ALREADY_EXISTS
                raise OSError(error_code, "CreateDirectoryW(private gateway dir)")
    finally:
        kernel.LocalFree(security_descriptor)


def _ensure_private_lock_file(path: Path) -> None:
    """Create the cross-process lock file with an explicit protected owner-only DACL if absent."""
    if path.exists():
        return
    _ensure_private_dir(path.parent)
    if os.name != "nt":
        try:
            fd = os.open(str(path), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
        except FileExistsError:
            pass
        return
    import ctypes
    from ctypes import wintypes

    kernel, security_descriptor = _windows_private_security_descriptor(inheritable=False)

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", ctypes.c_void_p),
            ("bInheritHandle", wintypes.BOOL),
        ]

    kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(SecurityAttributes), wintypes.DWORD,
        wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel.CreateFileW.restype = wintypes.HANDLE
    attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), security_descriptor, False)
    handle = None
    try:
        # GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, CREATE_NEW
        handle = kernel.CreateFileW(
            str(path), 0x80000000 | 0x40000000, 0x1 | 0x2, ctypes.byref(attrs),
            1, 0x80, None,
        )
        invalid = ctypes.c_void_p(-1).value
        if handle == invalid:
            error_code = ctypes.get_last_error()
            if error_code not in (80, 183):  # ERROR_FILE_EXISTS / ERROR_ALREADY_EXISTS
                raise OSError(error_code, "CreateFileW(private gateway lock)")
            handle = None
    finally:
        if handle is not None and handle != ctypes.c_void_p(-1).value:
            kernel.CloseHandle(handle)
        kernel.LocalFree(security_descriptor)


def _write_private_atomic_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write JSON with an owner-only protected DACL created before any bytes hit disk."""
    _ensure_private_dir(path.parent)
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            import msvcrt

            kernel, security_descriptor = _windows_private_security_descriptor()

            class SecurityAttributes(ctypes.Structure):
                _fields_ = [
                    ("nLength", wintypes.DWORD),
                    ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL),
                ]

            kernel.CreateFileW.argtypes = [
                wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                ctypes.POINTER(SecurityAttributes), wintypes.DWORD,
                wintypes.DWORD, wintypes.HANDLE,
            ]
            kernel.CreateFileW.restype = wintypes.HANDLE
            attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), security_descriptor, False)
            handle = None
            try:
                handle = kernel.CreateFileW(
                    str(temporary), 0x40000000, 0, ctypes.byref(attrs),
                    1, 0x80, None,
                )
                invalid = ctypes.c_void_p(-1).value
                if handle == invalid:
                    raise OSError(ctypes.get_last_error(), "CreateFileW(private gateway session)")
                with os.fdopen(msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY), "wb") as stream:
                    handle = None
                    stream.write(encoded)
                    stream.flush()
                    os.fsync(stream.fileno())
            finally:
                if handle is not None and handle != ctypes.c_void_p(-1).value:
                    kernel.CloseHandle(handle)
                kernel.LocalFree(security_descriptor)
        else:
            fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(encoded)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class _GatewaySessionStore:
    """Cross-process protected disk store for HubGateway session credentials.

    Multiple Bridge processes (e.g. port 39073, port 39076, or a draining/standby
    handover pair) can share self.state_dir. Every read/write/delete is serialized
    across threads and processes for local disk I/O only — never held across Hub RPCs.
    """

    def __init__(self, state_dir: Path, *, ttl_seconds: float = _SESSION_STORE_TTL_SECONDS):
        self.root = Path(state_dir) / _SESSION_STORE_DIRNAME
        self.lock_path = self.root / _SESSION_STORE_LOCK_NAME
        self.ttl_seconds = float(ttl_seconds)

    def _entry_path(self, session_id: str) -> Path:
        digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()
        return self.root / f"{digest}.json"

    @contextmanager
    def _locked(self, *, create_dir: bool = True, timeout: float = _SESSION_LOCK_TIMEOUT_SECONDS):
        if create_dir:
            _ensure_private_dir(self.root)
        elif not self.root.is_dir():
            yield False
            return
        with _thread_lock_for(self.lock_path):
            _ensure_private_lock_file(self.lock_path)
            with self.lock_path.open("a+b") as stream:
                stream.seek(0)
                if os.name == "nt":
                    import msvcrt

                    deadline = time.monotonic() + max(0.1, float(timeout))
                    while True:
                        try:
                            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                            break
                        except OSError:
                            if time.monotonic() >= deadline:
                                raise OSError("GATEWAY_SESSION_LOCK_TIMEOUT") from None
                            time.sleep(0.01)
                else:
                    import fcntl

                    fcntl.flock(stream, fcntl.LOCK_EX)
                try:
                    yield True
                finally:
                    stream.seek(0)
                    if os.name == "nt":
                        import msvcrt

                        msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl

                        fcntl.flock(stream, fcntl.LOCK_UN)

    @staticmethod
    def _read_record(path: Path) -> dict[str, Any] | None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("session_id"), str)
            or not data["session_id"]
            or not isinstance(data.get("session_secret"), str)
            or not data["session_secret"]
        ):
            return None
        return data

    def _prune_stale_unlocked(self, now: float) -> None:
        cutoff = now - self.ttl_seconds
        try:
            candidates = list(self.root.glob("*.json"))
        except OSError:
            return
        for candidate in candidates:
            record = self._read_record(candidate)
            if record is None:
                continue
            updated = record.get("updated_at")
            if isinstance(updated, (int, float)) and updated < cutoff:
                try:
                    candidate.unlink(missing_ok=True)
                except OSError:
                    pass

    def get(self, session_id: str) -> dict[str, Any] | None:
        if not isinstance(session_id, str) or not session_id:
            return None
        with self._locked(create_dir=False) as available:
            if not available:
                return None
            record = self._read_record(self._entry_path(session_id))
            if record is None or record.get("session_id") != session_id:
                return None
            return dict(record)

    def save(
        self,
        session_id: str,
        session_secret: str,
        resume_token: str | None,
        *,
        agent_id: str | None = None,
        task_id: str | None = None,
        superseded_session_id: str | None = None,
        remove_prior_owner: bool = False,
    ) -> None:
        now = time.time()
        record: dict[str, Any] = {
            "version": 1,
            "session_id": session_id,
            "session_secret": session_secret,
            "updated_at": now,
        }
        if isinstance(resume_token, str) and resume_token:
            record["resume_token"] = resume_token
        if isinstance(agent_id, str) and agent_id:
            record["agent_id"] = agent_id
        if isinstance(task_id, str) and task_id:
            record["task_id"] = task_id
        with self._locked(create_dir=True):
            _write_private_atomic_json(self._entry_path(session_id), record)
            if superseded_session_id and superseded_session_id != session_id:
                self._entry_path(superseded_session_id).unlink(missing_ok=True)
            if remove_prior_owner and agent_id and task_id:
                try:
                    for candidate in self.root.glob("*.json"):
                        prior = self._read_record(candidate)
                        if (
                            prior is not None
                            and prior.get("session_id") != session_id
                            and prior.get("agent_id") == agent_id
                            and prior.get("task_id") == task_id
                        ):
                            candidate.unlink(missing_ok=True)
                except OSError:
                    pass
            self._prune_stale_unlocked(now)

    def delete(self, session_id: str) -> bool:
        if not isinstance(session_id, str) or not session_id:
            return False
        with self._locked(create_dir=False) as available:
            if not available:
                return False
            path = self._entry_path(session_id)
            existed = path.exists()
            path.unlink(missing_ok=True)
            return existed


def _rewrite_gateway_capabilities(result: dict[str, Any]) -> dict[str, Any]:
    out = dict(result)
    operations = out.get("operations")
    if isinstance(operations, dict):
        ops = {
            name: dict(spec) if isinstance(spec, dict) else spec
            for name, spec in operations.items()
            if name not in _LOCAL_ONLY_HUB_OPS
        }
        ops["session_open"] = {
            "session": False,
            "args": {"agent_id": "str", "task_id": "str", "note": "str?"},
            "session_auth": "gateway_managed",
        }
        ops["session_resume"] = {
            "session": False,
            "explicit": True,
            "session_id_required": True,
            "args": {},
            "session_auth": "gateway_managed",
        }
        out["operations"] = ops
    out["gateway"] = {
        "session_auth": "gateway_managed",
        "credentials_exposed": False,
        "pass_session_id_only": True,
        "explicit_resume_op": "session_resume",
    }
    quickstart = out.get("quickstart")
    if isinstance(quickstart, list):
        rewritten: list[Any] = []
        for item in quickstart:
            if not isinstance(item, str):
                rewritten.append(item)
                continue
            low = item.lower()
            if "session_open" in low and ("session_secret" in low or "resume_token" in low):
                rewritten.append(
                    "session_open {agent_id, task_id} -> keep session_id only; session credentials are managed locally by the Windows Bridge gateway (never pass secrets in tool arguments)"
                )
            elif "session_secret" in low:
                rewritten.append(
                    "send session_id only with every subsequent call (do not pass credentials; the gateway injects auth locally); any call is a heartbeat"
                )
            elif "resume_token" in low or ("session_close" in low and "recovery" in low):
                rewritten.append(
                    "session_close (with stable request_key) when finished and verify cleanup_verified=true and resources_retained=0; explicit recovery uses session_resume with session_id"
                )
            else:
                rewritten.append(item)
        out["quickstart"] = rewritten
    return out


class HubGateway:
    def __init__(self, bridge_root: Path, *, client_factory: Callable | None = None,
                 starter: Callable | None = None):
        self.config_path = Path(bridge_root) / "state" / "universal-agent-runtime.json"
        self.state_dir = Path(bridge_root) / "state" / "hub"
        self._client_factory, self._starter = client_factory, starter

    def _session_store(self) -> _GatewaySessionStore:
        # Derive dynamically from self.state_dir so isolated test fixtures that
        # override gw.state_dir keep signing and session storage aligned.
        return _GatewaySessionStore(self.state_dir)

    def discovery(self) -> dict:
        enabled, status = False, "disabled"
        try:
            config = json.loads(self.config_path.read_text(encoding="utf-8"))
            if (not isinstance(config, dict) or type(config.get("version")) is not int
                    or config["version"] != 1 or type(config.get("enabled")) is not bool):
                raise ValueError("config")
            enabled = config["enabled"]
            status = "enabled" if enabled else "disabled"
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            status = "invalid_config"
        return {
            "version": 1, "available": True, "enabled": enabled, "status": status,
            "bridge_op": "hub", "starts_on_discovery": False,
            "entry_http_path": "/agent/v1", "mcp_transport": "stdio",
            "request_fields": list(_PUBLIC_REQUEST_FIELDS),
            "session_auth": "gateway_managed",
            "session_bootstrap": (
                "session_open {agent_id, task_id}; keep returned session_id only "
                "(credentials stay local in the Windows Bridge gateway; do not pass secrets in tool arguments; "
                "use session_resume with session_id for explicit rotation)"
            ),
            "discovery_op": "capabilities", "route_plan_op": "route_plan",
            "mutation_journal": "hub.request_status",
            "primary_owner_auth_browser_route": "owner_chrome_profile1_hidden_secondary",
            "optional_isolated_browser_route": "isolated_hidden_browser",
            "default_browser_route": "owner_chrome_profile1_hidden_secondary",
            "owner_chrome_requires_explicit_route": True,
            "isolated_substitution_forbidden": True,
            "silent_playwright_fallback": False,
            "cleanup_receipt_fields": ["closed", "cleanup_verified", "resources_retained"],
            "automatic_mutation_replay": False, "foreground_input_available": False,
            "agent_identity": "client labels within trusted same-user transport, not an OS security boundary",
            "stable_client_principal": "bridge-chatgpt-connector",
            "client_identity_proof": "local_gateway_hmac_automatically_provisioned",
            "connector_auto_permission": "verified_windows_bridge_gateway_hidden_chrome_scoped",
            "agent_id_is_not_policy_principal": True,
            "live_browser_or_gui_verified": False,
        }

    def call(self, request: dict) -> dict:
        info = self.discovery()
        if not info["enabled"]:
            raise HubGatewayError("HUB_FEATURE_DISABLED", status=info["status"], execution_started=False)
        if (not isinstance(request, dict) or set(request) - _ALLOWED_REQUEST_FIELDS
                or not isinstance(request.get("op"), str) or not request["op"]
                or not isinstance(request.get("args", {}), dict)):
            raise HubGatewayError("HUB_REQUEST_INVALID", execution_started=False)
        op = request["op"]
        if op in _LOCAL_ONLY_HUB_OPS:
            raise HubGatewayError(
                "HUB_OP_LOCAL_ONLY",
                f"operation '{op}' is local-only and cannot be called through the Windows Bridge gateway",
                op=op,
                execution_started=False,
            )

        store = self._session_store()
        raw_args = request.get("args")
        args = dict(raw_args) if isinstance(raw_args, dict) else {}
        session_id = request.get("session_id")
        explicit_secret = request.get("session_secret")
        explicit_resume = args.get("resume_token")
        secrets_to_scrub: list[str] = []
        if isinstance(explicit_secret, str) and explicit_secret:
            secrets_to_scrub.append(explicit_secret)
        if isinstance(explicit_resume, str) and explicit_resume:
            secrets_to_scrub.append(explicit_resume)

        injected_secret = False
        resumed_from_session_id: str | None = None

        if op == "session_resume":
            stored = store.get(session_id) if isinstance(session_id, str) and session_id else None
            if stored is not None:
                if isinstance(stored.get("session_secret"), str) and stored["session_secret"]:
                    secrets_to_scrub.append(stored["session_secret"])
                if isinstance(stored.get("resume_token"), str) and stored["resume_token"]:
                    secrets_to_scrub.append(stored["resume_token"])
                req_agent = args.get("agent_id")
                req_task = args.get("task_id")
                stored_agent = stored.get("agent_id")
                stored_task = stored.get("task_id")
                if (req_agent is not None and stored_agent and req_agent != stored_agent) or (
                    req_task is not None and stored_task and req_task != stored_task
                ):
                    raise HubGatewayError(
                        "SESSION_IDENTITY_MISMATCH",
                        "agent_id/task_id do not match the stored gateway session",
                        session_id=session_id,
                        execution_started=False,
                        retry_safe=False,
                    )
                token = explicit_resume if (isinstance(explicit_resume, str) and explicit_resume) else stored.get("resume_token")
                if not isinstance(token, str) or not token:
                    raise HubGatewayError(
                        "SESSION_RESUME_UNAVAILABLE",
                        "stored gateway session cannot be resumed; open a new session with session_open",
                        session_id=session_id,
                        execution_started=False,
                        retry_safe=False,
                    )
                agent_id = stored_agent or req_agent
                task_id = stored_task or req_task
                if not isinstance(agent_id, str) or not agent_id or not isinstance(task_id, str) or not task_id:
                    raise HubGatewayError(
                        "IDENTITY_INVALID",
                        "agent_id and task_id are required to resume this session",
                        execution_started=False,
                        retry_safe=False,
                    )
                resumed_from_session_id = session_id
                outbound_args = {**args, "agent_id": agent_id, "task_id": task_id, "resume_token": token}
                outbound: dict[str, Any] = {"op": "session_open", "args": outbound_args}
            elif (
                isinstance(explicit_resume, str) and explicit_resume
                and isinstance(args.get("agent_id"), str) and args["agent_id"]
                and isinstance(args.get("task_id"), str) and args["task_id"]
            ):
                outbound = {"op": "session_open", "args": dict(args)}
            else:
                details = {"execution_started": False, "retry_safe": False}
                if isinstance(session_id, str) and session_id:
                    details["session_id"] = session_id
                raise HubGatewayError(
                    "SESSION_NOT_FOUND",
                    "unknown, closed, or expired gateway session; open a new session with session_open",
                    **details,
                )
        else:
            outbound = dict(request)
            if "session_secret" in outbound and outbound["session_secret"] is None:
                outbound.pop("session_secret", None)
            if isinstance(session_id, str) and session_id and not (isinstance(explicit_secret, str) and explicit_secret):
                stored = store.get(session_id)
                if stored is not None:
                    outbound["session_secret"] = stored["session_secret"]
                    injected_secret = True
                    secrets_to_scrub.append(stored["session_secret"])
                    if isinstance(stored.get("resume_token"), str) and stored["resume_token"]:
                        secrets_to_scrub.append(stored["resume_token"])
                elif op not in _PUBLIC_HUB_OPS:
                    raise HubGatewayError(
                        "SESSION_NOT_FOUND",
                        "unknown, closed, or expired gateway session; open a new session with session_open",
                        session_id=session_id,
                        execution_started=False,
                        retry_safe=False,
                    )

        scrub_tuple = tuple(secrets_to_scrub)

        def _cleanup_on_session_error(err_code: str, err_details: dict[str, Any]) -> None:
            if not (injected_secret and isinstance(session_id, str) and session_id):
                return
            if err_code in {"SESSION_NOT_FOUND", "SESSION_EXPIRED", "SESSION_INVALID"}:
                try:
                    store.delete(session_id)
                except OSError:
                    pass
            elif err_code == "SESSION_CLOSED" and err_details.get("state") in {"superseded", "expired"}:
                try:
                    store.delete(session_id)
                except OSError:
                    pass

        def _raise_sanitized_hub_error(err_code: str, err_message: Any, err_details: dict[str, Any]) -> None:
            _cleanup_on_session_error(err_code, err_details)
            clean_details = _scrub_value(err_details, scrub_tuple)
            if not isinstance(clean_details, dict):
                clean_details = {}
            clean_message = _scrub_text(err_message, scrub_tuple) if isinstance(err_message, str) and err_message else None
            if err_code == "SESSION_ACTIVE_ELSEWHERE":
                if clean_details.pop("resume_token_required", None) is not None:
                    clean_details["session_resume_required"] = True
                clean_message = (
                    "this agent/task already has a session; use a new unique task_id or call session_resume with session_id"
                )
            elif clean_message:
                if "resume_token" in clean_message or "session_secret" in clean_message:
                    clean_message = (
                        clean_message.replace("session_secret", "gateway session auth")
                        .replace("resume_token", "session_resume")
                    )
            raise HubGatewayError(err_code, clean_message, **clean_details) from None

        # Owner-side configuration/grants/secrets are deliberately absent from
        # the Hub RPC API. Arbitrary endpoints, state roots and keys cannot be
        # selected by the caller of this gateway.
        from ff_hub import HubClient, HubError, ensure_running
        from ff_hub_client_identity import ensure_gateway_key, sign_gateway_request
        try:
            # Only this trusted local gateway can add the principal proof.
            # Client-requested proof fields are rejected by _ALLOWED_REQUEST_FIELDS.
            (self._starter or ensure_running)(self.state_dir)
            client = (self._client_factory or HubClient)(self.state_dir)
            # Authentication of the outer Windows Bridge request happens before
            # this local gateway. No local operator step or per-chat grant needed.
            with _thread_lock_for(self.state_dir / "bridge-client-principal.key"):
                ensure_gateway_key(self.state_dir)
            # Sign immediately before I/O. A cold-start Hub may take longer
            # than the attestation TTL to start.
            signed_request = sign_gateway_request(outbound, self.state_dir)
            reply = client.raw(signed_request)
        except HubError as exc:
            _raise_sanitized_hub_error(exc.code, getattr(exc, "message", None), dict(exc.details or {}))
        except (OSError, ValueError, TypeError):
            raise HubGatewayError(
                "HUB_UNREACHABLE",
                "no valid reply from the Hub; the request may have run",
                retry_safe=False,
            ) from None

        if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
            raise HubGatewayError("HUB_REPLY_INVALID", retry_safe=False)
        if reply["ok"] and not isinstance(reply.get("result"), dict):
            raise HubGatewayError("HUB_REPLY_INVALID", retry_safe=False)
        if not reply["ok"]:
            details = reply.get("details") or {}
            if not isinstance(details, dict):
                raise HubGatewayError("HUB_REPLY_INVALID", retry_safe=False)
            _raise_sanitized_hub_error(reply.get("error_code") or "HUB_ERROR", reply.get("message"), details)

        result = reply["result"]
        for field in ("session_secret", "resume_token"):
            val = result.get(field)
            if isinstance(val, str) and val:
                secrets_to_scrub.append(val)
        scrub_tuple = tuple(secrets_to_scrub)

        if op in {"session_open", "session_resume"}:
            new_sid = result.get("session_id")
            new_sec = result.get("session_secret")
            new_res = result.get("resume_token")
            if isinstance(new_sid, str) and new_sid and isinstance(new_sec, str) and new_sec:
                try:
                    store.save(
                        new_sid,
                        new_sec,
                        new_res if isinstance(new_res, str) and new_res else None,
                        agent_id=result.get("agent_id") if isinstance(result.get("agent_id"), str) else None,
                        task_id=result.get("task_id") if isinstance(result.get("task_id"), str) else None,
                        superseded_session_id=resumed_from_session_id,
                        remove_prior_owner=bool(result.get("resumed")),
                    )
                except (OSError, ValueError):
                    raise HubGatewayError(
                        "GATEWAY_SESSION_STORAGE_FAILED",
                        "failed to persist gateway-managed session credentials locally",
                        retry_safe=False,
                    ) from None
                cleaned = _scrub_value(result, scrub_tuple)
                cleaned["session_auth"] = "gateway_managed"
                return cleaned
            return _scrub_value(result, scrub_tuple)

        if (
            op in {"session_close", "task_cancel"}
            and isinstance(session_id, str)
            and session_id
            and result.get("closed") is True
            and result.get("cleanup_verified") is True
            and int(result.get("resources_retained") or 0) == 0
        ):
            try:
                store.delete(session_id)
            except OSError:
                pass

        cleaned = _scrub_value(result, scrub_tuple)
        if op == "capabilities" and isinstance(cleaned, dict):
            return _rewrite_gateway_capabilities(cleaned)
        if op == "hub_status" and isinstance(cleaned, dict) and isinstance(cleaned.get("recovery"), str):
            cleaned["recovery"] = "call session_resume with session_id; request_status by exact key; terminal status by exact ID"
        return cleaned
