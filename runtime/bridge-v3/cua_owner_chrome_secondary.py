"""Owner Chrome Profile 1 hidden managed secondary target over verified browser-level CDP.

Empirical Chrome 158.0.8127.36 basis:
- All Win32 secondary-window paths (`Target.createTarget({newWindow: true, hidden: true})`,
  `windowState: "minimized"`, off-screen coordinates, `ShowWindow(SW_HIDE)`, `DWMWA_CLOAK`,
  and spawning a 2nd `chrome.exe` against the same `User Data`) either fail in Chrome 158
  or produce visible/taskbar/Z-order side effects and MUST remain fail-closed.
- Browser-level loopback CDP `Target.createTarget({url: "about:blank", hidden: true})`
  combined with `Emulation.setDeviceMetricsOverride(1280x800)` inside the ALREADY-RUNNING
  Chrome 158+ `Profile 1` instance creates a windowless hidden WebContents target with:
    * 0 new Win32 HWNDs, 0 taskbar entries, 0 tabs added to the owner's primary window,
    * 0 focus or cursor disturbance,
    * full `Profile 1` auth inheritance (`HttpOnly` cookies + `localStorage`) with ZERO
      profile/cookie file copying and ZERO re-login,
    * full DOM observe/fill/click/read/evaluate and clean `Target.closeTarget` teardown.
- Multi-profile safety: `Target.createTarget({hidden: true})` binds to Chrome's
  `defaultBrowserContextId`. When another profile (e.g. `Default`) owns
  `defaultBrowserContextId`, this module fails closed with
  `OWNER_CHROME_PROFILE_CONTEXT_MISMATCH`.
- Windowless hidden targets have no OS compositor surface; `screenshot` fails closed
  with `HIDDEN_TARGET_SCREENSHOT_UNSUPPORTED`.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request
import uuid

from cua_browser_profiles import linked
from cua_programmatic_discovery import _netstat_text, _parse_local_endpoint, owned_tcp_listeners
from cua_universal_fastpath import _LocalWebSocket, _LocalWebSocketHandshakeError
from ff_win_process_identity import process_creation_token, process_identity_matches

ROUTE_NAME = "owner_chrome_profile1_hidden_secondary"
MIN_HIDDEN_TARGET_CHROME = (158, 0, 8127, 2)
PROFILE_DIR_RE = re.compile(r"^(?:Default|Profile [0-9]+)$")
CHROME_VERSION_RE = re.compile(r"^(Chrome|Chromium)/(\d+)\.(\d+)\.(\d+)\.(\d+)$")
MAX_TARGETS_PER_OWNER = 8
MAX_TARGETS_TOTAL = 24
MAX_FRAMES_PER_TARGET = 24
MAX_CONTROLS_MAIN = 128
MAX_CONTROLS_PER_CHILD_FRAME = 64
MAX_CONTROLS_TOTAL = 256
DEFAULT_VIEWPORT = (1280, 800)

# Windowless hidden targets (Target.createTarget({hidden: true})) have no OS compositor
# BeginMainFrame cycle in Chrome 158+, causing both requestIdleCallback (even with
# {timeout}) and requestAnimationFrame to starve indefinitely. SPAs such as Gemini
# (Angular/RxJS idle-gated loaders like _.HD/_.FD/_.Odc) deadlock their Send action
# without a bounded timer-backed fallback installed before document bootstrap.
_HIDDEN_TARGET_LIVENESS_JS = r"""(() => {
  const G = globalThis;
  const MARK = Symbol.for("__ff_hidden_target_liveness_v1__");
  if (G[MARK]) return;
  try {
    Object.defineProperty(G, MARK, { value: true, configurable: false, enumerable: false });
  } catch (_) {
    G[MARK] = true;
  }
  const nativeSetTimeout = typeof G.setTimeout === "function" ? G.setTimeout.bind(G) : null;
  const nativeClearTimeout = typeof G.clearTimeout === "function" ? G.clearTimeout.bind(G) : null;
  if (!nativeSetTimeout || !nativeClearTimeout) return;
  const nowMs = () => {
    try {
      if (G.performance && typeof G.performance.now === "function") return G.performance.now();
    } catch (_) {}
    return Date.now();
  };
  if (typeof G.requestIdleCallback === "function") {
    const origRIC = G.requestIdleCallback.bind(G);
    const origCancelRIC = typeof G.cancelIdleCallback === "function" ? G.cancelIdleCallback.bind(G) : null;
    const pendingIdle = new Map();
    let nextIdleId = 1;
    G.requestIdleCallback = function requestIdleCallback(cb, opts) {
      if (typeof cb !== "function") {
        throw new TypeError("Failed to execute 'requestIdleCallback': parameter 1 is not of type 'IdleRequestCallback'.");
      }
      const id = nextIdleId++;
      const hasTimeout = !!(opts && typeof opts === "object" && opts.timeout != null && Number.isFinite(Number(opts.timeout)));
      const rawTimeout = hasTimeout ? Math.max(0, Number(opts.timeout)) : null;
      const fallbackDelay = rawTimeout === null ? 24 : Math.min(rawTimeout, 24);
      const entry = { done: false, nativeId: null, timerId: null };
      pendingIdle.set(id, entry);
      const fire = (fromFallback, nativeDeadline) => {
        if (entry.done) return;
        entry.done = true;
        pendingIdle.delete(id);
        if (entry.timerId !== null) {
          nativeClearTimeout(entry.timerId);
          entry.timerId = null;
        }
        if (fromFallback && entry.nativeId !== null && origCancelRIC) {
          try { origCancelRIC(entry.nativeId); } catch (_) {}
          entry.nativeId = null;
        }
        const deadline = nativeDeadline || (() => {
          const started = nowMs();
          return {
            didTimeout: rawTimeout !== null && fallbackDelay >= rawTimeout,
            timeRemaining() {
              const rem = 50 - (nowMs() - started);
              return rem > 0 ? rem : 0;
            },
          };
        })();
        cb(deadline);
      };
      try {
        entry.nativeId = opts === undefined ? origRIC((d) => fire(false, d)) : origRIC((d) => fire(false, d), opts);
      } catch (_) {
        entry.nativeId = null;
      }
      if (!entry.done) {
        entry.timerId = nativeSetTimeout(() => fire(true, null), fallbackDelay);
      }
      return id;
    };
    G.cancelIdleCallback = function cancelIdleCallback(id) {
      const entry = pendingIdle.get(id);
      if (!entry) {
        if (origCancelRIC) {
          try { origCancelRIC(id); } catch (_) {}
        }
        return;
      }
      entry.done = true;
      pendingIdle.delete(id);
      if (entry.timerId !== null) {
        nativeClearTimeout(entry.timerId);
        entry.timerId = null;
      }
      if (entry.nativeId !== null && origCancelRIC) {
        try { origCancelRIC(entry.nativeId); } catch (_) {}
        entry.nativeId = null;
      }
    };
  }
  if (typeof G.requestAnimationFrame === "function") {
    const origRAF = G.requestAnimationFrame.bind(G);
    const origCancelRAF = typeof G.cancelAnimationFrame === "function" ? G.cancelAnimationFrame.bind(G) : null;
    const pendingRaf = new Map();
    let nextRafId = 1;
    G.requestAnimationFrame = function requestAnimationFrame(cb) {
      if (typeof cb !== "function") {
        throw new TypeError("Failed to execute 'requestAnimationFrame': parameter 1 is not of type 'FrameRequestCallback'.");
      }
      const id = nextRafId++;
      const entry = { done: false, nativeId: null, timerId: null };
      pendingRaf.set(id, entry);
      const fire = (fromFallback, ts) => {
        if (entry.done) return;
        entry.done = true;
        pendingRaf.delete(id);
        if (entry.timerId !== null) {
          nativeClearTimeout(entry.timerId);
          entry.timerId = null;
        }
        if (fromFallback && entry.nativeId !== null && origCancelRAF) {
          try { origCancelRAF(entry.nativeId); } catch (_) {}
          entry.nativeId = null;
        }
        cb(typeof ts === "number" ? ts : nowMs());
      };
      try {
        entry.nativeId = origRAF((ts) => fire(false, ts));
      } catch (_) {
        entry.nativeId = null;
      }
      if (!entry.done) {
        entry.timerId = nativeSetTimeout(() => fire(true, null), 32);
      }
      return id;
    };
    G.cancelAnimationFrame = function cancelAnimationFrame(id) {
      const entry = pendingRaf.get(id);
      if (!entry) {
        if (origCancelRAF) {
          try { origCancelRAF(id); } catch (_) {}
        }
        return;
      }
      entry.done = true;
      pendingRaf.delete(id);
      if (entry.timerId !== null) {
        nativeClearTimeout(entry.timerId);
        entry.timerId = null;
      }
      if (entry.nativeId !== null && origCancelRAF) {
        try { origCancelRAF(entry.nativeId); } catch (_) {}
        entry.nativeId = null;
      }
    };
  }
})();"""

_NAMED_KEYS: dict[str, tuple[str, str, int]] = {
    "enter": ("Enter", "Enter", 13),
    "return": ("Enter", "Enter", 13),
    "tab": ("Tab", "Tab", 9),
    "escape": ("Escape", "Escape", 27),
    "esc": ("Escape", "Escape", 27),
    "backspace": ("Backspace", "Backspace", 8),
    "delete": ("Delete", "Delete", 46),
    "del": ("Delete", "Delete", 46),
    "insert": ("Insert", "Insert", 45),
    "space": (" ", "Space", 32),
    "spacebar": (" ", "Space", 32),
    "arrowleft": ("ArrowLeft", "ArrowLeft", 37),
    "arrowup": ("ArrowUp", "ArrowUp", 38),
    "arrowright": ("ArrowRight", "ArrowRight", 39),
    "arrowdown": ("ArrowDown", "ArrowDown", 40),
    "home": ("Home", "Home", 36),
    "end": ("End", "End", 35),
    "pageup": ("PageUp", "PageUp", 33),
    "pagedown": ("PageDown", "PageDown", 34),
}


def _parse_press_key(raw_key: str) -> dict[str, Any]:
    """Parse a key or modifier chord (e.g. 'Enter', 'Shift+Enter', 'Ctrl+k') into KeyboardEventInit fields."""
    ctrl = shift = alt = meta = False
    if raw_key == "+":
        base = "+"
    else:
        tokens: list[str] = []
        i = 0
        while i < len(raw_key):
            j = raw_key.find("+", i)
            if j == -1:
                tokens.append(raw_key[i:])
                break
            if j == i and tokens:
                tokens.append("+")
                i = j + 1
                continue
            tokens.append(raw_key[i:j])
            i = j + 1
            if i == len(raw_key):
                tokens.append("+")
        if not tokens:
            base = raw_key
        else:
            for mod in tokens[:-1]:
                m = mod.strip().lower()
                if m in {"ctrl", "control"}:
                    ctrl = True
                elif m == "shift":
                    shift = True
                elif m in {"alt", "option"}:
                    alt = True
                elif m in {"meta", "cmd", "command", "win", "super"}:
                    meta = True
            base = tokens[-1]

    low = base.lower()
    if base == " ":
        key_val, code_val, key_code = " ", "Space", 32
    elif low in _NAMED_KEYS:
        key_val, code_val, key_code = _NAMED_KEYS[low]
    elif re.fullmatch(r"f([1-9]|1[0-2])", low):
        n = int(low[1:])
        key_val, code_val, key_code = f"F{n}", f"F{n}", 111 + n
    elif len(base) == 1:
        key_val = base
        if "a" <= low <= "z":
            code_val = f"Key{base.upper()}"
            key_code = ord(base.upper())
        elif "0" <= base <= "9":
            code_val = f"Digit{base}"
            key_code = ord(base)
        else:
            code_val = base
            # Non-alphanumeric ASCII codepoints collide with DOM virtual keyCodes (e.g. '.'=46=Delete, "'"=39=ArrowRight).
            key_code = 0
    else:
        key_val, code_val, key_code = base, base, 0

    return {
        "key": key_val,
        "code": code_val,
        "keyCode": key_code,
        "which": key_code,
        "ctrlKey": ctrl,
        "shiftKey": shift,
        "altKey": alt,
        "metaKey": meta,
    }


class OwnerChromeSecondaryError(RuntimeError):
    def __init__(self, code: str, message: str | None = None, **details: Any):
        super().__init__(message or code)
        self.code = code
        self.message = message or code
        self.details = dict(details)


def _version_at_least(version: tuple[int, ...], minimum: tuple[int, ...]) -> bool:
    for a, b in zip(version, minimum):
        if a != b:
            return a > b
    return len(version) >= len(minimum)


def validate_profile_dir_name(profile_dir_name: str) -> str:
    if not isinstance(profile_dir_name, str) or not PROFILE_DIR_RE.fullmatch(profile_dir_name):
        raise OwnerChromeSecondaryError(
            "OWNER_CHROME_PROFILE_INVALID",
            "profile_dir_name must be 'Default' or 'Profile <N>'",
            profile_dir_name=profile_dir_name,
        )
    return profile_dir_name


def valid_url(url: Any) -> str:
    if url is None or url == "":
        return "about:blank"
    if not isinstance(url, str) or len(url) > 8192:
        raise OwnerChromeSecondaryError("URL_INVALID", "URL must be a bounded string", attempted=False)
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        raise OwnerChromeSecondaryError("URL_INVALID", "malformed URL", attempted=False) from None
    if url != "about:blank" and (
        parsed.scheme not in {"http", "https", "chrome", "chrome-extension"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise OwnerChromeSecondaryError(
            "URL_SCHEME_FORBIDDEN",
            "only http(s), chrome, chrome-extension, and about:blank URLs are allowed",
            attempted=False,
        )
    return url


def reject_second_chrome_process_same_profile(
    user_data_dir: str | Path,
    profile_dir_name: str = "Profile 1",
) -> None:
    """Explicit fail-closed guard: never spawn a 2nd Chrome process on the same User Data / Profile."""
    raise OwnerChromeSecondaryError(
        "SECOND_CHROME_PROCESS_SAME_PROFILE_FORBIDDEN",
        "launching a second independent Chrome process against an existing User Data / Profile is forbidden; "
        "connect to the already-running Chrome instance via verified browser-level CDP instead",
        user_data_dir=str(user_data_dir),
        profile_dir_name=str(profile_dir_name),
        attempted=False,
    )


def _default_owner_user_data_dir() -> Path | None:
    local_app = os.environ.get("LOCALAPPDATA")
    if not local_app:
        return None
    return Path(local_app) / "Google" / "Chrome" / "User Data"


def _is_connection_refused(exc: BaseException) -> bool:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, ConnectionRefusedError):
            return True
        if getattr(cur, "winerror", None) == 10061 or getattr(cur, "errno", None) in {111, 61, 10061}:
            return True
        nxt = getattr(cur, "reason", None)
        if isinstance(nxt, BaseException):
            cur = nxt
            continue
        cur = cur.__cause__ or cur.__context__
    return False


def _is_timeout_error(exc: BaseException) -> bool:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, (TimeoutError, socket.timeout)):
            return True
        nxt = getattr(cur, "reason", None)
        if isinstance(nxt, BaseException):
            cur = nxt
            continue
        cur = cur.__cause__ or cur.__context__
    return False


def _parse_chrome_product(browser_str: str, *, allow_chromium: bool = False) -> tuple[str, tuple[int, ...]]:
    text = str(browser_str or "")
    match = CHROME_VERSION_RE.match(text)
    if not match or (match.group(1) == "Chromium" and not allow_chromium):
        raise OwnerChromeSecondaryError(
            "OWNER_CHROME_CDP_INVALID",
            "CDP endpoint is not a supported Google Chrome browser",
            browser=text,
        )
    ver_tuple = tuple(int(match.group(i)) for i in range(2, 6))
    if not _version_at_least(ver_tuple, MIN_HIDDEN_TARGET_CHROME):
        raise OwnerChromeSecondaryError(
            "OWNER_CHROME_VERSION_UNSUPPORTED",
            "Chrome >= 158.0.8127.2 is required for hidden secondary targets",
            chrome_version=".".join(str(x) for x in ver_tuple),
            required=".".join(str(x) for x in MIN_HIDDEN_TARGET_CHROME),
        )
    return text, ver_tuple


def _loopback_json_version(port: int, timeout: float = 2.0) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    url = f"http://127.0.0.1:{port}/json/version"
    try:
        with opener.open(url, timeout=timeout) as resp:
            if resp.status != 200:
                raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_INVALID", f"unexpected HTTP {resp.status}", http_status=int(resp.status))
            raw = resp.read(65537)
    except OwnerChromeSecondaryError:
        raise
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        try:
            exc.close()
        except Exception:
            pass
        if code == 404:
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_CDP_HTTP_DISCOVERY_DISABLED",
                "loopback CDP /json/version returned HTTP 404 (Chrome approval-gated WebSocket-only remote debugging)",
                http_status=404,
                discovery_mode="devtools_active_port_ws_only",
            ) from None
        if code in {401, 403}:
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_CDP_DENIED",
                f"loopback CDP /json/version rejected with HTTP {code}",
                http_status=code,
                denied=True,
                consent_gate="chrome_remote_debugging_dialog",
                hub_policy_separate=True,
                discovery_state="denied",
                execution_started=False,
                attempted=False,
                retry_safe=True,
            ) from None
        raise OwnerChromeSecondaryError(
            "OWNER_CHROME_CDP_INVALID",
            f"unexpected HTTP {code} from /json/version",
            http_status=code,
        ) from None
    except (TimeoutError, ConnectionError, urllib.error.URLError, OSError) as exc:
        if _is_connection_refused(exc):
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_CDP_CONNECTION_REFUSED",
                "loopback CDP port refused connection (listener is not accepting connections or DevToolsActivePort is stale)",
                cause="ConnectionRefusedError",
                refused=True,
                discovery_state="connection_refused",
                port=int(port),
                execution_started=False,
                attempted=False,
                retry_safe=True,
            ) from None
        cause = type(getattr(exc, "reason", exc)).__name__
        raise OwnerChromeSecondaryError(
            "OWNER_CHROME_HIDDEN_SECONDARY_CDP_UNAVAILABLE",
            "browser-level loopback CDP /json/version is unreachable",
            cause=cause,
        ) from exc
    if len(raw) > 65536:
        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_INVALID", "/json/version response too large")
    try:
        data = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_INVALID", "invalid JSON from /json/version") from exc
    if not isinstance(data, dict):
        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_INVALID", "unexpected /json/version payload")
    return data


def _read_devtools_active_port(user_data_dir: Path) -> tuple[int, str]:
    marker = user_data_dir / "DevToolsActivePort"
    if linked(user_data_dir) or linked(marker) or not marker.is_file() or marker.stat().st_size > 4096:
        raise OwnerChromeSecondaryError(
            "OWNER_CHROME_HIDDEN_SECONDARY_CDP_UNAVAILABLE",
            "DevToolsActivePort not present (browser-level remote debugging is not enabled on running Chrome)",
        )
    lines = marker.read_text(encoding="ascii", errors="strict").splitlines()
    if (
        len(lines) != 2
        or not re.fullmatch(r"[1-9][0-9]{0,4}", lines[0])
        or not 0 < int(lines[0]) <= 65535
        or not re.fullmatch(r"/devtools/browser/[A-Za-z0-9_-]{1,128}", lines[1])
    ):
        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_INVALID", "invalid DevToolsActivePort format")
    return int(lines[0]), lines[1]


def _validate_loopback_ws_url(ws_url: str, expected_port: int | None = None, expected_path: str | None = None) -> tuple[int, str, str]:
    parsed = urllib.parse.urlsplit(str(ws_url or ""))
    if (
        parsed.scheme != "ws"
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or not parsed.port
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or not re.fullmatch(r"/devtools/browser/[A-Za-z0-9_-]{1,128}", parsed.path or "")
    ):
        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_INVALID", "non-loopback or invalid browser WebSocket URL")
    if expected_port is not None and parsed.port != expected_port:
        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_INVALID", "CDP WebSocket port mismatch")
    if expected_path is not None and parsed.path != expected_path:
        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_INVALID", "CDP WebSocket path mismatch")
    host = "127.0.0.1" if parsed.hostname in {"127.0.0.1", "localhost"} else f"[{parsed.hostname}]"
    return int(parsed.port), parsed.path, f"ws://{host}:{parsed.port}{parsed.path}"


def _parse_cdp_endpoint(cdp_endpoint: str) -> tuple[int, str | None]:
    parsed = urllib.parse.urlsplit(str(cdp_endpoint or ""))
    if (
        parsed.scheme not in {"http", "ws"}
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or not parsed.port
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise OwnerChromeSecondaryError(
            "OWNER_CHROME_CDP_INVALID",
            "cdp_endpoint must be a loopback http://127.0.0.1:<port> or ws://127.0.0.1:<port>/devtools/browser/<id>",
        )
    if parsed.scheme == "ws":
        port, path, _ = _validate_loopback_ws_url(cdp_endpoint)
        return port, path
    return int(parsed.port), None


def _is_chrome_running_on_windows() -> bool | None:
    if os.name != "nt":
        return None
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$p = @(Get-Process chrome -ErrorAction SilentlyContinue); if ($p.Count -gt 0) { '1' } else { '0' }",
            ],
            capture_output=True,
            text=True,
            timeout=5.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0:
            return proc.stdout.strip().endswith("1")
    except Exception:
        pass
    return None


def _extract_profile_arg_from_cmdline(cmdline: str) -> str | None:
    if not cmdline:
        return None
    m = re.search(
        r'"--profile-directory=([^"]+)"|--profile-directory="([^"]+)"|--profile-directory=([^\s"]+)',
        cmdline,
    )
    if not m:
        return None
    return m.group(1) or m.group(2) or m.group(3)


def _query_process_cmdline_windows(pid: int) -> str | None:
    if os.name != "nt" or not isinstance(pid, int) or pid <= 0:
        return None
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}' -ErrorAction SilentlyContinue).CommandLine",
            ],
            capture_output=True,
            text=True,
            timeout=5.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0:
            val = proc.stdout.strip()
            return val or None
    except Exception:
        pass
    return None


def _read_local_state_active_profiles(user_data_dir: Path | None) -> tuple[str | None, list[str]]:
    """Read ONLY profile directory names from Local State metadata (never cookies/tokens/passwords)."""
    if user_data_dir is None:
        return None, []
    local_state = user_data_dir / "Local State"
    if linked(user_data_dir) or linked(local_state) or not local_state.is_file():
        return None, []
    try:
        if local_state.stat().st_size > 8 * 1024 * 1024:
            return None, []
        data = json.loads(local_state.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, []
    prof = data.get("profile") if isinstance(data, dict) else None
    if not isinstance(prof, dict):
        return None, []
    last_used = prof.get("last_used") if isinstance(prof.get("last_used"), str) else None
    raw_active = prof.get("last_active_profiles")
    active = [str(item) for item in raw_active if isinstance(item, str)] if isinstance(raw_active, list) else []
    return last_used, active


def _query_process_chrome_version_windows(pid: int) -> str | None:
    """Read-only product version metadata for a running chrome.exe PID on Windows."""
    if os.name != "nt" or not isinstance(pid, int) or pid <= 0:
        return None
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                (
                    f"$p = Get-Process -Id {int(pid)} -ErrorAction SilentlyContinue; "
                    "if ($p -and $p.ProcessName -ieq 'chrome') { "
                    "$m = $p.MainModule; "
                    "if ($m -and $m.FileVersionInfo.ProductVersion) { $m.FileVersionInfo.ProductVersion } }"
                ),
            ],
            capture_output=True,
            text=True,
            timeout=5.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0:
            ver = proc.stdout.strip()
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ver):
                return f"Chrome/{ver}"
    except Exception:
        pass
    return None


def _find_listener_pid_for_port(port: int, hint_pid: int | None = None) -> int | None:
    if hint_pid is not None:
        listeners = [x for x in owned_tcp_listeners(hint_pid) if x.get("port") == port]
        if listeners and all(x.get("address") in {"127.0.0.1", "::1"} for x in listeners):
            return int(hint_pid)
        return None
    if os.name != "nt":
        return None
    text = _netstat_text(timeout_s=1.5)
    if text:
        for raw in text.splitlines():
            parts = raw.split()
            if len(parts) < 5 or parts[0].upper() != "TCP" or parts[3].upper() != "LISTENING":
                continue
            parsed = _parse_local_endpoint(parts[1])
            if parsed is None:
                continue
            host, local_port = parsed
            if local_port == int(port) and host in {"127.0.0.1", "::1"} and parts[4].isdigit():
                return int(parts[4])
        return None
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"$c = Get-NetTCPConnection -LocalPort {int(port)} -State Listen -ErrorAction SilentlyContinue | Where-Object {{ $_.LocalAddress -in @('127.0.0.1', '::1') }} | Select-Object -First 1; if ($c) {{ $c.OwningProcess }}",
            ],
            capture_output=True,
            text=True,
            timeout=5.0,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode == 0 and proc.stdout.strip().isdigit():
            return int(proc.stdout.strip())
    except Exception:
        pass
    return None


class _BrowserCDPClient:
    """Thread-safe loopback browser-target CDP client for one already-running Chrome instance."""

    KEEPALIVE_INTERVAL_S = 45.0
    KEEPALIVE_TIMEOUT_S = 15.0
    KEEPALIVE_MAX_CONSECUTIVE_TIMEOUTS = 3

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.socket: _LocalWebSocket | None = None
        self.endpoint: str | None = None
        self.seq = 0
        self.generation = 0
        self._keepalive_stop: threading.Event | None = None
        self.connected_at: float | None = None
        self.keepalive_ok_count = 0
        self.last_keepalive_at: float | None = None
        self.last_keepalive_error: str | None = None

    def stop_keepalive(self) -> None:
        with self._lock:
            if self._keepalive_stop is not None:
                self._keepalive_stop.set()
                self._keepalive_stop = None

    def start_keepalive(self) -> None:
        """Preserve an existing approved socket; never connect or request Chrome consent."""
        with self._lock:
            if self.socket is None:
                return
            if self._keepalive_stop is not None and not self._keepalive_stop.is_set():
                return
            stop = threading.Event()
            self._keepalive_stop = stop
            generation = self.generation
            threading.Thread(
                target=self._keepalive_loop,
                args=(generation, stop),
                name="owner-chrome-approved-cdp-keepalive",
                daemon=True,
            ).start()

    def _keepalive_loop(self, generation: int, stop: threading.Event) -> None:
        consecutive_timeouts = 0
        try:
            while not stop.wait(self.KEEPALIVE_INTERVAL_S):
                with self._lock:
                    if stop.is_set() or self.generation != generation or self.socket is None:
                        return
                    try:
                        # Browser.getVersion is read-only; no new WebSocket or target is created.
                        self.send(
                            "Browser.getVersion",
                            timeout=self.KEEPALIVE_TIMEOUT_S,
                            preserve_on_timeout=True,
                        )
                        consecutive_timeouts = 0
                        self.keepalive_ok_count += 1
                        self.last_keepalive_at = time.time()
                        self.last_keepalive_error = None
                    except OwnerChromeSecondaryError as exc:
                        if exc.code == "OWNER_CHROME_CDP_TIMEOUT":
                            consecutive_timeouts += 1
                            self.last_keepalive_error = f"OWNER_CHROME_CDP_TIMEOUT_{consecutive_timeouts}"
                            if consecutive_timeouts < self.KEEPALIVE_MAX_CONSECUTIVE_TIMEOUTS:
                                continue
                            self.reset()
                        self.last_keepalive_error = exc.code
                        # Socket torn down after real disconnect or repeated timeouts; never reattach here.
                        return
        finally:
            with self._lock:
                stop.set()
                if self._keepalive_stop is stop:
                    self._keepalive_stop = None

    def keepalive_status(self) -> dict[str, Any]:
        with self._lock:
            active = bool(
                self.socket is not None
                and self._keepalive_stop is not None
                and not self._keepalive_stop.is_set()
            )
            return {
                "keepalive_active": active,
                "keepalive_interval_s": float(self.KEEPALIVE_INTERVAL_S),
                "keepalive_timeout_s": float(self.KEEPALIVE_TIMEOUT_S),
                "keepalive_ok_count": int(self.keepalive_ok_count),
                "last_keepalive_at": self.last_keepalive_at,
                "last_keepalive_error": self.last_keepalive_error,
                "connected_at": self.connected_at,
            }

    def connected(self) -> bool:
        with self._lock:
            return self.socket is not None

    def reset(self) -> None:
        with self._lock:
            if self._keepalive_stop is not None:
                self._keepalive_stop.set()
                self._keepalive_stop = None
            sock = self.socket
            self.socket = None
            self.endpoint = None
            self.connected_at = None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def connect(self, ws_url: str, timeout: float = 5.0) -> None:
        with self._lock:
            if self.socket is not None and self.endpoint == ws_url:
                return
            self.reset()
            self.socket = _LocalWebSocket(ws_url, timeout=timeout)
            self.endpoint = ws_url
            self.generation += 1
            self.connected_at = time.time()
            self.keepalive_ok_count = 0
            self.last_keepalive_at = None
            self.last_keepalive_error = None

    def adopt(self, ws: _LocalWebSocket, ws_url: str, *, seq: int = 0) -> None:
        with self._lock:
            self.reset()
            self.socket = ws
            self.endpoint = ws_url
            self.seq = max(int(seq), 0)
            self.generation += 1
            self.connected_at = time.time()
            self.keepalive_ok_count = 0
            self.last_keepalive_at = None
            self.last_keepalive_error = None

    def _send_once(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        if self.socket is None:
            raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_DISCONNECTED", "CDP socket is not connected")
        self.seq += 1
        rid = self.seq
        packet: dict[str, Any] = {"id": rid, "method": method, "params": params or {}}
        if session_id is not None:
            packet["sessionId"] = session_id
        deadline = time.monotonic() + max(0.5, float(timeout))
        self.socket.set_deadline(deadline)
        self.socket.send(json.dumps(packet))
        while True:
            reply = json.loads(self.socket.recv())
            if reply.get("id") != rid:
                continue
            if "error" in reply and reply["error"]:
                err = reply["error"]
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_REJECTED",
                    str(err.get("message") or "CDP command rejected"),
                    cdp_code=err.get("code"),
                    method=method,
                )
            return reply.get("result") if isinstance(reply.get("result"), dict) else {}

    def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        timeout: float = 10.0,
        preserve_on_timeout: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            if self.socket is None:
                raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_DISCONNECTED", "CDP socket is not connected")
            try:
                return self._send_once(method, params, session_id=session_id, timeout=timeout)
            except OwnerChromeSecondaryError:
                raise
            except (TimeoutError, socket.timeout) as exc:
                # Preserve an already-approved socket on a clean keepalive timeout when requested.
                if preserve_on_timeout and not getattr(self.socket, "frame_dirty", False):
                    raise OwnerChromeSecondaryError(
                        "OWNER_CHROME_CDP_TIMEOUT",
                        "CDP keepalive timed out on a clean socket; preserving connection for retry",
                        cause=type(exc).__name__,
                        method=method,
                        outcome_unknown=True,
                        retry_safe=True,
                        connection_preserved=True,
                    ) from exc
                # A slow page-session command must not destroy an already-approved
                # browser-level CDP channel if the WebSocket stream is still clean.
                if session_id is not None and not getattr(self.socket, "frame_dirty", False):
                    try:
                        self._send_once("Browser.getVersion", {}, timeout=2.0)
                    except Exception:
                        pass
                    else:
                        raise OwnerChromeSecondaryError(
                            "OWNER_CHROME_CDP_TIMEOUT",
                            "CDP page command timed out; approved browser connection preserved",
                            cause=type(exc).__name__,
                            method=method,
                            outcome_unknown=True,
                            retry_safe=False,
                            connection_preserved=True,
                        ) from exc
                self.reset()
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_DISCONNECTED",
                    "CDP transport failed during command",
                    cause=type(exc).__name__,
                    method=method,
                    outcome_unknown=True,
                    retry_safe=False,
                ) from exc
            except Exception as exc:
                self.reset()
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_DISCONNECTED",
                    "CDP transport failed during command",
                    cause=type(exc).__name__,
                    method=method,
                    outcome_unknown=True,
                    retry_safe=False,
                ) from exc


def _dom_text_value_expr(element_expr: str) -> str:
    """Read rendered text when available, falling back to DOM text in windowless targets."""
    return (
        f"(()=>{{const e={element_expr};"
        "const visible=typeof e?.innerText==='string'?e.innerText:'';"
        "const raw=typeof e?.textContent==='string'?e.textContent:'';"
        "return visible.trim()?visible:raw;})()"
    )



def _rasterize_pdf_to_png(pdf_bytes: bytes, *, dpi: int = 96) -> bytes | None:
    """Render first page of a CDP Page.printToPDF document to PNG bytes."""
    if not pdf_bytes or not pdf_bytes.startswith(b"%PDF"):
        return None
    try:
        import fitz  # PyMuPDF
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        try:
            if doc.page_count < 1:
                return None
            pix = doc[0].get_pixmap(dpi=dpi, alpha=False)
            png = pix.tobytes("png")
            return png if png.startswith(b"\x89PNG\r\n\x1a\n") else None
        finally:
            doc.close()
    except Exception:
        pass
    try:
        import io
        import pypdfium2 as pdfium
        doc = pdfium.PdfDocument(pdf_bytes)
        try:
            if len(doc) < 1:
                return None
            page = doc[0]
            pil_img = page.render(scale=dpi / 72.0).to_pil()
            buf = io.BytesIO()
            pil_img.save(buf, format="PNG")
            png = buf.getvalue()
            return png if png.startswith(b"\x89PNG\r\n\x1a\n") else None
        finally:
            doc.close()
    except Exception:
        return None

class OwnerChromeHiddenSecondaryManager:
    """Manages windowless hidden secondary targets in an already-running Chrome Profile 1.

    Guarantees:
    - Never launches a second Chrome process against the owner's User Data directory.
    - Never copies cookies, passwords, or any files from the owner's Chrome profile.
    - Never creates a visible or minimized Win32 window, taskbar entry, or tab in owner's window.
    - Enforces `defaultBrowserContextId` verification against `profile_dir_name` (fail-closed
      `OWNER_CHROME_PROFILE_CONTEXT_MISMATCH` on multi-profile mismatch).
    - Strict per-owner target ownership and verified `Target.closeTarget` teardown that never
      touches or closes the owner's primary Chrome windows/tabs.
    """

    def __init__(
        self,
        state_dir: str | Path | None = None,
        *,
        profile_dir_name: str | None = None,
        profile_directory: str | None = None,
        cdp_endpoint: str | None = None,
        user_data_dir: str | Path | None = None,
        chrome_pid: int | None = None,
        profile_verifier: Callable[..., dict[str, Any]] | None = None,
        allow_chromium: bool = False,
        viewport: tuple[int, int] = DEFAULT_VIEWPORT,
    ) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else None
        chosen_profile = profile_dir_name if profile_dir_name is not None else (profile_directory or "Profile 1")
        self.profile_dir_name = validate_profile_dir_name(chosen_profile)
        self.cdp_endpoint = cdp_endpoint
        self.user_data_dir = Path(user_data_dir) if user_data_dir is not None else None
        self.chrome_pid = int(chrome_pid) if chrome_pid is not None else None
        self._profile_verifier = profile_verifier
        self.allow_chromium = bool(allow_chromium)
        self.viewport = (int(viewport[0]), int(viewport[1]))
        self._lock = threading.RLock()
        self._cdp = _BrowserCDPClient()
        self._targets: dict[str, dict[str, Any]] = {}  # tab_id -> record
        self._verified_info: dict[str, Any] | None = None
        self._stopping = False

    def running(self) -> bool:
        with self._lock:
            return self._cdp.connected() or bool(self._targets)

    def _resolve_cdp_info(self, *, timeout_s: float = 3.0) -> dict[str, Any]:
        expected_path: str | None = None
        ws_host = "127.0.0.1"
        udd = self.user_data_dir or _default_owner_user_data_dir()
        if self.cdp_endpoint:
            parsed_ep = urllib.parse.urlsplit(str(self.cdp_endpoint or ""))
            if parsed_ep.hostname == "::1":
                ws_host = "[::1]"
            port, expected_path = _parse_cdp_endpoint(self.cdp_endpoint)
        else:
            if udd is None or not udd.is_dir():
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_HIDDEN_SECONDARY_CDP_UNAVAILABLE",
                    "owner Chrome User Data directory unavailable",
                )
            try:
                port, expected_path = _read_devtools_active_port(udd)
            except OwnerChromeSecondaryError:
                chrome_up = _is_chrome_running_on_windows()
                if chrome_up is False:
                    raise OwnerChromeSecondaryError(
                        "OWNER_CHROME_NOT_RUNNING",
                        "already-running Chrome instance is required; never spawning a second process on owner profile",
                    ) from None
                raise

        listener_pid = _find_listener_pid_for_port(port, hint_pid=self.chrome_pid)
        if self.chrome_pid is not None and listener_pid != self.chrome_pid:
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_LISTENER_NOT_OWNED",
                "loopback CDP listener is not owned by the expected Chrome process",
                port=port,
                expected_pid=self.chrome_pid,
            )

        try:
            version_payload = _loopback_json_version(port, timeout=min(float(timeout_s), 3.0))
        except OwnerChromeSecondaryError as exc:
            if exc.code != "OWNER_CHROME_CDP_HTTP_DISCOVERY_DISABLED":
                raise
            ws_path = expected_path
            if ws_path is None and udd is not None and udd.is_dir():
                try:
                    marker_port, marker_path = _read_devtools_active_port(udd)
                    if marker_port == port:
                        ws_path = marker_path
                except OwnerChromeSecondaryError:
                    ws_path = None
            if ws_path is None:
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_HIDDEN_SECONDARY_CDP_UNAVAILABLE",
                    "loopback CDP /json/version returned HTTP 404 and no matching DevToolsActivePort browser WebSocket path is available",
                    http_status=404,
                    http_discovery_status=404,
                    discovery_mode="devtools_active_port_ws_only",
                    ws_path_unavailable=True,
                ) from None
            ws_port, valid_ws_path, ws_url = _validate_loopback_ws_url(
                f"ws://{ws_host}:{port}{ws_path}",
                expected_port=port,
                expected_path=ws_path,
            )
            local_browser = _query_process_chrome_version_windows(listener_pid) if listener_pid else None
            local_ver_str: str | None = None
            if local_browser:
                _, local_ver_tuple = _parse_chrome_product(local_browser, allow_chromium=self.allow_chromium)
                local_ver_str = ".".join(str(x) for x in local_ver_tuple)
            return {
                "port": ws_port,
                "ws_path": valid_ws_path,
                "ws_url": ws_url,
                "browser": None,
                "local_browser": local_browser,
                "chrome_version": local_ver_str,
                "pid": listener_pid,
                "discovery_mode": "devtools_active_port_ws_only",
                "http_discovery_status": 404,
                "approval_gated": True,
            }

        browser_str, ver_tuple = _parse_chrome_product(
            str(version_payload.get("Browser") or ""),
            allow_chromium=self.allow_chromium,
        )
        ws_port, ws_path, ws_url = _validate_loopback_ws_url(
            str(version_payload.get("webSocketDebuggerUrl") or ""),
            expected_port=port,
            expected_path=expected_path,
        )
        return {
            "port": ws_port,
            "ws_path": ws_path,
            "ws_url": ws_url,
            "browser": browser_str,
            "chrome_version": ".".join(str(x) for x in ver_tuple),
            "pid": listener_pid,
            "discovery_mode": "http_json_version",
            "http_discovery_status": 200,
            "approval_gated": False,
        }

    def _precheck_local_profile_mismatch(self, *, profile_dir_name: str, info: dict[str, Any]) -> None:
        """Fail closed on obvious profile mismatch from OS cmdline / Local State before requesting Chrome confirmation."""
        if self._profile_verifier is not None:
            return
        udd = self.user_data_dir or _default_owner_user_data_dir()
        cmdline = _query_process_cmdline_windows(info["pid"]) if info.get("pid") else None
        cli_profile = _extract_profile_arg_from_cmdline(cmdline or "")
        last_used, active_profiles = _read_local_state_active_profiles(udd)
        common = {
            "cdp_discovered": True,
            "discovery_mode": info.get("discovery_mode"),
            "http_discovery_status": info.get("http_discovery_status"),
            "chrome_version": info.get("chrome_version"),
            "expected_profile": profile_dir_name,
        }
        if len(active_profiles) > 1:
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                "multiple Chrome profiles are active in Local State; "
                f"defaultBrowserContextId can shift away from '{profile_dir_name}', refusing fail-closed",
                last_used=last_used,
                active_profiles=active_profiles,
                **common,
            )
        if cli_profile is not None:
            if cli_profile != profile_dir_name:
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                    f"running Chrome default context belongs to '{cli_profile}', not '{profile_dir_name}'",
                    detected_default_profile=cli_profile,
                    **common,
                )
            if (last_used is not None and last_used != profile_dir_name) or (
                active_profiles and set(active_profiles) != {profile_dir_name}
            ):
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                    f"Chrome Local State active/last_used profile ({last_used!r} / {active_profiles!r}) "
                    f"disagrees with '{profile_dir_name}' despite launch flag",
                    cli_profile=cli_profile,
                    last_used=last_used,
                    active_profiles=active_profiles,
                    **common,
                )
            return
        observed_profile = active_profiles[0] if len(active_profiles) == 1 else last_used
        if observed_profile is not None and observed_profile != profile_dir_name:
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                f"Chrome active profile in Local State is '{observed_profile}', not '{profile_dir_name}'",
                detected_default_profile=observed_profile,
                last_used=last_used,
                active_profiles=active_profiles,
                **common,
            )

    def _approval_required_error(
        self,
        info: dict[str, Any],
        *,
        message: str,
        cause: str | None = None,
    ) -> OwnerChromeSecondaryError:
        details: dict[str, Any] = {
            "cdp_discovered": True,
            "approval_required": True,
            "confirmation_required": True,
            "consent_gate": "chrome_remote_debugging_dialog",
            "hub_policy_separate": True,
            "hub_risk_class": "owner_chrome_hidden_secondary",
            "discovery_mode": info.get("discovery_mode"),
            "http_discovery_status": info.get("http_discovery_status"),
            "chrome_version": info.get("chrome_version"),
            "remedy": "OWNER_CHROME_APPROVE_REMOTE_DEBUGGING_DIALOG",
            "automatic": False,
            "execution_started": False,
            "attempted": False,
            "retry_safe": True,
        }
        if cause:
            details["cause"] = cause
        return OwnerChromeSecondaryError("OWNER_CHROME_CDP_APPROVAL_REQUIRED", message, **details)

    def _connect_ws_classified(self, info: dict[str, Any], *, timeout_s: float) -> bool:
        """Connect browser-level loopback CDP WebSocket and classify refused/denied/approval-required errors without leaking ws_url."""
        if self._cdp.connected() is True and self._cdp.endpoint == info["ws_url"]:
            return True
        try:
            self._cdp.connect(info["ws_url"], timeout=timeout_s)
            return False
        except OwnerChromeSecondaryError:
            raise
        except _LocalWebSocketHandshakeError as exc:
            if exc.status_code in {401, 403, 500} or exc.closed_before_response:
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_DENIED",
                    "Chrome's native remote debugging WebSocket session was denied or closed before approval (separate from Hub policy)",
                    cdp_discovered=True,
                    denied=True,
                    consent_gate="chrome_remote_debugging_dialog",
                    hub_policy_separate=True,
                    discovery_state="denied",
                    discovery_mode=info.get("discovery_mode"),
                    http_discovery_status=info.get("http_discovery_status"),
                    chrome_version=info.get("chrome_version"),
                    ws_http_status=exc.status_code,
                    closed_before_response=exc.closed_before_response,
                    execution_started=False,
                    attempted=False,
                    retry_safe=True,
                ) from None
            if exc.status_code == 404:
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_INVALID",
                    "CDP browser WebSocket endpoint returned HTTP 404 (stale or mismatched DevToolsActivePort)",
                    discovery_mode=info.get("discovery_mode"),
                    http_discovery_status=info.get("http_discovery_status"),
                    ws_http_status=404,
                ) from None
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_CDP_INVALID",
                "CDP WebSocket handshake was rejected",
                discovery_mode=info.get("discovery_mode"),
                http_discovery_status=info.get("http_discovery_status"),
                ws_http_status=exc.status_code,
            ) from None
        except Exception as exc:
            if _is_connection_refused(exc):
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_CONNECTION_REFUSED",
                    "loopback CDP WebSocket port refused connection",
                    cause="ConnectionRefusedError",
                    refused=True,
                    discovery_state="connection_refused",
                    discovery_mode=info.get("discovery_mode"),
                    http_discovery_status=info.get("http_discovery_status"),
                    port=info.get("port"),
                    execution_started=False,
                    attempted=False,
                    retry_safe=True,
                ) from None
            if _is_timeout_error(exc):
                if info.get("approval_gated"):
                    raise self._approval_required_error(
                        info,
                        message=(
                            "Chrome's native remote debugging confirmation dialog is pending; approve the browser prompt in Chrome "
                            "(not clicked automatically; separate from Hub local standing policy)"
                        ),
                        cause="TimeoutError",
                    ) from None
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_HIDDEN_SECONDARY_CDP_UNAVAILABLE",
                    "loopback CDP WebSocket handshake timed out",
                    cause="TimeoutError",
                    discovery_mode=info.get("discovery_mode"),
                    http_discovery_status=info.get("http_discovery_status"),
                ) from None
            if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, EOFError)):
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_DENIED",
                    "Chrome's native remote debugging session was closed or denied during WebSocket handshake (separate from Hub policy)",
                    cdp_discovered=True,
                    denied=True,
                    consent_gate="chrome_remote_debugging_dialog",
                    hub_policy_separate=True,
                    discovery_state="denied",
                    discovery_mode=info.get("discovery_mode"),
                    http_discovery_status=info.get("http_discovery_status"),
                    chrome_version=info.get("chrome_version"),
                    cause=type(exc).__name__,
                    execution_started=False,
                    attempted=False,
                    retry_safe=True,
                ) from None
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_HIDDEN_SECONDARY_CDP_UNAVAILABLE",
                "loopback CDP WebSocket connection failed",
                cause=type(exc).__name__,
                discovery_mode=info.get("discovery_mode"),
                http_discovery_status=info.get("http_discovery_status"),
            ) from None

    def _verify_ws_browser_version(self, info: dict[str, Any], *, timeout_s: float, reused: bool) -> dict[str, Any]:
        if info.get("browser"):
            return info
        try:
            ver_res = self._cdp.send("Browser.getVersion", {}, timeout=min(float(timeout_s), 5.0))
        except OwnerChromeSecondaryError as exc:
            if reused and exc.code == "OWNER_CHROME_CDP_DISCONNECTED":
                raise
            if exc.code == "OWNER_CHROME_CDP_DISCONNECTED":
                if exc.details.get("cause") in {"TimeoutError", "timeout"} and info.get("approval_gated"):
                    raise self._approval_required_error(
                        info,
                        message=(
                            "Chrome's native remote debugging confirmation dialog is pending; approve the browser prompt in Chrome "
                            "(not clicked automatically; separate from Hub local standing policy)"
                        ),
                        cause="TimeoutError",
                    ) from None
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_DENIED",
                    "Chrome's native remote debugging session was closed or denied before Browser.getVersion completed (separate from Hub policy)",
                    cdp_discovered=True,
                    denied=True,
                    consent_gate="chrome_remote_debugging_dialog",
                    hub_policy_separate=True,
                    discovery_state="denied",
                    discovery_mode=info.get("discovery_mode"),
                    http_discovery_status=info.get("http_discovery_status"),
                    chrome_version=info.get("chrome_version"),
                    cause=exc.details.get("cause") or exc.code,
                    execution_started=False,
                    attempted=False,
                    retry_safe=True,
                ) from None
            if exc.code == "OWNER_CHROME_CDP_REJECTED":
                msg_low = exc.message.lower()
                if any(tok in msg_low for tok in ("denied", "forbidden", "unauthorized", "not allowed", "rejected")):
                    raise OwnerChromeSecondaryError(
                        "OWNER_CHROME_CDP_DENIED",
                        "Chrome's native remote debugging rejected Browser.getVersion (separate from Hub policy)",
                        cdp_discovered=True,
                        denied=True,
                        consent_gate="chrome_remote_debugging_dialog",
                        hub_policy_separate=True,
                        discovery_state="denied",
                        discovery_mode=info.get("discovery_mode"),
                        http_discovery_status=info.get("http_discovery_status"),
                        cdp_code=exc.details.get("cdp_code"),
                        execution_started=False,
                        attempted=False,
                        retry_safe=True,
                    ) from None
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_CDP_INVALID",
                    "CDP endpoint rejected Browser.getVersion",
                    discovery_mode=info.get("discovery_mode"),
                    http_discovery_status=info.get("http_discovery_status"),
                    cdp_code=exc.details.get("cdp_code"),
                ) from None
            raise
        product, ver_tuple = _parse_chrome_product(
            str(ver_res.get("product") or ""),
            allow_chromium=self.allow_chromium,
        )
        return {
            **info,
            "browser": product,
            "chrome_version": ".".join(str(x) for x in ver_tuple),
        }

    def _verify_profile_default_context(
        self,
        *,
        profile_dir_name: str,
        info: dict[str, Any],
        timeout_s: float = 5.0,
    ) -> dict[str, Any]:
        """Prove `profile_dir_name` owns Chrome's `defaultBrowserContextId` or fail closed."""
        contexts_res = self._cdp.send("Target.getBrowserContexts", {}, timeout=timeout_s)
        default_ctx = contexts_res.get("defaultBrowserContextId")
        if not isinstance(default_ctx, str) or not default_ctx:
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_PROFILE_CONTEXT_UNVERIFIED",
                "Chrome did not report a valid defaultBrowserContextId",
            )
        targets_res = self._cdp.send("Target.getTargets", {}, timeout=timeout_s)
        target_infos = targets_res.get("targetInfos") or []
        page_contexts = sorted({
            str(item.get("browserContextId"))
            for item in target_infos
            if item.get("type") == "page" and isinstance(item.get("browserContextId"), str) and item.get("browserContextId")
        })
        extra_contexts = [ctx for ctx in page_contexts if ctx != default_ctx]

        if self._profile_verifier is not None:
            verdict = self._profile_verifier(
                profile_dir_name=profile_dir_name,
                default_browser_context_id=default_ctx,
                page_contexts=page_contexts,
                info=info,
            )
            if not isinstance(verdict, dict) or not verdict.get("matched"):
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                    str((verdict or {}).get("reason") or f"{profile_dir_name} does not own Chrome defaultBrowserContextId"),
                    expected_profile=profile_dir_name,
                    default_browser_context_id=default_ctx,
                    page_contexts=page_contexts,
                )
            return {
                "default_browser_context_id": default_ctx,
                "page_contexts": page_contexts,
                "verified_by": str(verdict.get("verified_by") or "verifier"),
            }

        # Multi-profile check: Chrome 158's `defaultBrowserContextId` dynamically tracks
        # the most recently opened/focused profile, and `Target.createTarget({hidden: true})`
        # ONLY binds to `defaultBrowserContextId` (passing another profile's browserContextId
        # fails -32602). Therefore, whenever multiple profile browserContextIds are open in
        # the same Chrome process, fail closed unconditionally unless an explicit
        # `profile_verifier` proved `defaultBrowserContextId` belongs to `profile_dir_name`.
        udd = self.user_data_dir or _default_owner_user_data_dir()
        cmdline = _query_process_cmdline_windows(info["pid"]) if info.get("pid") else None
        cli_profile = _extract_profile_arg_from_cmdline(cmdline or "")
        last_used, active_profiles = _read_local_state_active_profiles(udd)

        if extra_contexts:
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                "multiple Chrome profile contexts are active in the same browser process; "
                f"defaultBrowserContextId can shift away from '{profile_dir_name}', refusing fail-closed",
                expected_profile=profile_dir_name,
                default_browser_context_id=default_ctx,
                page_contexts=page_contexts,
                cli_profile=cli_profile,
                last_used=last_used,
                active_profiles=active_profiles,
            )

        if cli_profile is not None:
            if cli_profile != profile_dir_name:
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                    f"running Chrome default context belongs to '{cli_profile}', not '{profile_dir_name}'",
                    expected_profile=profile_dir_name,
                    detected_default_profile=cli_profile,
                    default_browser_context_id=default_ctx,
                    page_contexts=page_contexts,
                )
            if (last_used is not None and last_used != profile_dir_name) or (
                active_profiles and set(active_profiles) != {profile_dir_name}
            ):
                raise OwnerChromeSecondaryError(
                    "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                    f"Chrome Local State active/last_used profile ({last_used!r} / {active_profiles!r}) "
                    f"disagrees with '{profile_dir_name}' despite launch flag",
                    expected_profile=profile_dir_name,
                    cli_profile=cli_profile,
                    last_used=last_used,
                    active_profiles=active_profiles,
                    default_browser_context_id=default_ctx,
                    page_contexts=page_contexts,
                )
            return {
                "default_browser_context_id": default_ctx,
                "page_contexts": page_contexts,
                "verified_by": "chrome_cmdline_single_profile_context",
            }

        observed_profile = active_profiles[0] if len(active_profiles) == 1 else last_used
        if observed_profile != profile_dir_name:
            raise OwnerChromeSecondaryError(
                "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH",
                f"Chrome default browser context could not be verified as '{profile_dir_name}' "
                f"(observed: {observed_profile!r})",
                expected_profile=profile_dir_name,
                detected_default_profile=observed_profile,
                default_browser_context_id=default_ctx,
                page_contexts=page_contexts,
            )
        return {
            "default_browser_context_id": default_ctx,
            "page_contexts": page_contexts,
            "verified_by": "local_state_single_active_profile",
        }

    def _ensure_connected(
        self,
        *,
        profile_dir_name: str,
        timeout_s: float = 5.0,
        info: dict[str, Any] | None = None,
        allow_reconnect_on_stale: bool = True,
    ) -> dict[str, Any]:
        resolved = dict(info) if info is not None else self._resolve_cdp_info(timeout_s=timeout_s)
        reused = self._connect_ws_classified(resolved, timeout_s=timeout_s)
        try:
            checked_info = self._verify_ws_browser_version(resolved, timeout_s=timeout_s, reused=reused)
            ctx_info = self._verify_profile_default_context(
                profile_dir_name=profile_dir_name,
                info=checked_info,
                timeout_s=timeout_s,
            )
        except OwnerChromeSecondaryError as exc:
            if reused and exc.code == "OWNER_CHROME_CDP_DISCONNECTED":
                self._cdp.reset()
                if not allow_reconnect_on_stale and resolved.get("approval_gated"):
                    raise self._approval_required_error(
                        resolved,
                        message=(
                            "previous Chrome remote debugging session closed; owner Chrome confirmation is required "
                            "to re-establish the connection"
                        ),
                    ) from None
                self._connect_ws_classified(resolved, timeout_s=timeout_s)
                try:
                    checked_info = self._verify_ws_browser_version(resolved, timeout_s=timeout_s, reused=False)
                    ctx_info = self._verify_profile_default_context(
                        profile_dir_name=profile_dir_name,
                        info=checked_info,
                        timeout_s=timeout_s,
                    )
                except Exception:
                    if not self._targets:
                        self._cdp.reset()
                    raise
            else:
                if not self._targets and not (reused and exc.code == "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH"):
                    self._cdp.reset()
                raise
        except Exception:
            if not self._targets:
                self._cdp.reset()
            raise
        merged = {**checked_info, **ctx_info, "profile_dir_name": profile_dir_name}
        self._verified_info = {**merged, "cdp_generation": self._cdp.generation}
        if merged.get("approval_gated"):
            # Only after browser identity and owner profile are verified.
            self._cdp.start_keepalive()
        return merged

    def preflight(
        self,
        *,
        profile_dir_name: str | None = None,
        timeout_s: float = 3.0,
        connect_ws: bool = False,
        allow_new_ws: bool = True,
    ) -> dict[str, Any]:
        """Read-only probe of owner Chrome hidden secondary target eligibility (consent-respecting on HTTP 404)."""
        t0 = time.monotonic()
        target_profile = validate_profile_dir_name(profile_dir_name or self.profile_dir_name)
        try:
            with self._lock:
                info = self._resolve_cdp_info(timeout_s=timeout_s)
                already_connected = self._cdp.connected() is True and self._cdp.endpoint == info["ws_url"]
                if info.get("approval_gated") and not already_connected and not connect_ws:
                    self._precheck_local_profile_mismatch(profile_dir_name=target_profile, info=info)
                    raise self._approval_required_error(
                        info,
                        message=(
                            "Chrome loopback CDP is active via DevToolsActivePort (HTTP /json/version returned 404, "
                            "approval-gated WebSocket-only mode); Chrome's native remote debugging confirmation dialog is "
                            "required when attaching (separate from Hub local standing policy `owner_chrome_hidden_secondary`)"
                        ),
                    )
                if not allow_new_ws and not already_connected:
                    self._precheck_local_profile_mismatch(profile_dir_name=target_profile, info=info)
                    raise OwnerChromeSecondaryError(
                        "OWNER_CHROME_CDP_NOT_CONNECTED",
                        "owner Chrome loopback CDP is not already connected; refusing to initiate a new connection in no-interruption mode",
                        cdp_discovered=True,
                        connected=False,
                        discovery_mode=info.get("discovery_mode"),
                        http_discovery_status=info.get("http_discovery_status"),
                        chrome_version=info.get("chrome_version"),
                        execution_started=False,
                        attempted=False,
                        retry_safe=True,
                    )
                verified = self._ensure_connected(
                    profile_dir_name=target_profile,
                    timeout_s=timeout_s,
                    info=info,
                    allow_reconnect_on_stale=(connect_ws or (allow_new_ws and not info.get("approval_gated"))),
                )
                if not self._targets and not verified.get("approval_gated") and allow_new_ws:
                    # Keep legacy HTTP-200 preflight stateless; preserve owner-approved WS-only sessions
                    # (and existing connected sessions under allow_new_ws=False) so subsequent calls
                    # reuse the already-connected Chrome session without re-prompting.
                    self._cdp.reset()
                connected_now = self._cdp.connected() is True
            return {
                "ok": True,
                "available": True,
                "connected": connected_now,
                "already_connected": already_connected,
                "cdp_discovered": True,
                "approval_required": False,
                "confirmation_required": False,
                "denied": False,
                "refused": False,
                "discovery_mode": verified.get("discovery_mode"),
                "http_discovery_status": verified.get("http_discovery_status"),
                "route": ROUTE_NAME,
                "profile_dir_name": target_profile,
                "chrome_version": verified["chrome_version"],
                "default_browser_context_id": verified["default_browser_context_id"],
                "profile_context_verified": True,
                "profile_verified_by": verified["verified_by"],
                "visible_side_effect_free": True,
                "hidden_target_supported": True,
                "screenshot_supported": False,
                "auth_inheritance": True,
                "profile_copied": False,
                "reason": (
                    "verified Chrome 158+ browser-level loopback CDP via DevToolsActivePort WebSocket (HTTP 404 mode)"
                    if verified.get("discovery_mode") == "devtools_active_port_ws_only"
                    else f"verified Chrome 158+ browser-level loopback CDP on {target_profile} default context"
                ),
                "error_code": None,
                "probe_ms": int((time.monotonic() - t0) * 1000),
            }
        except OwnerChromeSecondaryError as exc:
            with self._lock:
                if not self._targets and not (self._cdp.connected() is True and exc.code == "OWNER_CHROME_PROFILE_CONTEXT_MISMATCH"):
                    self._cdp.reset()
                connected_now = self._cdp.connected() is True
            details = dict(exc.details)
            return {
                "ok": False,
                "available": False,
                "connected": connected_now,
                "already_connected": False,
                "cdp_discovered": bool(details.get("cdp_discovered", False)),
                "approval_required": bool(details.get("approval_required", False)),
                "confirmation_required": bool(details.get("confirmation_required", False)),
                "denied": bool(details.get("denied", False)),
                "refused": bool(details.get("refused", False)),
                "discovery_mode": details.get("discovery_mode"),
                "http_discovery_status": details.get("http_discovery_status"),
                "chrome_version": details.get("chrome_version"),
                **({"consent_gate": details["consent_gate"]} if details.get("consent_gate") else {}),
                **({"hub_policy_separate": details["hub_policy_separate"]} if "hub_policy_separate" in details else {}),
                **({"remedy": details["remedy"]} if details.get("remedy") else {}),
                **({"automatic": details["automatic"]} if "automatic" in details else {}),
                "route": ROUTE_NAME,
                "profile_dir_name": target_profile,
                "profile_context_verified": False,
                "visible_side_effect_free": True,
                "hidden_target_supported": False,
                "screenshot_supported": False,
                "auth_inheritance": False,
                "profile_copied": False,
                "reason": exc.message,
                "error_code": exc.code,
                "details": details,
                "probe_ms": int((time.monotonic() - t0) * 1000),
            }

    def set_default_profile(self, profile_dir_name: str) -> str:
        """Update the default Chrome profile without resetting an approved CDP channel."""
        validated = validate_profile_dir_name(profile_dir_name)
        with self._lock:
            self.profile_dir_name = validated
        return validated

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "ok": True,
                "connected": self._cdp.connected(),
                "route": ROUTE_NAME,
                "profile_dir_name": self.profile_dir_name,
                "active_targets": len(self._targets),
                "owners": sorted({rec["owner"] for rec in self._targets.values()}),
                "chrome_version": self._verified_info.get("chrome_version") if self._verified_info else None,
                "discovery_mode": self._verified_info.get("discovery_mode") if self._verified_info else None,
                "default_browser_context_id": self._verified_info.get("default_browser_context_id") if self._verified_info else None,
                "visible_side_effect_free": True,
                "screenshot_supported": False,
                "cdp_handover_supported": os.name == "nt",
                **self._cdp.keepalive_status(),
            }

    def flash_probe(self, *, target_id: str | None, host: str, pid: int, active: bool) -> dict[str, Any]:
        """Local Bridge-only probe on the existing approved browser connection."""
        from cua_chrome_flash import HOST, TARGET_ID

        if ((target_id is not None or active) and
                (not isinstance(target_id, str) or not TARGET_ID.fullmatch(target_id))
                or not isinstance(host, str) or not HOST.fullmatch(host)
                or type(pid) is not int or pid <= 0 or type(active) is not bool):
            raise OwnerChromeSecondaryError("CHROME_FLASH_PROBE_INVALID")
        # A long hidden-tab call or keepalive must not strand the foreground
        # window. The Bridge also puts a hard deadline on its local HTTP call.
        if not self._lock.acquire(blocking=False):
            raise OwnerChromeSecondaryError("CHROME_FLASH_CDP_BUSY")
        try:
            if not self._cdp._lock.acquire(blocking=False):
                raise OwnerChromeSecondaryError("CHROME_FLASH_CDP_BUSY")
            try:
                verified = self._verified_info or {}
                context = verified.get("default_browser_context_id")
                if (not self._cdp.connected() or not context or verified.get("pid") != pid
                        or verified.get("cdp_generation") != self._cdp.generation):
                    raise OwnerChromeSecondaryError("CHROME_FLASH_CDP_NOT_VERIFIED")
                return self._flash_probe_tab(target_id, host, context, active)
            finally:
                self._cdp._lock.release()
        finally:
            self._lock.release()

    def _flash_probe_tab(self, target_id, host, context, active):
        def call(method, params, session_id=None):
            return self._cdp.send(method, params, session_id=session_id,
                                  timeout=0.5, preserve_on_timeout=True)

        def same_origin(info):
            try:
                url = urllib.parse.urlsplit(info.get("url") or "")
            except ValueError:
                return False
            return url.scheme == "https" and url.netloc in {host, f"{host}:443"}

        def has_window(candidate_id):
            try:
                window_id = call("Browser.getWindowForTarget", {"targetId": candidate_id}).get("windowId")
            except OwnerChromeSecondaryError as exc:
                if exc.code != "OWNER_CHROME_CDP_REJECTED":
                    raise
                return False
            return type(window_id) is int

        if target_id is None:
            pages = call("Target.getTargets", {}).get("targetInfos") or []
            candidates = [info["targetId"] for info in pages
                          if info.get("type") == "page" and info.get("browserContextId") == context and same_origin(info)]
            if len(candidates) > 8:
                raise OwnerChromeSecondaryError("CHROME_FLASH_TARGET_AMBIGUOUS")
            eligible = [candidate for candidate in candidates if has_window(candidate)]
            if len(eligible) != 1:
                raise OwnerChromeSecondaryError("CHROME_FLASH_TARGET_AMBIGUOUS" if eligible
                                                else "CHROME_FLASH_TARGET_WINDOWLESS")
            return {"target_id": eligible[0]}

        params = {"targetId": target_id}
        info = call("Target.getTargetInfo", params).get("targetInfo") or {}
        if info.get("browserContextId") != context:
            raise OwnerChromeSecondaryError("CHROME_FLASH_TARGET_NOT_IN_VERIFIED_PROFILE")
        if not same_origin(info):
            raise OwnerChromeSecondaryError("CHROME_FLASH_TARGET_HOST_CHANGED")
        if not has_window(target_id):
            raise OwnerChromeSecondaryError("CHROME_FLASH_TARGET_WINDOWLESS")
        if info.get("type") != "page":
            raise OwnerChromeSecondaryError("CHROME_FLASH_TARGET_NOT_PAGE")
        if not active:
            return {"target_id": target_id}

        session_id = call("Target.attachToTarget", {**params, "flatten": True})["sessionId"]
        try:
            frame = call("Page.getFrameTree", {}, session_id)["frameTree"]["frame"]
            world = call("Page.createIsolatedWorld", {"frameId": frame["id"]}, session_id)
            result = call("Runtime.evaluate", {
                "contextId": world["executionContextId"],
                "expression": """({
                    expectedOrigin: location.origin === %s,
                    active: document.visibilityState === 'visible' && document.hasFocus(),
                    passwordAutofilled: !!document.querySelector('input[type=password]:autofill')
                })""" % json.dumps(f"https://{host}"),
                "returnByValue": True,
            }, session_id).get("result", {}).get("value")
            if not isinstance(result, dict) or result.get("expectedOrigin") is not True:
                raise OwnerChromeSecondaryError("CHROME_FLASH_TARGET_HOST_CHANGED")
            if result.get("active") is not True:
                raise OwnerChromeSecondaryError("CHROME_FLASH_TAB_NOT_ACTIVE")
            return {"password_autofilled": result.get("passwordAutofilled") is True}
        finally:
            call("Target.detachFromTarget", {"sessionId": session_id})

    def export_approved_cdp_socket(self, *, target_pid: int, target_create_time: int | None = None) -> dict[str, Any]:
        """Duplicate an ALREADY-APPROVED loopback CDP socket for a verified local target PID (Windows only).

        Never opens a new WebSocket or triggers Chrome consent; refuses if active targets exist.
        """
        if os.name != "nt":
            raise OwnerChromeSecondaryError("CDP_HANDOVER_WINDOWS_REQUIRED", "WinSock socket handover requires Windows")
        if type(target_pid) is not int or target_pid <= 0 or target_pid == os.getpid():
            raise OwnerChromeSecondaryError("CDP_HANDOVER_TARGET_INVALID", "invalid handover target PID")
        if target_create_time is not None and (
            type(target_create_time) is not int or not process_identity_matches(target_pid, target_create_time)
        ):
            raise OwnerChromeSecondaryError("CDP_HANDOVER_TARGET_INVALID", "target process identity mismatch")
        with self._lock:
            if self._targets:
                raise OwnerChromeSecondaryError(
                    "CDP_HANDOVER_TARGETS_ACTIVE",
                    "close active hidden targets before handing over the CDP socket",
                    active_targets=len(self._targets),
                )
            with self._cdp._lock:
                ws = self._cdp.socket
                if ws is None or not self._cdp.endpoint or not self._verified_info:
                    raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_DISCONNECTED", "no approved CDP socket to hand over")
                if getattr(ws, "frame_dirty", False):
                    raise OwnerChromeSecondaryError("CDP_HANDOVER_STREAM_DIRTY", "CDP stream is mid-frame; refusing handover")
                raw_sock = getattr(ws, "sock", None)
                if not isinstance(raw_sock, socket.socket):
                    raise OwnerChromeSecondaryError("CDP_HANDOVER_SOCKET_INVALID", "underlying WinSock socket unavailable")
                self._cdp.stop_keepalive()
                try:
                    peer = raw_sock.getpeername()
                    if not isinstance(peer, tuple) or len(peer) < 2 or peer[0] not in {"127.0.0.1", "::1"}:
                        raise OwnerChromeSecondaryError("CDP_HANDOVER_SOCKET_INVALID", "CDP peer is not loopback")
                    # Verify the existing approved socket is still live before duplicating it.
                    self._cdp.send("Browser.getVersion", {}, timeout=2.5)
                    share_bytes = raw_sock.share(target_pid)
                    buffered = ws.buffered_bytes() if hasattr(ws, "buffered_bytes") else b""
                    return {
                        "schema": "ff-cdp-socket-handover-v1",
                        "source_pid": os.getpid(),
                        "source_create_time": process_creation_token(os.getpid()),
                        "socket_share_b64": base64.b64encode(share_bytes).decode("ascii"),
                        "buffered_b64": base64.b64encode(buffered).decode("ascii"),
                        "seq": int(self._cdp.seq),
                        "endpoint": str(self._cdp.endpoint),
                        "verified_info": dict(self._verified_info),
                    }
                except Exception:
                    if self._cdp.connected() and self._verified_info and self._verified_info.get("approval_gated"):
                        self._cdp.start_keepalive()
                    raise

    def commit_cdp_handover(self) -> dict[str, Any]:
        """Release this process's duplicate handle after the peer verified adoption."""
        with self._lock:
            if self._targets:
                raise OwnerChromeSecondaryError("CDP_HANDOVER_TARGETS_ACTIVE", "cannot commit handover with active targets")
            self._cdp.reset()
            self._verified_info = None
            return {"committed": True, "connected": False}

    def abort_cdp_handover(self) -> dict[str, Any]:
        """Resume keepalive if a planned handover did not complete."""
        with self._lock:
            if self._cdp.connected() and self._verified_info and self._verified_info.get("approval_gated"):
                self._cdp.start_keepalive()
            return {"aborted": True, "connected": self._cdp.connected(), **self._cdp.keepalive_status()}

    def adopt_approved_cdp_socket(self, payload: dict[str, Any], *, profile_dir_name: str | None = None) -> dict[str, Any]:
        """Adopt a duplicated ALREADY-APPROVED loopback CDP socket from a verified local Hub process."""
        if os.name != "nt":
            raise OwnerChromeSecondaryError("CDP_HANDOVER_WINDOWS_REQUIRED", "WinSock socket handover requires Windows")
        if not isinstance(payload, dict) or payload.get("schema") != "ff-cdp-socket-handover-v1":
            raise OwnerChromeSecondaryError("CDP_HANDOVER_PAYLOAD_INVALID", "invalid handover payload schema")
        src_pid = payload.get("source_pid")
        src_ctime = payload.get("source_create_time")
        if (
            type(src_pid) is not int
            or src_pid <= 0
            or src_pid == os.getpid()
            or type(src_ctime) is not int
            or not process_identity_matches(src_pid, src_ctime)
        ):
            raise OwnerChromeSecondaryError("CDP_HANDOVER_SOURCE_INVALID", "unverified handover source process")
        raw_share_b64 = payload.get("socket_share_b64")
        raw_buf_b64 = payload.get("buffered_b64", "")
        raw_endpoint = payload.get("endpoint")
        raw_seq = payload.get("seq", 0)
        raw_info = payload.get("verified_info")
        if (
            not isinstance(raw_share_b64, str)
            or not raw_share_b64
            or not isinstance(raw_buf_b64, str)
            or not isinstance(raw_endpoint, str)
            or type(raw_seq) is not int
            or raw_seq < 0
            or not isinstance(raw_info, dict)
        ):
            raise OwnerChromeSecondaryError("CDP_HANDOVER_PAYLOAD_INVALID", "malformed handover payload fields")

        ep_port, ep_path, valid_ws_url = _validate_loopback_ws_url(raw_endpoint)
        target_profile = validate_profile_dir_name(
            profile_dir_name or raw_info.get("profile_dir_name") or self.profile_dir_name
        )
        try:
            share_bytes = base64.b64decode(raw_share_b64, validate=True)
            buffered = base64.b64decode(raw_buf_b64, validate=True) if raw_buf_b64 else b""
        except ValueError:
            raise OwnerChromeSecondaryError("CDP_HANDOVER_SOCKET_INVALID", "invalid base64 socket descriptor") from None

        with self._lock:
            if self._targets:
                raise OwnerChromeSecondaryError("CDP_HANDOVER_TARGETS_ACTIVE", "cannot adopt while targets are active")
            if self._cdp.connected():
                raise OwnerChromeSecondaryError("CDP_HANDOVER_ALREADY_CONNECTED", "CDP socket already connected")
            adopted_sock: socket.socket | None = None
            try:
                adopted_sock = socket.fromshare(share_bytes)
                if adopted_sock.type != socket.SOCK_STREAM:
                    raise OwnerChromeSecondaryError("CDP_HANDOVER_SOCKET_INVALID", "adopted socket is not TCP")
                peer = adopted_sock.getpeername()
                if (
                    not isinstance(peer, tuple)
                    or len(peer) < 2
                    or peer[0] not in {"127.0.0.1", "::1"}
                    or int(peer[1]) != ep_port
                ):
                    raise OwnerChromeSecondaryError("CDP_HANDOVER_SOCKET_INVALID", "adopted socket peer mismatch")
            except OwnerChromeSecondaryError:
                if adopted_sock is not None:
                    try:
                        adopted_sock.close()
                    except OSError:
                        pass
                raise
            except Exception as exc:
                if adopted_sock is not None:
                    try:
                        adopted_sock.close()
                    except OSError:
                        pass
                raise OwnerChromeSecondaryError(
                    "CDP_HANDOVER_SOCKET_INVALID",
                    "failed to restore duplicated WinSock descriptor",
                    cause=type(exc).__name__,
                ) from None

            ws = _LocalWebSocket.from_adopted_socket(adopted_sock, buffered=buffered, timeout=5.0)
            self._cdp.adopt(ws, valid_ws_url, seq=raw_seq)
            try:
                info = {
                    "port": ep_port,
                    "ws_path": ep_path,
                    "ws_url": valid_ws_url,
                    "browser": None,
                    "chrome_version": raw_info.get("chrome_version"),
                    "pid": raw_info.get("pid") or _find_listener_pid_for_port(ep_port, hint_pid=self.chrome_pid),
                    "discovery_mode": raw_info.get("discovery_mode") or "devtools_active_port_ws_only",
                    "http_discovery_status": raw_info.get("http_discovery_status", 404),
                    "approval_gated": bool(raw_info.get("approval_gated", True)),
                }
                checked_info = self._verify_ws_browser_version(info, timeout_s=5.0, reused=True)
                ctx_info = self._verify_profile_default_context(
                    profile_dir_name=target_profile,
                    info=checked_info,
                    timeout_s=5.0,
                )
            except Exception:
                self._cdp.reset()
                raise
            merged = {**checked_info, **ctx_info, "profile_dir_name": target_profile}
            self._verified_info = {**merged, "cdp_generation": self._cdp.generation}
            self.profile_dir_name = target_profile
            if merged.get("approval_gated"):
                self._cdp.start_keepalive()
            return {
                "adopted": True,
                "connected": True,
                "route": ROUTE_NAME,
                "profile_dir_name": target_profile,
                "chrome_version": merged["chrome_version"],
                "default_browser_context_id": merged["default_browser_context_id"],
                "discovery_mode": merged["discovery_mode"],
                **self._cdp.keepalive_status(),
            }

    def _require_target(self, owner: str, tab_or_target_id: Any) -> dict[str, Any]:
        key = str(tab_or_target_id or "")
        rec = self._targets.get(key)
        if rec is None:
            for item in self._targets.values():
                if item["target_id"] == key:
                    rec = item
                    break
        if rec is None:
            raise OwnerChromeSecondaryError("TARGET_NOT_FOUND", "no such hidden secondary target", tab_id=tab_or_target_id)
        if rec["owner"] != owner:
            raise OwnerChromeSecondaryError("TARGET_NOT_OWNED", "target belongs to another agent/task", tab_id=tab_or_target_id)
        return rec

    def _eval_in_session(self, session_id: str, expression: str, timeout_s: float = 10.0) -> Any:
        res = self._cdp.send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
            session_id=session_id,
            timeout=timeout_s,
        )
        if "exceptionDetails" in res:
            raise OwnerChromeSecondaryError("SCRIPT_FAILED", "page script threw an exception", attempted=True, retry_safe=False)
        return res.get("result", {}).get("value")

    def _eval(self, rec: dict[str, Any], expression: str, timeout_s: float = 10.0) -> Any:
        return self._eval_in_session(rec["session_id"], expression, timeout_s=timeout_s)

    def _eval_in_frame(
        self,
        rec: dict[str, Any],
        frame: dict[str, Any] | None,
        expression: str,
        timeout_s: float = 10.0,
    ) -> Any:
        """Evaluate a JS expression in the main frame, a cross-origin OOPIF, or a same-origin iframe."""
        if frame is None or frame.get("kind", "main") == "main":
            return self._eval(rec, expression, timeout_s=timeout_s)
        kind = str(frame.get("kind") or "")
        if kind == "oopif":
            target_id = str(frame.get("target_id") or frame.get("frame_id") or "")
            if not target_id:
                raise OwnerChromeSecondaryError("FRAME_UNAVAILABLE", "missing OOPIF target_id", attempted=False)
            attached = self._cdp.send(
                "Target.attachToTarget",
                {"targetId": target_id, "flatten": True},
                timeout=min(timeout_s, 5.0),
            )
            child_sid = attached.get("sessionId")
            if not isinstance(child_sid, str) or not child_sid:
                raise OwnerChromeSecondaryError("FRAME_UNAVAILABLE", "failed to attach to OOPIF iframe", attempted=False)
            try:
                try:
                    self._eval_in_session(child_sid, _HIDDEN_TARGET_LIVENESS_JS, timeout_s=min(timeout_s, 2.0))
                except OwnerChromeSecondaryError:
                    pass
                return self._eval_in_session(child_sid, expression, timeout_s=timeout_s)
            finally:
                try:
                    self._cdp.send("Target.detachFromTarget", {"sessionId": child_sid}, timeout=2.0)
                except Exception:
                    pass
        if kind == "same_origin":
            frame_id = str(frame.get("frame_id") or "")
            if not frame_id:
                raise OwnerChromeSecondaryError("FRAME_UNAVAILABLE", "missing same-origin frame_id", attempted=False)
            owner_target_id = str(frame.get("owner_target_id") or rec["target_id"])
            parent_sid = rec["session_id"]
            detach_parent = False
            if owner_target_id != rec["target_id"]:
                att = self._cdp.send(
                    "Target.attachToTarget",
                    {"targetId": owner_target_id, "flatten": True},
                    timeout=min(timeout_s, 5.0),
                )
                parent_sid = att.get("sessionId")
                if not isinstance(parent_sid, str) or not parent_sid:
                    raise OwnerChromeSecondaryError("FRAME_UNAVAILABLE", "failed to attach to owner OOPIF", attempted=False)
                detach_parent = True
            obj_id: str | None = None
            try:
                owner_res = self._cdp.send(
                    "DOM.getFrameOwner",
                    {"frameId": frame_id},
                    session_id=parent_sid,
                    timeout=min(timeout_s, 5.0),
                )
                bnid = owner_res.get("backendNodeId")
                if not isinstance(bnid, int):
                    raise OwnerChromeSecondaryError("FRAME_UNAVAILABLE", "frame owner backendNodeId missing", attempted=False)
                desc = self._cdp.send(
                    "DOM.describeNode",
                    {"backendNodeId": bnid, "depth": 1},
                    session_id=parent_sid,
                    timeout=min(timeout_s, 5.0),
                )
                cdoc = (desc.get("node") or {}).get("contentDocument") or {}
                cdoc_bnid = cdoc.get("backendNodeId")
                if not isinstance(cdoc_bnid, int):
                    raise OwnerChromeSecondaryError("FRAME_UNAVAILABLE", "iframe contentDocument unavailable", attempted=False)
                resolved = self._cdp.send(
                    "DOM.resolveNode",
                    {"backendNodeId": cdoc_bnid},
                    session_id=parent_sid,
                    timeout=min(timeout_s, 5.0),
                )
                obj_id = (resolved.get("object") or {}).get("objectId")
                if not isinstance(obj_id, str) or not obj_id:
                    raise OwnerChromeSecondaryError("FRAME_UNAVAILABLE", "failed to resolve iframe contentDocument", attempted=False)
                fn_decl = (
                    "async function(){"
                    "const document=this;"
                    "const window=document.defaultView||globalThis;"
                    "const location=window.location;"
                    "const getComputedStyle=typeof window.getComputedStyle==='function'?window.getComputedStyle.bind(window):globalThis.getComputedStyle;"
                    "const HTMLInputElement=window.HTMLInputElement||globalThis.HTMLInputElement;"
                    "const HTMLTextAreaElement=window.HTMLTextAreaElement||globalThis.HTMLTextAreaElement;"
                    "const HTMLFormElement=window.HTMLFormElement||globalThis.HTMLFormElement;"
                    "const HTMLElement=window.HTMLElement||globalThis.HTMLElement;"
                    "const EventTarget=window.EventTarget||globalThis.EventTarget;"
                    "const Node=window.Node||globalThis.Node;"
                    "const InputEvent=window.InputEvent||globalThis.InputEvent;"
                    "const Event=window.Event||globalThis.Event;"
                    "const KeyboardEvent=window.KeyboardEvent||globalThis.KeyboardEvent;"
                    "const PointerEvent=window.PointerEvent||globalThis.PointerEvent;"
                    "const MouseEvent=window.MouseEvent||globalThis.MouseEvent;"
                    f"return ({expression});"
                    "}"
                )
                res = self._cdp.send(
                    "Runtime.callFunctionOn",
                    {
                        "objectId": obj_id,
                        "functionDeclaration": fn_decl,
                        "returnByValue": True,
                        "awaitPromise": True,
                    },
                    session_id=parent_sid,
                    timeout=timeout_s,
                )
                if "exceptionDetails" in res:
                    raise OwnerChromeSecondaryError("SCRIPT_FAILED", "frame script threw an exception", attempted=True, retry_safe=False)
                return res.get("result", {}).get("value")
            finally:
                if obj_id:
                    try:
                        self._cdp.send("Runtime.releaseObject", {"objectId": obj_id}, session_id=parent_sid, timeout=2.0)
                    except Exception:
                        pass
                if detach_parent and isinstance(parent_sid, str):
                    try:
                        self._cdp.send("Target.detachFromTarget", {"sessionId": parent_sid}, timeout=2.0)
                    except Exception:
                        pass
        raise OwnerChromeSecondaryError("FRAME_UNAVAILABLE", f"unsupported frame kind: {kind}", attempted=False)

    def _discover_frames(self, rec: dict[str, Any], *, timeout_s: float = 5.0) -> list[dict[str, Any]]:
        """Discover main frame plus all same-origin subframes and cross-origin OOPIFs owned by this target."""
        main_frame: dict[str, Any] = {
            "frame_id": str(rec.get("target_id") or ""),
            "kind": "main",
            "target_id": str(rec.get("target_id") or ""),
            "owner_target_id": str(rec.get("target_id") or ""),
            "url": str(rec.get("url") or ""),
            "parent_frame_id": None,
            "cross_origin": False,
        }
        if not self._cdp.connected() or not rec.get("session_id"):
            return [main_frame]

        owned_ids: set[str] = {fid for fid in (main_frame["target_id"], main_frame["frame_id"]) if fid}
        same_origin_frames: list[dict[str, Any]] = []

        def walk_frame_tree(node: dict[str, Any], *, owner_target_id: str, is_root: bool) -> None:
            if not isinstance(node, dict):
                return
            frame = node.get("frame")
            if isinstance(frame, dict):
                fid = str(frame.get("id") or "")
                furl = str(frame.get("url") or "")
                if fid:
                    owned_ids.add(fid)
                    if is_root and owner_target_id == main_frame["target_id"]:
                        main_frame["frame_id"] = fid
                        if furl:
                            main_frame["url"] = furl
                    elif not is_root and len(same_origin_frames) < MAX_FRAMES_PER_TARGET:
                        same_origin_frames.append({
                            "frame_id": fid,
                            "kind": "same_origin",
                            "target_id": owner_target_id,
                            "owner_target_id": owner_target_id,
                            "url": furl,
                            "name": str(frame.get("name") or ""),
                            "parent_frame_id": str(frame.get("parentId") or owner_target_id),
                            "cross_origin": False,
                        })
            for child in node.get("childFrames") or []:
                if isinstance(child, dict):
                    walk_frame_tree(child, owner_target_id=owner_target_id, is_root=False)

        try:
            ft_res = self._cdp.send("Page.getFrameTree", {}, session_id=rec["session_id"], timeout=min(timeout_s, 3.0))
            if isinstance(ft_res.get("frameTree"), dict):
                walk_frame_tree(ft_res["frameTree"], owner_target_id=main_frame["target_id"], is_root=True)
        except OwnerChromeSecondaryError:
            pass

        oopif_frames: list[dict[str, Any]] = []
        seen_oopifs: set[str] = set()
        try:
            target_infos = self._cdp.send("Target.getTargets", {}, timeout=min(timeout_s, 3.0)).get("targetInfos") or []
            iframe_targets = [
                info for info in target_infos
                if isinstance(info, dict) and info.get("type") == "iframe" and isinstance(info.get("targetId"), str)
            ]
            changed = True
            while changed and len(oopif_frames) < MAX_FRAMES_PER_TARGET:
                changed = False
                for info in iframe_targets:
                    tid = str(info.get("targetId") or "")
                    if not tid or tid in seen_oopifs:
                        continue
                    pid = str(info.get("parentId") or "")
                    pfid = str(info.get("parentFrameId") or "")
                    if pid in owned_ids or pfid in owned_ids:
                        seen_oopifs.add(tid)
                        owned_ids.add(tid)
                        changed = True
                        oopif_frames.append({
                            "frame_id": tid,
                            "kind": "oopif",
                            "target_id": tid,
                            "owner_target_id": tid,
                            "url": str(info.get("url") or ""),
                            "title": str(info.get("title") or ""),
                            "parent_frame_id": pfid or pid or main_frame["frame_id"],
                            "cross_origin": True,
                        })
                        if len(oopif_frames) >= MAX_FRAMES_PER_TARGET:
                            break
        except OwnerChromeSecondaryError:
            pass

        filtered_same = [f for f in same_origin_frames if f["frame_id"] not in seen_oopifs]
        return [main_frame, *filtered_same, *oopif_frames][:MAX_FRAMES_PER_TARGET + 1]

    def _resolve_frame(
        self,
        rec: dict[str, Any],
        *,
        frame_id: str | None = None,
        frame_url: str | None = None,
        timeout_s: float = 5.0,
    ) -> dict[str, Any]:
        if frame_id is not None and (not isinstance(frame_id, str) or not frame_id.strip() or len(frame_id) > 256):
            raise OwnerChromeSecondaryError("FRAME_INVALID", "invalid frame_id", attempted=False)
        if frame_url is not None and (not isinstance(frame_url, str) or not frame_url.strip() or len(frame_url) > 8192):
            raise OwnerChromeSecondaryError("FRAME_INVALID", "invalid frame_url", attempted=False)
        want_id = frame_id.strip() if isinstance(frame_id, str) else None
        want_url = frame_url.strip() if isinstance(frame_url, str) else None
        frames = self._discover_frames(rec, timeout_s=timeout_s)
        if want_id:
            matches = [f for f in frames if f.get("frame_id") == want_id or f.get("target_id") == want_id]
            if not matches:
                raise OwnerChromeSecondaryError("FRAME_NOT_FOUND", "no matching frame in owned hidden target", frame_id=want_id, attempted=False)
            chosen = matches[0]
            if want_url and want_url != chosen.get("url") and want_url not in str(chosen.get("url") or ""):
                raise OwnerChromeSecondaryError(
                    "FRAME_NOT_FOUND",
                    "frame_id does not match requested frame_url",
                    frame_id=want_id,
                    frame_url=want_url,
                    actual_url=chosen.get("url"),
                    attempted=False,
                )
            return chosen
        if want_url:
            exact = [f for f in frames if str(f.get("url") or "") == want_url]
            if len(exact) == 1:
                return exact[0]
            if len(exact) > 1:
                raise OwnerChromeSecondaryError("FRAME_AMBIGUOUS", "multiple frames match frame_url; pass frame_id", frame_url=want_url, attempted=False)
            partial = [f for f in frames if want_url in str(f.get("url") or "")]
            if len(partial) == 1:
                return partial[0]
            if len(partial) > 1:
                raise OwnerChromeSecondaryError("FRAME_AMBIGUOUS", "multiple frames contain frame_url; pass frame_id", frame_url=want_url, attempted=False)
            raise OwnerChromeSecondaryError("FRAME_NOT_FOUND", "no frame matches frame_url", frame_url=want_url, attempted=False)
        return frames[0]

    def resolve_frame_url(
        self,
        owner: str,
        tab_or_target_id: Any,
        *,
        frame_id: str | None = None,
        frame_url: str | None = None,
    ) -> str | None:
        """Resolve the current URL of a requested frame inside an owned hidden target (for Hub policy checks)."""
        with self._lock:
            rec = self._require_target(owner, tab_or_target_id)
            frame = self._resolve_frame(rec, frame_id=frame_id, frame_url=frame_url, timeout_s=3.0)
            url = str(frame.get("url") or "")
            if url:
                return url
            if frame.get("kind") != "main":
                try:
                    live = self._eval_in_frame(rec, frame, "({url:location.href})", timeout_s=2.0)
                    if isinstance(live, dict) and live.get("url"):
                        return str(live["url"])
                except OwnerChromeSecondaryError:
                    pass
            return url or None

    @staticmethod
    def _observe_script(token: str, max_controls: int = MAX_CONTROLS_MAIN) -> str:
        return (
            "(()=>{const isSensitive=e=>{const t=String(e.type||'').toLowerCase();"
            "if(t==='password')return true;"
            "const ac=String(e.getAttribute&&e.getAttribute('autocomplete')||'').toLowerCase().trim();"
            "return !!ac&&ac.split(/\\s+/).some(k=>k==='current-password'||k==='new-password'||k==='one-time-code'||k.startsWith('cc-'));};"
            "const nodes=[...document.querySelectorAll('input,textarea,button,select,a,[role=button],[contenteditable=true]')]"
            f".filter(e=>e.getClientRects().length).slice(0,{int(max_controls)});"
            f"window.__ffhsec={{token:{json.dumps(token)},nodes}};"
            f"return {{url:location.href,title:document.title,text:({_dom_text_value_expr('document.body')}).slice(0,16000),"
            "controls:nodes.map((e,i)=>({ref:String(i),tag:e.tagName.toLowerCase(),type:e.type||'',id:e.id,"
            "name:e.getAttribute('aria-label')||e.labels?.[0]?.innerText||e.innerText||e.name||'',"
            "value:isSensitive(e)?'[REDACTED_PASSWORD]':(e.isContentEditable?(e.textContent??''):(e.value??null)),"
            "checked:(e.type==='checkbox'||e.type==='radio')?!!e.checked:null,"
            "selected_text:e.tagName==='SELECT'?(e.selectedOptions?.[0]?.textContent?.trim()??null):null,"
            "readonly:!!e.readOnly,disabled:!!e.disabled}))}})()"
        )

    def _describe(self, rec: dict[str, Any]) -> dict[str, Any]:
        return {
            "tab_id": rec["tab_id"],
            "target_id": rec["target_id"],
            "url": rec["url"],
            "title": rec["title"],
            "state": "live",
            "hidden": True,
            "windowless": True,
            "route": ROUTE_NAME,
            "profile_dir_name": rec["profile_dir_name"],
        }

    def _check_expected_host(self, rec: dict[str, Any], expected_host: Any) -> None:
        if expected_host is None:
            return
        want = str(expected_host).strip().lower().rstrip(".")
        res = self._eval(rec, "({url:location.href})", timeout_s=3.0)
        actual_url = str(res.get("url") or "") if isinstance(res, dict) else ""
        try:
            actual = (urllib.parse.urlsplit(actual_url).hostname or "").lower().rstrip(".")
        except ValueError:
            actual = ""
        if actual != want:
            raise OwnerChromeSecondaryError(
                "TAB_HOST_CHANGED",
                "the live hidden target changed host; authorize its current address before acting",
                expected_host=want,
                actual_host=actual,
                attempted=False,
                retry_safe=False,
            )

    def _check_postcondition(
        self,
        rec: dict[str, Any],
        condition: dict[str, Any],
        timeout_s: float = 8.0,
        *,
        frame: dict[str, Any] | None = None,
        frame_id: str | None = None,
        frame_url: str | None = None,
        check_child_frames: bool = False,
    ) -> bool:
        if not isinstance(condition, dict):
            raise OwnerChromeSecondaryError("POSTCONDITION_REQUIRED", "condition or postcondition dict is required", attempted=False)
        deadline = time.monotonic() + min(max(float(timeout_s), 0.2), 30.0)

        def eval_in(target_frame: dict[str, Any] | None) -> bool:
            def run(expr: str) -> Any:
                if target_frame is None or target_frame.get("kind", "main") == "main":
                    return self._eval(rec, expr)
                return self._eval_in_frame(rec, target_frame, expr, timeout_s=min(float(timeout_s), 5.0))

            ctype = condition.get("type")
            if ctype == "text_includes" and isinstance(condition.get("value"), str):
                return run(f"{_dom_text_value_expr('document.body')}.includes({json.dumps(condition['value'])})") is True
            if ctype == "url_equals" and isinstance(condition.get("value"), str):
                return run(f"location.href==={json.dumps(condition['value'])}") is True
            if ctype == "url_contains" and isinstance(condition.get("value"), str):
                return run(f"location.href.includes({json.dumps(condition['value'])})") is True
            if ctype == "value_equals" and isinstance(condition.get("selector"), str) and isinstance(condition.get("value"), str):
                expr = (
                    f"(()=>{{const n=document.querySelectorAll({json.dumps(condition['selector'])});"
                    f"return n.length===1&&String(n[0].value??'')==={json.dumps(condition['value'])};}})()"
                )
                return run(expr) is True
            if ctype == "checked_equals" and isinstance(condition.get("selector"), str) and type(condition.get("checked")) is bool:
                expr = (
                    f"(()=>{{const n=document.querySelectorAll({json.dumps(condition['selector'])});"
                    f"return n.length===1&&Boolean(n[0].checked)==={json.dumps(condition['checked'])};}})()"
                )
                return run(expr) is True
            if isinstance(condition.get("text_present"), str):
                return run(f"{_dom_text_value_expr('document.body')}.includes({json.dumps(condition['text_present'])})") is True
            if isinstance(condition.get("text_absent"), str):
                return run(f"!({_dom_text_value_expr('document.body')}).includes({json.dumps(condition['text_absent'])})") is True
            if isinstance(condition.get("url_contains"), str):
                return run(f"location.href.includes({json.dumps(condition['url_contains'])})") is True
            if isinstance(condition.get("target"), dict) and isinstance(condition["target"].get("selector"), str):
                sel = condition["target"]["selector"]
                if condition.get("state") == "absent":
                    return run(f"document.querySelectorAll({json.dumps(sel)}).length===0") is True
                if isinstance(condition.get("value"), str):
                    expr = (
                        f"(()=>{{const n=document.querySelectorAll({json.dumps(sel)});"
                        f"return n.length===1&&String(n[0].value??'')==={json.dumps(condition['value'])};}})()"
                    )
                    return run(expr) is True
                if type(condition.get("checked")) is bool:
                    expr = (
                        f"(()=>{{const n=document.querySelectorAll({json.dumps(sel)});"
                        f"return n.length===1&&Boolean(n[0].checked)==={json.dumps(condition['checked'])};}})()"
                    )
                    return run(expr) is True
                return run(f"document.querySelectorAll({json.dumps(sel)}).length===1") is True
            raise OwnerChromeSecondaryError("POSTCONDITION_INVALID", "unsupported postcondition format", attempted=False)

        is_negative = (
            isinstance(condition.get("text_absent"), str)
            or (isinstance(condition.get("target"), dict) and condition.get("state") == "absent")
        )

        def eval_once() -> bool:
            if frame_id is not None or frame_url is not None:
                try:
                    resolved = self._resolve_frame(rec, frame_id=frame_id, frame_url=frame_url, timeout_s=3.0)
                except OwnerChromeSecondaryError as exc:
                    if exc.code == "FRAME_NOT_FOUND":
                        return False
                    raise
                return eval_in(resolved)
            if frame is not None and frame.get("kind", "main") != "main":
                if is_negative:
                    return eval_in(frame)
                if eval_in(None):
                    return True
                return eval_in(frame)
            if eval_in(None):
                return True
            if check_child_frames and not is_negative and self._cdp.connected():
                for cf in self._discover_frames(rec, timeout_s=3.0):
                    if cf.get("kind") == "main":
                        continue
                    try:
                        if eval_in(cf):
                            return True
                    except OwnerChromeSecondaryError as exc:
                        if exc.code not in {"SCRIPT_FAILED", "OWNER_CHROME_CDP_REJECTED", "FRAME_UNAVAILABLE"}:
                            raise
            return False

        while True:
            try:
                if eval_once():
                    return True
            except OwnerChromeSecondaryError as exc:
                if exc.code not in {"SCRIPT_FAILED", "OWNER_CHROME_CDP_REJECTED", "FRAME_UNAVAILABLE"}:
                    raise
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)

    def _target_absent_in_browser(self, target_id: str, *, timeout_s: float = 2.0) -> bool:
        """Return True only when CDP responds to Target.getTargets and confirms target_id is gone."""
        try:
            targets = self._cdp.send("Target.getTargets", {}, timeout=max(0.2, float(timeout_s))).get("targetInfos") or []
        except OwnerChromeSecondaryError:
            return False
        return all(t.get("targetId") != target_id for t in targets)

    def _close_single_target(self, rec: dict[str, Any], *, timeout_s: float = 5.0) -> dict[str, Any]:
        target_id = rec["target_id"]
        tab_id = rec["tab_id"]
        closed_in_browser = False
        already_absent = False
        error_code = None
        try:
            res = self._cdp.send("Target.closeTarget", {"targetId": target_id}, timeout=timeout_s)
            if res.get("success") is True:
                # Chromium returns success as soon as teardown begins; poll boundedly
                # for target removal before declaring TARGET_CLEANUP_UNCONFIRMED.
                verify_deadline = time.monotonic() + min(max(float(timeout_s), 0.2), 2.5)
                while True:
                    remaining = max(0.2, verify_deadline - time.monotonic())
                    targets = self._cdp.send("Target.getTargets", {}, timeout=min(timeout_s, remaining)).get("targetInfos") or []
                    if all(t.get("targetId") != target_id for t in targets):
                        closed_in_browser = True
                        break
                    if time.monotonic() >= verify_deadline:
                        break
                    time.sleep(0.05)
            else:
                # Target.closeTarget returned success=False (e.g. Chrome already destroyed the target).
                # Confirm absence via Target.getTargets before evicting; never drop a genuinely live tab.
                if self._target_absent_in_browser(target_id, timeout_s=min(timeout_s, 2.0)):
                    closed_in_browser = True
                    already_absent = True
            if not closed_in_browser:
                error_code = "TARGET_CLEANUP_UNCONFIRMED"
        except OwnerChromeSecondaryError as exc:
            error_code = exc.code
            closed_in_browser = False
            # When Chrome rejects Target.closeTarget (e.g. "No target with given id found"),
            # verify via Target.getTargets that the target is genuinely gone before evicting.
            if exc.code == "OWNER_CHROME_CDP_REJECTED":
                if self._target_absent_in_browser(target_id, timeout_s=min(timeout_s, 2.0)):
                    closed_in_browser = True
                    already_absent = True
                    error_code = None

        if closed_in_browser and tab_id:
            self._targets.pop(tab_id, None)
        return {
            "closed": closed_in_browser,
            "tab_id": tab_id,
            "target_id": target_id,
            "target_closed_in_browser": closed_in_browser,
            **({"already_absent": True} if already_absent else {}),
            "primary_window_untouched": True,
            "route": ROUTE_NAME,
            **({"error_code": error_code} if error_code else {}),
        }

    def close_target(
        self,
        target_or_tab_id: str | None = None,
        *,
        tab_id: str | None = None,
        timeout_s: float = 5.0,
    ) -> dict[str, Any]:
        """Close a tracked or orphaned hidden target by tab_id or Chrome target_id."""
        lookup_tab = tab_id if isinstance(tab_id, str) and tab_id else None
        lookup_raw = target_or_tab_id if isinstance(target_or_tab_id, str) and target_or_tab_id else None
        if not lookup_tab and not lookup_raw:
            return {
                "closed": False,
                "target_closed_in_browser": False,
                "error_code": "TARGET_ID_REQUIRED",
            }
        with self._lock:
            rec = self._targets.get(lookup_tab) if lookup_tab else None
            if rec is None and lookup_raw:
                rec = self._targets.get(lookup_raw)
            if rec is None and lookup_raw:
                for item in self._targets.values():
                    if item.get("target_id") == lookup_raw:
                        rec = item
                        break
            if rec is not None:
                return self._close_single_target(rec, timeout_s=timeout_s)
            if not self._cdp.connected():
                return {
                    "closed": False,
                    "tab_id": lookup_tab,
                    "target_id": lookup_raw,
                    "target_closed_in_browser": False,
                    "already_untracked": True,
                    "error_code": "OWNER_CHROME_CDP_DISCONNECTED",
                }
            # Untracked in self._targets: if a Chrome target_id is available, verify/close via CDP.
            raw_tid = lookup_raw if (lookup_raw and not lookup_raw.startswith("hsec-")) else None
            if not raw_tid:
                return {
                    "closed": False,
                    "tab_id": lookup_tab or lookup_raw,
                    "target_id": None,
                    "target_closed_in_browser": False,
                    "already_untracked": True,
                    "error_code": "TARGET_ID_REQUIRED",
                }
            res = self._close_single_target({"tab_id": "", "target_id": raw_tid}, timeout_s=timeout_s)
            res["tab_id"] = lookup_tab
            res["already_untracked"] = True
            return res

    def reconcile_orphaned_targets(
        self,
        active_owners: set[str] | frozenset[str],
        *,
        min_age_s: float = 60.0,
        timeout_s: float = 5.0,
    ) -> dict[str, Any]:
        """Close or evict in-memory hidden targets whose owning session is no longer active.

        Active owners' targets are never touched. While CDP is disconnected, targets are
        retained fail-closed. For inactive owners past min_age_s, targets absent from
        Target.getTargets are evicted immediately and targets still open in Chrome are
        closed only after verified removal from Target.getTargets.
        """
        with self._lock:
            if self._stopping or not self._targets:
                return {"checked": 0, "closed": 0, "evicted_absent": 0, "retained": 0, "errors": []}
            if not self._cdp.connected():
                return {
                    "checked": len(self._targets),
                    "closed": 0,
                    "evicted_absent": 0,
                    "retained": len(self._targets),
                    "skipped_reason": "cdp_disconnected",
                    "errors": [],
                }
            try:
                target_infos = self._cdp.send("Target.getTargets", {}, timeout=min(timeout_s, 3.0)).get("targetInfos") or []
            except OwnerChromeSecondaryError as exc:
                return {
                    "checked": len(self._targets),
                    "closed": 0,
                    "evicted_absent": 0,
                    "retained": len(self._targets),
                    "skipped_reason": exc.code,
                    "errors": [{"code": exc.code}],
                }
            live_ids = {t.get("targetId") for t in target_infos if isinstance(t, dict) and t.get("targetId")}
            now = time.time()
            checked = 0
            closed = 0
            evicted_absent = 0
            retained = 0
            errors: list[dict[str, Any]] = []
            for rec in list(self._targets.values()):
                if rec.get("owner") in active_owners:
                    continue
                age_s = now - float(rec.get("created_at") or 0.0)
                if age_s < float(min_age_s):
                    continue
                checked += 1
                tid = rec.get("target_id")
                tab_id = rec.get("tab_id")
                if tid not in live_ids:
                    self._targets.pop(tab_id, None)
                    evicted_absent += 1
                    continue
                res = self._close_single_target(rec, timeout_s=timeout_s)
                if res.get("target_closed_in_browser"):
                    closed += 1
                else:
                    retained += 1
                    errors.append({
                        "tab_id": tab_id,
                        "target_id": tid,
                        "code": res.get("error_code") or "TARGET_CLEANUP_UNCONFIRMED",
                    })
            return {
                "checked": checked,
                "closed": closed,
                "evicted_absent": evicted_absent,
                "retained": retained,
                "errors": errors,
            }

    def call(self, op: str, args: dict[str, Any] | None = None, *, timeout: float = 30.0) -> dict[str, Any]:
        args = dict(args or {})
        if op == "preflight":
            return self.preflight(
                profile_dir_name=args.get("profile_dir_name"),
                timeout_s=min(timeout, 5.0),
                connect_ws=bool(args.get("connect_ws", False)),
                allow_new_ws=bool(args.get("allow_new_ws", True)),
            )
        if op == "status":
            return self.status()
        if op == "shutdown":
            return self.shutdown(close_targets=args.get("close_targets", True))

        with self._lock:
            if self._stopping:
                raise OwnerChromeSecondaryError("MANAGER_SHUTTING_DOWN", "manager is shutting down")
            owner = str(args.get("owner") or "")
            if not owner:
                raise OwnerChromeSecondaryError("OWNER_REQUIRED", "owner identity is required", attempted=False)

            if op == "open":
                if args.get("spawn_new_process") is True:
                    reject_second_chrome_process_same_profile(
                        self.user_data_dir or _default_owner_user_data_dir() or "owner-user-data",
                        str(args.get("profile_dir_name") or self.profile_dir_name),
                    )
                if args.get("copy_profile") is True:
                    raise OwnerChromeSecondaryError(
                        "OWNER_PROFILE_COPY_FORBIDDEN",
                        "copying owner Chrome profile/cookie files is strictly forbidden",
                        attempted=False,
                    )
                if args.get("foreground") is True:
                    raise OwnerChromeSecondaryError(
                        "FOREGROUND_ROUTE_REQUIRED",
                        "owner Chrome hidden secondary route never uses foreground input",
                        attempted=False,
                    )
                if args.get("new_window") is True:
                    raise OwnerChromeSecondaryError(
                        "OWNER_CHROME_NEW_WINDOW_HIDDEN_UNSUPPORTED",
                        "Chrome 158 rejects Target.createTarget({newWindow: true, hidden: true}) and visible/minimized "
                        "secondary windows cause Win32 taskbar/focus side effects",
                        attempted=False,
                    )
                if args.get("window_state") is not None:
                    raise OwnerChromeSecondaryError(
                        "OWNER_CHROME_MINIMIZED_VISIBLE_SIDE_EFFECT_FORBIDDEN",
                        "windowState (including minimized) creates a visible taskbar HWND side effect",
                        attempted=False,
                    )
                profile_dir = validate_profile_dir_name(args.get("profile_dir_name") or self.profile_dir_name)
                url = valid_url(args.get("url"))
                if sum(1 for r in self._targets.values() if r["owner"] == owner) >= MAX_TARGETS_PER_OWNER:
                    raise OwnerChromeSecondaryError("TARGET_LIMIT_OWNER", "owner reached max hidden targets", attempted=False)
                if len(self._targets) >= MAX_TARGETS_TOTAL:
                    raise OwnerChromeSecondaryError("TARGET_LIMIT_TOTAL", "global hidden target pool full", attempted=False)

                verified = self._ensure_connected(profile_dir_name=profile_dir, timeout_s=min(timeout, 10.0))
                created = self._cdp.send("Target.createTarget", {"url": "about:blank", "hidden": True}, timeout=min(timeout, 10.0))
                target_id = created.get("targetId")
                if not isinstance(target_id, str) or not target_id:
                    raise OwnerChromeSecondaryError("HIDDEN_TARGET_CREATE_FAILED", "Chrome did not return targetId")

                # Verify target has NO OS browser window attached (zero visible side effect proof).
                window_attached = False
                try:
                    self._cdp.send("Browser.getWindowForTarget", {"targetId": target_id}, timeout=2.0)
                    window_attached = True
                except OwnerChromeSecondaryError:
                    window_attached = False
                if window_attached:
                    try:
                        self._cdp.send("Target.closeTarget", {"targetId": target_id}, timeout=3.0)
                    except Exception:
                        pass
                    raise OwnerChromeSecondaryError(
                        "OWNER_CHROME_HIDDEN_TARGET_WINDOW_LEAK",
                        "hidden target unexpectedly attached to a browser window; closed fail-closed",
                    )

                tab_id = "hsec-" + secrets.token_hex(8)
                try:
                    attached = self._cdp.send(
                        "Target.attachToTarget",
                        {"targetId": target_id, "flatten": True},
                        timeout=min(timeout, 10.0),
                    )
                    session_id = attached.get("sessionId")
                    if not isinstance(session_id, str) or not session_id:
                        raise OwnerChromeSecondaryError("HIDDEN_TARGET_ATTACH_FAILED", "missing sessionId")

                    vp = args.get("viewport")
                    width = int(vp.get("width", self.viewport[0])) if isinstance(vp, dict) else self.viewport[0]
                    height = int(vp.get("height", self.viewport[1])) if isinstance(vp, dict) else self.viewport[1]
                    width = min(max(width, 320), 3840)
                    height = min(max(height, 240), 2160)
                    self._cdp.send(
                        "Emulation.setDeviceMetricsOverride",
                        {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": False},
                        session_id=session_id,
                        timeout=5.0,
                    )
                    self._cdp.send("Page.enable", {}, session_id=session_id, timeout=5.0)
                    self._cdp.send(
                        "Emulation.setFocusEmulationEnabled",
                        {"enabled": True},
                        session_id=session_id,
                        timeout=5.0,
                    )
                    self._cdp.send(
                        "Page.addScriptToEvaluateOnNewDocument",
                        {"source": _HIDDEN_TARGET_LIVENESS_JS},
                        session_id=session_id,
                        timeout=5.0,
                    )
                    rec = {
                        "tab_id": tab_id,
                        "target_id": target_id,
                        "session_id": session_id,
                        "owner": owner,
                        "profile_dir_name": profile_dir,
                        "default_browser_context_id": verified["default_browser_context_id"],
                        "url": "about:blank",
                        "title": "",
                        "snapshot": None,
                        "snapshot_refs": {},
                        "viewport": {"width": width, "height": height},
                        "created_at": time.time(),
                    }
                    if url == "about:blank":
                        try:
                            self._eval(rec, _HIDDEN_TARGET_LIVENESS_JS, timeout_s=3.0)
                        except OwnerChromeSecondaryError:
                            pass
                    if url != "about:blank":
                        nav = self._cdp.send("Page.navigate", {"url": url}, session_id=session_id, timeout=min(timeout, 15.0))
                        if nav.get("errorText"):
                            raise OwnerChromeSecondaryError(
                                "NAVIGATION_FAILED",
                                str(nav["errorText"]),
                                attempted=True,
                                retry_safe=False,
                            )
                        open_wait_s = min(
                            max(float(args.get("timeout_ms", 10000)) / 1000.0, 0.2),
                            min(timeout, 25.0),
                        )
                        dl = time.monotonic() + open_wait_s
                        while time.monotonic() < dl:
                            try:
                                ready = self._eval(rec, "({rs:document.readyState, url:location.href, title:document.title})", timeout_s=3.0)
                            except OwnerChromeSecondaryError as exc:
                                if exc.code in {"SCRIPT_FAILED", "OWNER_CHROME_CDP_REJECTED"}:
                                    time.sleep(0.05)
                                    continue
                                raise
                            if isinstance(ready, dict) and ready.get("url") and ready["url"] != "about:blank":
                                rec["url"] = str(ready["url"])
                                rec["title"] = str(ready.get("title") or "")
                                if ready.get("rs") in {"interactive", "complete"}:
                                    break
                            time.sleep(0.05)
                    self._targets[tab_id] = rec
                    return {
                        "tab_id": tab_id,
                        "target_id": target_id,
                        "route": ROUTE_NAME,
                        "profile_dir_name": profile_dir,
                        "default_browser_context_id": verified["default_browser_context_id"],
                        "chrome_version": verified["chrome_version"],
                        "auth_inherited": True,
                        "profile_copied": False,
                        "hidden": True,
                        "windowless": True,
                        "visible_window_created": False,
                        "taskbar_window_created": False,
                        "owner_tab_strip_modified": False,
                        "physical_input_used": False,
                        "screenshot_supported": False,
                        "url": rec["url"],
                        "title": rec["title"],
                        "viewport": dict(rec["viewport"]),
                    }
                except Exception:
                    try:
                        self._cdp.send("Target.closeTarget", {"targetId": target_id}, timeout=3.0)
                    except Exception:
                        pass
                    raise

            if op == "list":
                mine = [self._describe(rec) for rec in self._targets.values() if rec["owner"] == owner]
                return {"tabs": mine, "route": ROUTE_NAME}

            if op == "close_owner":
                forget_unconfirmed = bool(args.get("forget_unconfirmed", False))
                owned = [rec for rec in list(self._targets.values()) if rec["owner"] == owner]
                closed_count = 0
                unconfirmed: list[str] = []
                errors: list[dict[str, Any]] = []
                results: list[dict[str, Any]] = []
                for rec in owned:
                    res = self._close_single_target(rec, timeout_s=min(timeout, 5.0))
                    results.append(res)
                    if res["target_closed_in_browser"]:
                        closed_count += 1
                    else:
                        if forget_unconfirmed:
                            self._targets.pop(rec["tab_id"], None)
                        unconfirmed.append(rec["tab_id"])
                        errors.append({
                            "tab_id": rec["tab_id"],
                            "target_id": rec["target_id"],
                            "code": res.get("error_code") or "TARGET_CLEANUP_UNCONFIRMED",
                        })
                return {
                    "closed": closed_count,
                    "unconfirmed": unconfirmed,
                    "errors": errors,
                    "results": results,
                    "primary_window_untouched": True,
                }

            rec = self._require_target(owner, args.get("tab_id") or args.get("target_id"))

            if op == "close":
                res = self._close_single_target(rec, timeout_s=min(timeout, 5.0))
                if not res["target_closed_in_browser"]:
                    raise OwnerChromeSecondaryError(
                        res.get("error_code") or "TARGET_CLEANUP_UNCONFIRMED",
                        "could not verify hidden secondary target closure",
                        tab_id=rec["tab_id"],
                        target_id=rec["target_id"],
                        target_closed_in_browser=False,
                        retry_safe=False,
                    )
                return res

            if op == "screenshot":
                shot_err_msg = None
                for from_surface in (True, False):
                    try:
                        params: dict[str, Any] = {"format": "png", "fromSurface": from_surface}
                        if args.get("full_page"):
                            params["captureBeyondViewport"] = True
                        res = self._cdp.send(
                            "Page.captureScreenshot",
                            params,
                            session_id=rec["session_id"],
                            timeout=2.5,
                        )
                        data_b64 = res.get("data") if isinstance(res, dict) else None
                        if isinstance(data_b64, str) and data_b64:
                            raw = base64.b64decode(data_b64)
                            if raw.startswith(b"\x89PNG\r\n\x1a\n"):
                                return {
                                    "route": ROUTE_NAME,
                                    "tab_id": rec["tab_id"],
                                    "target_id": rec["target_id"],
                                    "engine": "CDP_PAGE_CAPTURE_SCREENSHOT",
                                    "from_surface": from_surface,
                                    "image_mime": "image/png",
                                    "image_base64": data_b64,
                                    "image_sha256": hashlib.sha256(raw).hexdigest(),
                                    "bytes": len(raw),
                                    "visible_to_owner": False,
                                }
                    except Exception as exc:
                        shot_err_msg = str(exc)
                try:
                    pdf_res = self._cdp.send(
                        "Page.printToPDF",
                        {
                            "printBackground": True,
                            "preferCSSPageSize": False,
                            "marginTop": 0,
                            "marginBottom": 0,
                            "marginLeft": 0,
                            "marginRight": 0,
                            "paperWidth": 13.3333,
                            "paperHeight": 7.5 if not args.get("full_page") else 16.0,
                            "scale": 1.0,
                        },
                        session_id=rec["session_id"],
                        timeout=6.0,
                    )
                    pdf_b64 = pdf_res.get("data") if isinstance(pdf_res, dict) else None
                    if isinstance(pdf_b64, str) and pdf_b64:
                        raw_pdf = base64.b64decode(pdf_b64)
                        png_raw = _rasterize_pdf_to_png(raw_pdf, dpi=96)
                        if png_raw:
                            return {
                                "route": ROUTE_NAME,
                                "tab_id": rec["tab_id"],
                                "target_id": rec["target_id"],
                                "engine": "CDP_PRINT_TO_PDF_RASTER",
                                "from_surface": False,
                                "image_mime": "image/png",
                                "image_base64": base64.b64encode(png_raw).decode("ascii"),
                                "image_sha256": hashlib.sha256(png_raw).hexdigest(),
                                "bytes": len(png_raw),
                                "visible_to_owner": False,
                            }
                except Exception as exc:
                    shot_err_msg = f"{shot_err_msg}; printToPDF: {exc}" if shot_err_msg else str(exc)
                try:
                    bf_res = self._cdp.send(
                        "HeadlessExperimental.beginFrame",
                        {"screenshot": {"format": "png"}},
                        session_id=rec["session_id"],
                        timeout=2.5,
                    )
                    bf_b64 = bf_res.get("screenshotData") if isinstance(bf_res, dict) else None
                    if isinstance(bf_b64, str) and bf_b64:
                        raw = base64.b64decode(bf_b64)
                        if raw.startswith(b"\x89PNG\r\n\x1a\n"):
                            return {
                                "route": ROUTE_NAME,
                                "tab_id": rec["tab_id"],
                                "target_id": rec["target_id"],
                                "engine": "CDP_HEADLESS_BEGIN_FRAME",
                                "from_surface": False,
                                "image_mime": "image/png",
                                "image_base64": bf_b64,
                                "image_sha256": hashlib.sha256(raw).hexdigest(),
                                "bytes": len(raw),
                                "visible_to_owner": False,
                            }
                except Exception as exc:
                    shot_err_msg = f"{shot_err_msg}; beginFrame: {exc}" if shot_err_msg else str(exc)
                raise OwnerChromeSecondaryError(
                    "HIDDEN_TARGET_SCREENSHOT_UNSUPPORTED",
                    shot_err_msg or "windowless Chrome 158 hidden targets have no OS compositor frame; "
                    "use DOM observe/read/evaluate rather than opening a visible window",
                    tab_id=rec["tab_id"],
                    target_id=rec["target_id"],
                    attempted=False,
                )

            if op == "navigate":
                url = valid_url(args.get("url"))
                prev_url = str(rec.get("url") or "")
                nav_token = uuid.uuid4().hex
                try:
                    self._eval(rec, f"(()=>{{window.__ffhsec_nav={json.dumps(nav_token)};return true;}})()", timeout_s=2.0)
                except OwnerChromeSecondaryError as exc:
                    if exc.code not in {"SCRIPT_FAILED", "OWNER_CHROME_CDP_REJECTED"}:
                        raise
                prev_parts = urllib.parse.urlsplit(prev_url)
                next_parts = urllib.parse.urlsplit(url)
                same_doc_fragment = (
                    prev_parts[:4] == next_parts[:4]
                    and prev_parts.fragment != next_parts.fragment
                )
                nav = self._cdp.send("Page.navigate", {"url": url}, session_id=rec["session_id"], timeout=min(timeout, 15.0))
                rec["snapshot"] = None
                rec["snapshot_refs"] = {}
                if nav.get("errorText"):
                    raise OwnerChromeSecondaryError("NAVIGATION_FAILED", str(nav["errorText"]), attempted=True, retry_safe=False)
                dl = time.monotonic() + min(max(float(args.get("timeout_ms", 10000)) / 1000.0, 0.5), 25.0)
                last_ready: dict[str, Any] | None = None
                while time.monotonic() < dl:
                    try:
                        ready = self._eval(
                            rec,
                            f"({{rs:document.readyState, url:location.href, title:document.title, navigated:window.__ffhsec_nav!=={json.dumps(nav_token)}}})",
                            timeout_s=3.0,
                        )
                    except OwnerChromeSecondaryError as exc:
                        if exc.code in {"SCRIPT_FAILED", "OWNER_CHROME_CDP_REJECTED"}:
                            time.sleep(0.05)
                            continue
                        raise
                    if isinstance(ready, dict):
                        last_ready = ready
                        cur_url = str(ready.get("url") or "")
                        marker_cleared = ready.get("navigated")
                        committed = (
                            marker_cleared is True
                            or marker_cleared is None
                            or (same_doc_fragment and cur_url == url)
                        )
                        if committed and ready.get("rs") in {"interactive", "complete"}:
                            rec["url"] = cur_url or url
                            rec["title"] = str(ready.get("title") or "")
                            break
                    time.sleep(0.05)
                else:
                    if isinstance(last_ready, dict) and last_ready.get("url"):
                        rec["url"] = str(last_ready["url"])
                        rec["title"] = str(last_ready.get("title") or "")
                return {"tab_id": rec["tab_id"], "target_id": rec["target_id"], "url": rec["url"], "title": rec["title"], "navigated": True}

            if op == "reload":
                self._check_expected_host(rec, args.get("expected_host"))
                reload_token = uuid.uuid4().hex
                self._eval(rec, f"(()=>{{window.__ffhsec_reload={json.dumps(reload_token)};return true;}})()", timeout_s=3.0)
                self._cdp.send(
                    "Page.reload",
                    {"ignoreCache": bool(args.get("ignore_cache", False))},
                    session_id=rec["session_id"],
                    timeout=min(timeout, 15.0),
                )
                rec["snapshot"] = None
                rec["snapshot_refs"] = {}
                dl = time.monotonic() + min(max(float(args.get("timeout_ms", 10000)) / 1000.0, 1.0), 30.0)
                reloaded = False
                while time.monotonic() < dl:
                    try:
                        ready = self._eval(
                            rec,
                            f"({{rs:document.readyState,url:location.href,title:document.title,reloaded:window.__ffhsec_reload!=={json.dumps(reload_token)}}})",
                            timeout_s=3.0,
                        )
                    except OwnerChromeSecondaryError as exc:
                        if exc.code in {"SCRIPT_FAILED", "OWNER_CHROME_CDP_REJECTED"}:
                            time.sleep(0.05)
                            continue
                        raise
                    if isinstance(ready, dict) and ready.get("reloaded") is True and ready.get("rs") in {"interactive", "complete"}:
                        rec["url"] = str(ready.get("url") or rec["url"])
                        rec["title"] = str(ready.get("title") or "")
                        reloaded = True
                        break
                    time.sleep(0.05)
                if not reloaded:
                    raise OwnerChromeSecondaryError("NAVIGATION_FAILED", "reload did not complete", attempted=True, retry_safe=False)
                return {
                    "tab_id": rec["tab_id"],
                    "target_id": rec["target_id"],
                    "url": rec["url"],
                    "title": rec["title"],
                    "reloaded": True,
                    "physical_input_used": False,
                    "route": ROUTE_NAME,
                }

            if op == "wait_for":
                self._check_expected_host(rec, args.get("expected_host"))
                has_cond = "condition" in args and args["condition"] is not None
                has_post = "postcondition" in args and args["postcondition"] is not None
                if has_cond and has_post and args["condition"] != args["postcondition"]:
                    raise OwnerChromeSecondaryError(
                        "POSTCONDITION_INVALID",
                        "conflicting condition and postcondition values",
                        attempted=False,
                    )
                condition = args["condition"] if has_cond else args.get("postcondition")
                raw_timeout_ms = args.get("timeout_ms")
                t_s = min(max(float(5000 if raw_timeout_ms is None else raw_timeout_ms) / 1000.0, 0.2), 30.0)
                req_frame_id = args.get("frame_id")
                req_frame_url = args.get("frame_url")
                ok = self._check_postcondition(
                    rec,
                    condition,
                    timeout_s=t_s,
                    frame_id=req_frame_id if isinstance(req_frame_id, str) and req_frame_id else None,
                    frame_url=req_frame_url if isinstance(req_frame_url, str) and req_frame_url else None,
                    check_child_frames=True,
                )
                if not ok:
                    raise OwnerChromeSecondaryError("WAIT_TIMEOUT", "the condition did not become true", retry_safe=True)
                return {
                    "tab_id": rec["tab_id"],
                    "target_id": rec["target_id"],
                    "satisfied": True,
                    "url": rec["url"],
                    "route": ROUTE_NAME,
                }

            if op == "observe":
                token = uuid.uuid4().hex
                req_frame_id = args.get("frame_id")
                req_frame_url = args.get("frame_url")
                include_frames = args.get("include_frames", True) is not False
                has_explicit_frame = (
                    (isinstance(req_frame_id, str) and bool(req_frame_id.strip()))
                    or (isinstance(req_frame_url, str) and bool(req_frame_url.strip()))
                )
                script = self._observe_script(token, MAX_CONTROLS_MAIN)
                snapshot_refs: dict[str, dict[str, Any]] = {}

                if has_explicit_frame:
                    chosen_frame = self._resolve_frame(
                        rec,
                        frame_id=req_frame_id if isinstance(req_frame_id, str) else None,
                        frame_url=req_frame_url if isinstance(req_frame_url, str) else None,
                        timeout_s=min(timeout, 5.0),
                    )
                    data = self._eval_in_frame(rec, chosen_frame, script, timeout_s=min(timeout, 10.0))
                    if not isinstance(data, dict):
                        raise OwnerChromeSecondaryError("OBSERVE_FAILED", "frame observe returned invalid result", attempted=True, retry_safe=False)
                    rec["snapshot"] = token
                    frame_url_val = str(data.get("url") or chosen_frame.get("url") or "")
                    frame_title_val = str(data.get("title") or "")
                    if chosen_frame.get("kind") == "main":
                        rec["url"] = frame_url_val or rec["url"]
                        rec["title"] = frame_title_val or rec["title"]
                    else:
                        chosen_frame = {**chosen_frame, "url": frame_url_val}
                    controls = list(data.get("controls", []))
                    for idx, control in enumerate(controls):
                        ref_str = str(control.get("ref") if control.get("ref") is not None else idx)
                        name = control.get("name")
                        if chosen_frame.get("kind") != "main":
                            control["frame_id"] = chosen_frame["frame_id"]
                            control["frame_url"] = frame_url_val
                            control["cross_origin"] = bool(chosen_frame.get("cross_origin"))
                            snapshot_refs[ref_str] = {"frame": chosen_frame, "local_ref": ref_str}
                        if isinstance(name, str) and name.strip() and len(name.strip()) <= 512:
                            loc: dict[str, Any] = {
                                "accessible_name": name.strip(),
                                "tag": control.get("tag"),
                                "type": control.get("type", ""),
                                "document_url": frame_url_val or rec["url"],
                            }
                            if chosen_frame.get("kind") != "main":
                                loc["frame_id"] = chosen_frame["frame_id"]
                            control["locator"] = loc
                    rec["snapshot_refs"] = snapshot_refs
                    out = {
                        **data,
                        "url": rec["url"],
                        "title": rec["title"],
                        "controls": controls,
                        "snapshot": token,
                        "tab_id": rec["tab_id"],
                        "target_id": rec["target_id"],
                        "route": ROUTE_NAME,
                    }
                    if chosen_frame.get("kind") != "main":
                        out["frame_id"] = chosen_frame["frame_id"]
                        out["frame_url"] = frame_url_val
                        out["frame_title"] = frame_title_val
                        out["cross_origin"] = bool(chosen_frame.get("cross_origin"))
                    return out

                data = self._eval(rec, script, timeout_s=min(timeout, 10.0))
                rec["snapshot"] = token
                rec["url"] = str(data.get("url") or rec["url"])
                rec["title"] = str(data.get("title") or rec["title"])
                controls = list(data.get("controls", []))
                # Supply snapshot-independent targets for explicitly named controls.
                # Anonymous and overly long names keep the original strict ref contract.
                for control in controls:
                    name = control.get("name")
                    if isinstance(name, str) and name.strip() and len(name.strip()) <= 512:
                        control["locator"] = {
                            "accessible_name": name.strip(),
                            "tag": control.get("tag"),
                            "type": control.get("type", ""),
                            "document_url": rec["url"],
                        }

                frame_summaries: list[dict[str, Any]] = []
                extra_text_chunks: list[str] = []
                if include_frames and self._cdp.connected():
                    child_frames = [f for f in self._discover_frames(rec, timeout_s=min(timeout, 5.0)) if f.get("kind") != "main"]
                    next_ref = len(controls)
                    child_script = self._observe_script(token, MAX_CONTROLS_PER_CHILD_FRAME)
                    for cf in child_frames:
                        try:
                            cdata = self._eval_in_frame(rec, cf, child_script, timeout_s=min(timeout, 5.0))
                        except OwnerChromeSecondaryError:
                            frame_summaries.append({
                                "frame_id": cf["frame_id"],
                                "url": str(cf.get("url") or ""),
                                "title": str(cf.get("title") or ""),
                                "kind": cf["kind"],
                                "cross_origin": bool(cf.get("cross_origin")),
                                "control_count": 0,
                                "accessible": False,
                            })
                            continue
                        if not isinstance(cdata, dict):
                            continue
                        curl = str(cdata.get("url") or cf.get("url") or "")
                        ctitle = str(cdata.get("title") or cf.get("title") or "")
                        cf_live = {**cf, "url": curl, "title": ctitle}
                        c_controls = list(cdata.get("controls") or [])
                        ctext = str(cdata.get("text") or "").strip()
                        frame_summaries.append({
                            "frame_id": cf_live["frame_id"],
                            "url": curl,
                            "title": ctitle,
                            "kind": cf_live["kind"],
                            "cross_origin": bool(cf_live.get("cross_origin")),
                            "control_count": len(c_controls),
                            "accessible": True,
                        })
                        if ctext:
                            extra_text_chunks.append(f"\n\n[iframe: {curl or cf_live['frame_id']}]\n{ctext[:4000]}")
                        for c_idx, ctrl in enumerate(c_controls):
                            if len(controls) >= MAX_CONTROLS_TOTAL:
                                break
                            local_ref = str(ctrl.get("ref") if ctrl.get("ref") is not None else c_idx)
                            global_ref = str(next_ref)
                            next_ref += 1
                            merged_ctrl = {
                                **ctrl,
                                "ref": global_ref,
                                "frame_id": cf_live["frame_id"],
                                "frame_url": curl,
                                "cross_origin": bool(cf_live.get("cross_origin")),
                            }
                            cname = merged_ctrl.get("name")
                            if isinstance(cname, str) and cname.strip() and len(cname.strip()) <= 512:
                                merged_ctrl["locator"] = {
                                    "accessible_name": cname.strip(),
                                    "tag": merged_ctrl.get("tag"),
                                    "type": merged_ctrl.get("type", ""),
                                    "document_url": curl,
                                    "frame_id": cf_live["frame_id"],
                                }
                            snapshot_refs[global_ref] = {"frame": cf_live, "local_ref": local_ref}
                            controls.append(merged_ctrl)

                rec["snapshot_refs"] = snapshot_refs
                result_data = {**data, "controls": controls}
                if extra_text_chunks:
                    base_text = str(result_data.get("text") or "")
                    result_data["text"] = (base_text + "".join(extra_text_chunks))[:24000]
                if frame_summaries:
                    result_data["frames"] = frame_summaries
                return {**result_data, "snapshot": token, "tab_id": rec["tab_id"], "target_id": rec["target_id"], "route": ROUTE_NAME}

            if op == "read":
                limit = min(max(int(args.get("max_chars", 32000)), 256), 200000)
                selector = args.get("selector")
                if not selector and isinstance(args.get("target"), dict) and isinstance(args["target"].get("selector"), str):
                    selector = args["target"]["selector"]
                req_frame_id = args.get("frame_id")
                req_frame_url = args.get("frame_url")
                if not req_frame_id and isinstance(args.get("target"), dict) and isinstance(args["target"].get("frame_id"), str):
                    req_frame_id = args["target"]["frame_id"]
                if not req_frame_url and isinstance(args.get("target"), dict) and isinstance(args["target"].get("frame_url"), str):
                    req_frame_url = args["target"]["frame_url"]
                include_frames = args.get("include_frames", True) is not False
                has_explicit_frame = (
                    (isinstance(req_frame_id, str) and bool(req_frame_id.strip()))
                    or (isinstance(req_frame_url, str) and bool(req_frame_url.strip()))
                )
                if isinstance(selector, str) and selector:
                    expr = (
                        f"(()=>{{const e=document.querySelector({json.dumps(selector)});"
                        "if(!e)return {url:location.href,title:document.title,text:'',found:false,text_source:'none'};"
                        "const tag=String(e.tagName||'').toUpperCase();"
                        "const typ=String(e.type||'').toLowerCase();"
                        "const ac=String(e.getAttribute&&e.getAttribute('autocomplete')||'').toLowerCase().trim();"
                        "const sensitive=typ==='password'||(!!ac&&ac.split(/\\s+/).some(k=>k==='current-password'||k==='new-password'||k==='one-time-code'||k.startsWith('cc-')));"
                        "if(tag==='INPUT'||tag==='TEXTAREA'){"
                        "const chk=tag==='INPUT'&&(typ==='checkbox'||typ==='radio');"
                        "const masked=sensitive?'[REDACTED_PASSWORD]':String(e.value??'');"
                        "return {url:location.href,title:document.title,text:chk?(e.checked?'checked':'unchecked'):masked,"
                        "value:masked,found:true,tag_name:tag,text_source:'value',...(chk?{checked:Boolean(e.checked)}:{})};}"
                        "if(tag==='SELECT'){"
                        "return {url:location.href,title:document.title,text:String(e.value??''),value:String(e.value??''),"
                        "selected:[...(e.selectedOptions||[])].map(o=>o.value),found:true,tag_name:tag,text_source:'value'};}"
                        "const visible=typeof e.innerText==='string'?e.innerText:'';"
                        "const raw=typeof e.textContent==='string'?e.textContent:'';"
                        "const useVisible=visible.trim().length>0;"
                        "return {url:location.href,title:document.title,text:useVisible?visible:raw,"
                        "found:true,tag_name:tag,text_source:useVisible?'innerText':'textContent'};})()"
                    )
                else:
                    expr = (
                        f"(()=>{{const e=document.body;const visible=typeof e?.innerText==='string'?e.innerText:'';"
                        "const raw=typeof e?.textContent==='string'?e.textContent:'';"
                        "const useVisible=visible.trim().length>0;"
                        "return {url:location.href,title:document.title,text:useVisible?visible:raw,"
                        "found:Boolean(e),tag_name:e?String(e.tagName||'').toUpperCase():null,"
                        "text_source:e?(useVisible?'innerText':'textContent'):'none'};})()"
                    )

                matched_frame: dict[str, Any] | None = None
                if has_explicit_frame:
                    matched_frame = self._resolve_frame(
                        rec,
                        frame_id=req_frame_id if isinstance(req_frame_id, str) else None,
                        frame_url=req_frame_url if isinstance(req_frame_url, str) else None,
                        timeout_s=min(timeout, 5.0),
                    )
                    data = self._eval_in_frame(rec, matched_frame, expr, timeout_s=min(timeout, 10.0))
                else:
                    data = self._eval(rec, expr, timeout_s=min(timeout, 10.0))

                if not isinstance(data, dict):
                    raise OwnerChromeSecondaryError(
                        "READ_RESULT_INVALID",
                        "page read did not return a structured DOM result",
                        attempted=True,
                        retry_safe=False,
                    )

                if matched_frame is None or matched_frame.get("kind") == "main":
                    rec["url"] = str(data.get("url") or rec["url"])
                    rec["title"] = str(data.get("title") or rec["title"])

                frame_meta_list: list[dict[str, Any]] = []
                if not has_explicit_frame and include_frames and self._cdp.connected():
                    if isinstance(selector, str) and selector and not data.get("found"):
                        for cf in self._discover_frames(rec, timeout_s=min(timeout, 5.0)):
                            if cf.get("kind") == "main":
                                continue
                            try:
                                cdata = self._eval_in_frame(rec, cf, expr, timeout_s=min(timeout, 5.0))
                            except OwnerChromeSecondaryError:
                                continue
                            if isinstance(cdata, dict) and cdata.get("found"):
                                data = cdata
                                matched_frame = {**cf, "url": str(cdata.get("url") or cf.get("url") or "")}
                                break
                    elif not (isinstance(selector, str) and selector):
                        chunks: list[str] = []
                        for cf in self._discover_frames(rec, timeout_s=min(timeout, 5.0)):
                            if cf.get("kind") == "main":
                                continue
                            try:
                                cdata = self._eval_in_frame(rec, cf, expr, timeout_s=min(timeout, 5.0))
                            except OwnerChromeSecondaryError:
                                continue
                            if not isinstance(cdata, dict):
                                continue
                            curl = str(cdata.get("url") or cf.get("url") or "")
                            ctext = str(cdata.get("text") or "").strip()
                            frame_meta_list.append({
                                "frame_id": cf["frame_id"],
                                "url": curl,
                                "kind": cf["kind"],
                                "cross_origin": bool(cf.get("cross_origin")),
                                "text_length": len(ctext),
                            })
                            if ctext:
                                chunks.append(f"\n\n[iframe: {curl or cf['frame_id']}]\n{ctext}")
                        if chunks:
                            data = {**data, "text": str(data.get("text") or "") + "".join(chunks)}

                text = str(data.get("text") or "")
                extra = {k: data[k] for k in ("value", "checked", "selected", "found", "tag_name", "text_source") if k in data}
                if matched_frame is not None and matched_frame.get("kind") != "main":
                    extra["frame_id"] = matched_frame["frame_id"]
                    extra["frame_url"] = str(data.get("url") or matched_frame.get("url") or "")
                    extra["cross_origin"] = bool(matched_frame.get("cross_origin"))
                if frame_meta_list:
                    extra["frames"] = frame_meta_list
                return {
                    "tab_id": rec["tab_id"],
                    "target_id": rec["target_id"],
                    "url": rec["url"],
                    "title": rec["title"],
                    "text": text[:limit],
                    "truncated": len(text) > limit,
                    "route": ROUTE_NAME,
                    **extra,
                }

            if op == "act":
                if args.get("foreground") is True:
                    raise OwnerChromeSecondaryError("FOREGROUND_ROUTE_REQUIRED", "never falls back to foreground", attempted=False)
                self._check_expected_host(rec, args.get("expected_host"))
                operation = str(args.get("operation") or args.get("action") or "")
                if operation not in {"fill", "click", "select", "check", "uncheck", "press", "copy", "paste", "clipboard_read", "clipboard_write"}:
                    raise OwnerChromeSecondaryError("ACTION_INVALID", f"unsupported action: {operation}", attempted=False)
                if not hasattr(self, "_clipboards"):
                    self._clipboards: dict[str, str] = {}
                clip_owner = str(rec.get("owner") or args.get("owner") or "default")
                raw_value = args.get("value") if args.get("value") is not None else args.get("text")
                max_val_len = 262144 if operation in {"clipboard_write", "paste"} else 16000
                if operation == "select" and isinstance(raw_value, list):
                    select_values = [str(item) for item in raw_value]
                    if not select_values or sum(len(item) for item in select_values) > 16000:
                        raise OwnerChromeSecondaryError("ACTION_INVALID", "invalid select values", attempted=False)
                    value_payload: Any = select_values
                else:
                    value = str("" if raw_value is None else raw_value)
                    if len(value) > max_val_len:
                        raise OwnerChromeSecondaryError("ACTION_INVALID", "value too long", attempted=False)
                    value_payload = value
                if operation == "clipboard_read":
                    clip_txt = self._clipboards.get(clip_owner, "")
                    return {
                        "ok": True,
                        "acted": True,
                        "verified": True,
                        "action": operation,
                        "clipboard_text": clip_txt,
                        "clipboard_len": len(clip_txt),
                        "detail": {"mode": "virtual-clipboard-read", "clipboard_len": len(clip_txt)},
                        "tab_id": rec["tab_id"],
                        "target_id": rec["target_id"],
                        "url": rec["url"],
                        "url_before": rec["url"],
                        "url_after": rec["url"],
                        "navigated": False,
                        "title": rec["title"],
                        "trusted_input": False,
                        "physical_input_used": False,
                        "route": ROUTE_NAME,
                    }
                if operation == "clipboard_write":
                    self._clipboards[clip_owner] = value_payload
                    return {
                        "ok": True,
                        "acted": True,
                        "verified": True,
                        "action": operation,
                        "clipboard_text": value_payload,
                        "clipboard_len": len(value_payload),
                        "detail": {"mode": "virtual-clipboard-write", "clipboard_len": len(value_payload)},
                        "tab_id": rec["tab_id"],
                        "target_id": rec["target_id"],
                        "url": rec["url"],
                        "url_before": rec["url"],
                        "url_after": rec["url"],
                        "navigated": False,
                        "title": rec["title"],
                        "trusted_input": False,
                        "physical_input_used": False,
                        "route": ROUTE_NAME,
                    }
                key = args.get("key")
                if operation == "press" and (not isinstance(key, str) or not key or len(key) > 64):
                    raise OwnerChromeSecondaryError("KEY_REQUIRED", "press requires a non-empty key string", attempted=False)
                condition = args.get("postcondition")
                if condition is not None and not isinstance(condition, dict):
                    raise OwnerChromeSecondaryError("POSTCONDITION_INVALID", "postcondition must be a dict", attempted=False)

                target = args.get("target") if isinstance(args.get("target"), dict) else {}
                selector = args.get("selector")
                if not selector and isinstance(target.get("selector"), str):
                    selector = target["selector"]
                # Accept both the documented nested target form and the legacy top-level form.
                snap = args.get("snapshot")
                nested_snap = target.get("snapshot")
                if snap is not None and nested_snap is not None and snap != nested_snap:
                    raise OwnerChromeSecondaryError("TARGET_INVALID", "conflicting snapshot values", attempted=False)
                if snap is None:
                    snap = nested_snap
                ref = args.get("ref") if args.get("ref") is not None else target.get("ref")
                if args.get("ref") is not None and target.get("ref") is not None and args["ref"] != target["ref"]:
                    raise OwnerChromeSecondaryError("TARGET_INVALID", "conflicting ref values", attempted=False)
                req_frame_id = args.get("frame_id")
                nested_frame_id = target.get("frame_id")
                if req_frame_id is not None and nested_frame_id is not None and req_frame_id != nested_frame_id:
                    raise OwnerChromeSecondaryError("TARGET_INVALID", "conflicting frame_id values", attempted=False)
                if req_frame_id is None:
                    req_frame_id = nested_frame_id
                req_frame_url = args.get("frame_url")
                nested_frame_url = target.get("frame_url")
                if req_frame_url is not None and nested_frame_url is not None and req_frame_url != nested_frame_url:
                    raise OwnerChromeSecondaryError("TARGET_INVALID", "conflicting frame_url values", attempted=False)
                if req_frame_url is None:
                    req_frame_url = nested_frame_url
                has_explicit_frame = (
                    (isinstance(req_frame_id, str) and bool(req_frame_id.strip()))
                    or (isinstance(req_frame_url, str) and bool(req_frame_url.strip()))
                )
                target_id_attr = target.get("id")
                target_name_attr = target.get("name")
                target_label = target.get("label")
                accessible_name = target.get("accessible_name")
                semantic_target = accessible_name is not None
                target_frame: dict[str, Any] | None = None
                used_ref_target = False

                has_explicit_target = bool(
                    selector or ref is not None or target_id_attr or target_name_attr or target_label or semantic_target
                )
                if semantic_target:
                    if (not isinstance(accessible_name, str) or not accessible_name.strip()
                            or len(accessible_name) > 512 or selector or ref is not None
                            or target_id_attr or target_name_attr or target_label):
                        raise OwnerChromeSecondaryError("TARGET_INVALID", "invalid or mixed semantic target", attempted=False)
                    if target.get("tag") is not None and not re.fullmatch(r"[a-z][a-z0-9-]{0,63}", str(target["tag"])):
                        raise OwnerChromeSecondaryError("TARGET_INVALID", "invalid semantic tag", attempted=False)
                    if target.get("type") is not None and (not isinstance(target["type"], str) or len(target["type"]) > 64):
                        raise OwnerChromeSecondaryError("TARGET_INVALID", "invalid semantic type", attempted=False)
                    expected_url = target.get("document_url")
                    if not isinstance(expected_url, str) or not expected_url or len(expected_url) > 8192:
                        raise OwnerChromeSecondaryError("TARGET_INVALID", "semantic target requires observed document_url", attempted=False)
                if operation in {"press", "copy", "paste"} and not has_explicit_target:
                    locate_js = "const e=document.activeElement||document.body;if(!e)return {error:'TARGET_NOT_FOUND'};"
                elif semantic_target:
                    # Resolve the exact visible accessible name in the same document URL.
                    # This avoids dependence on an index into a historical DOM snapshot.
                    locate_js = (
                        f"if(location.href!=={json.dumps(expected_url)})return {{error:'TAB_DOCUMENT_CHANGED'}};"
                        f"const wanted={json.dumps(accessible_name.strip())};"
                        f"const wantedTag={json.dumps(target.get('tag'))};"
                        f"const wantedType={json.dumps(target.get('type'))};"
                        "const nodes=[...document.querySelectorAll('input,textarea,button,select,a,[role=button],[contenteditable=true]')].filter(el=>{"
                        "if(!el.isConnected||!el.getClientRects().length||el.closest('[inert]')||el.disabled||el.getAttribute('aria-disabled')==='true')return false;"
                        "const style=getComputedStyle(el);if(style.visibility==='hidden'||style.visibility==='collapse')return false;"
                        "const name=(el.getAttribute('aria-label')||el.labels?.[0]?.innerText||el.innerText||el.name||'').trim();"
                        "return name===wanted&&(wantedTag===null||el.tagName.toLowerCase()===wantedTag)&&(wantedType===null||(el.type||'')===wantedType);});"
                        "if(nodes.length===0)return {error:'TARGET_NOT_FOUND'};"
                        "if(nodes.length!==1)return {error:'TARGET_AMBIGUOUS'};"
                        "const e=nodes[0];"
                    )
                elif selector:
                    if not isinstance(selector, str) or len(selector) > 512:
                        raise OwnerChromeSecondaryError("TARGET_INVALID", "invalid selector", attempted=False)
                    locate_js = (
                        f"const nodes=document.querySelectorAll({json.dumps(selector)});"
                        "if(nodes.length===0)return {error:'TARGET_NOT_FOUND'};"
                        "if(nodes.length>1)return {error:'TARGET_AMBIGUOUS'};"
                        "const e=nodes[0];if(!e.isConnected)return {error:'TARGET_STALE'};"
                        "if(e.disabled)return {error:'TARGET_DISABLED'};"
                    )
                elif isinstance(target_id_attr, str) and target_id_attr:
                    locate_js = (
                        f"const e=document.getElementById({json.dumps(target_id_attr)});"
                        "if(!e)return {error:'TARGET_NOT_FOUND'};"
                        "if(e.disabled)return {error:'TARGET_DISABLED'};"
                    )
                elif isinstance(target_name_attr, str) and target_name_attr:
                    locate_js = (
                        f"const nodes=[...document.getElementsByName({json.dumps(target_name_attr)})];"
                        "if(nodes.length===0)return {error:'TARGET_NOT_FOUND'};"
                        "if(nodes.length>1)return {error:'TARGET_AMBIGUOUS'};"
                        "const e=nodes[0];if(e.disabled)return {error:'TARGET_DISABLED'};"
                    )
                elif isinstance(target_label, str) and target_label:
                    locate_js = (
                        f"const wantLabel={json.dumps(target_label.strip())};"
                        "const nodes=[...document.querySelectorAll('input,textarea,select,button,[contenteditable=true]')].filter(el=>{"
                        "const al=(el.getAttribute('aria-label')||'').trim();"
                        "const lt=[...(el.labels||[])].map(l=>(l.innerText||l.textContent||'').trim());"
                        "return al===wantLabel||lt.includes(wantLabel);});"
                        "if(nodes.length===0)return {error:'TARGET_NOT_FOUND'};"
                        "if(nodes.length>1)return {error:'TARGET_AMBIGUOUS'};"
                        "const e=nodes[0];if(e.disabled)return {error:'TARGET_DISABLED'};"
                    )
                else:
                    if not isinstance(snap, str) or rec.get("snapshot") != snap or not isinstance(ref, str) or not re.fullmatch(r"[0-9]{1,3}", ref):
                        raise OwnerChromeSecondaryError("TARGET_STALE", "stale snapshot or invalid ref", attempted=False)
                    used_ref_target = True
                    ref_entry = (rec.get("snapshot_refs") or {}).get(ref)
                    if isinstance(ref_entry, dict) and isinstance(ref_entry.get("frame"), dict):
                        target_frame = ref_entry["frame"]
                        effective_ref = str(ref_entry.get("local_ref") or ref)
                    else:
                        effective_ref = ref
                    locate_js = (
                        f"const s=window.__ffhsec;if(!s||s.token!=={json.dumps(snap)})return {{error:'TARGET_STALE'}};"
                        f"const e=s.nodes[{effective_ref}];if(!e||!e.isConnected||e.disabled)return {{error:'TARGET_STALE'}};"
                    )

                if target_frame is None and has_explicit_frame:
                    resolved_frame = self._resolve_frame(
                        rec,
                        frame_id=req_frame_id if isinstance(req_frame_id, str) else None,
                        frame_url=req_frame_url if isinstance(req_frame_url, str) else None,
                        timeout_s=min(timeout, 5.0),
                    )
                    if resolved_frame.get("kind") != "main":
                        target_frame = resolved_frame
                elif target_frame is None and semantic_target and expected_url != rec.get("url") and self._cdp.connected():
                    url_matches = [
                        f for f in self._discover_frames(rec, timeout_s=min(timeout, 5.0))
                        if f.get("kind") != "main" and str(f.get("url") or "") == expected_url
                    ]
                    if len(url_matches) == 1:
                        target_frame = url_matches[0]

                expected_host = args.get("expected_host")
                host_guard_js = ""
                if expected_host is not None:
                    want_host = str(expected_host).strip().lower().rstrip(".")
                    host_guard_js = (
                        f"const curHost=(location.hostname||'').toLowerCase().replace(/\\.+$/,'');"
                        f"if(curHost!=={json.dumps(want_host)})return {{error:'TAB_HOST_CHANGED',actual_host:curHost}};"
                    )

                dom_click_js = (
                    "{"
                    "const __isSub=(el)=>{"
                    "if(!el||el.nodeType!==1)return false;"
                    "const tg=String(el.tagName||'').toUpperCase();"
                    "const tp=String(el.type||'').toLowerCase();"
                    "if(tg==='BUTTON')return (tp||'submit')==='submit';"
                    "if(tg==='INPUT')return tp==='submit'||tp==='image';"
                    "return false;};"
                    "const __isDis=(el)=>Boolean(el&&(el.disabled||(typeof el.matches==='function'&&el.matches(':disabled'))));"
                    "const __resolveSub=(el)=>{"
                    "if(__isSub(el))return el;"
                    "if(!el||typeof el.closest!=='function')return null;"
                    "const tg=String(el.tagName||'').toUpperCase();"
                    "if(tg==='A'||tg==='BUTTON'||tg==='INPUT'||tg==='SELECT'||tg==='TEXTAREA')return null;"
                    "const anc=el.closest('button,input');"
                    "return __isSub(anc)?anc:null;};"
                    "const box=e.getBoundingClientRect();"
                    "const init={bubbles:true,cancelable:true,composed:true,view:window,button:0,"
                    "clientX:box.left+box.width/2,clientY:box.top+box.height/2};"
                    "for(const [t,c] of [['pointerover','PointerEvent'],['mouseover','MouseEvent'],['pointerdown','PointerEvent'],['mousedown','MouseEvent']])"
                    "if(typeof window[c]==='function')e.dispatchEvent(new window[c](t,{...init,buttons:1}));"
                    "if(typeof e.focus==='function')e.focus({preventScroll:true});"
                    "for(const [t,c] of [['pointerup','PointerEvent'],['mouseup','MouseEvent']])"
                    "if(typeof window[c]==='function')e.dispatchEvent(new window[c](t,init));"
                    "const __subEl=__resolveSub(e);"
                    "const __FormCtor=window.HTMLFormElement||(typeof HTMLFormElement!=='undefined'?HTMLFormElement:null);"
                    "const __subForm=(__subEl&&!__isDis(__subEl)&&__subEl.form&&(!__FormCtor||__subEl.form instanceof __FormCtor))?__subEl.form:null;"
                    "const __FormProto=__FormCtor&&__FormCtor.prototype;"
                    "const __protoReqSub=(__FormProto&&typeof __FormProto.requestSubmit==='function')?__FormProto.requestSubmit:null;"
                    "const __protoSub=(__FormProto&&typeof __FormProto.submit==='function')?__FormProto.submit:null;"
                    "const __ETProto=(window.EventTarget||(typeof EventTarget!=='undefined'?EventTarget:null))?.prototype;"
                    "const __addL=(__ETProto&&typeof __ETProto.addEventListener==='function')?__ETProto.addEventListener:null;"
                    "const __remL=(__ETProto&&typeof __ETProto.removeEventListener==='function')?__ETProto.removeEventListener:null;"
                    "const __NodeProto=(window.Node||(typeof Node!=='undefined'?Node:null))?.prototype;"
                    "const __isConnGet=__NodeProto?Object.getOwnPropertyDescriptor(__NodeProto,'isConnected')?.get:null;"
                    "const __isConn=(n)=>__isConnGet?Boolean(__isConnGet.call(n)):Boolean(n&&n.isConnected!==false);"
                    "const __appendChild=(__NodeProto&&typeof __NodeProto.appendChild==='function')?__NodeProto.appendChild:null;"
                    "const __ClickCtor=typeof window.PointerEvent==='function'?window.PointerEvent:(typeof window.MouseEvent==='function'?window.MouseEvent:MouseEvent);"
                    "if(__subEl&&__subForm&&(__protoReqSub||__protoSub)){"
                    "let __sawSubmit=false,__sawInvalid=false,__intercepted=false,__clickEv=null;"
                    "const __onSubmit=()=>{__sawSubmit=true;};"
                    "const __onInvalid=()=>{__sawInvalid=true;};"
                    "const __onWinClick=(ev)=>{if(ev!==__clickEv)return;if(!ev.defaultPrevented){__intercepted=true;ev.preventDefault();}};"
                    "if(__addL){__addL.call(__subForm,'submit',__onSubmit,true);__addL.call(__subForm,'invalid',__onInvalid,true);}"
                    "if(typeof window.addEventListener==='function')window.addEventListener('click',__onWinClick,false);"
                    "let __clickProceed=true;"
                    "try{__clickEv=new __ClickCtor('click',init);__clickProceed=e.dispatchEvent(__clickEv);}"
                    "finally{"
                    "if(__remL){__remL.call(__subForm,'submit',__onSubmit,true);__remL.call(__subForm,'invalid',__onInvalid,true);}"
                    "if(typeof window.removeEventListener==='function')window.removeEventListener('click',__onWinClick,false);}"
                    "const __shouldSubmit=(__intercepted||(__clickProceed&&!__sawSubmit))&&!__sawInvalid"
                    "&&__isConn(__subEl)&&__isConn(__subForm)&&!__isDis(__subEl)&&__isSub(__subEl)&&__subEl.form===__subForm;"
                    "if(__shouldSubmit&&!__sawSubmit){"
                    "const __fallbackProtoSub=()=>{"
                    "if(!__protoSub)return;"
                    "const nm=String(__subEl.name||'');"
                    "const isImg=String(__subEl.tagName||'').toUpperCase()==='INPUT'&&String(__subEl.type||'').toLowerCase()==='image';"
                    "let inj=null;"
                    "if(nm&&!isImg&&__appendChild){inj=document.createElement('input');inj.type='hidden';inj.name=nm;inj.value=String(__subEl.value??'');__appendChild.call(__subForm,inj);}"
                    "__protoSub.call(__subForm);__ffSubmitVia='protoSubmit';"
                    "if(inj&&typeof window.setTimeout==='function')window.setTimeout(()=>{try{if(inj.parentNode)inj.parentNode.removeChild(inj);}catch(_){}},0);};"
                    "if(__protoReqSub){try{__protoReqSub.call(__subForm,__subEl);__ffSubmitVia='requestSubmit';}catch(err){if(!err||err.name!=='InvalidStateError')__fallbackProtoSub();}}"
                    "else{__fallbackProtoSub();}}"
                    "}else if(typeof e.click==='function'){e.click();}"
                    "else{e.dispatchEvent(new __ClickCtor('click',init));}"
                    "}"
                )

                press_spec = _parse_press_key(key) if operation == "press" and isinstance(key, str) else None
                _paste_text = value_payload if (operation == "paste" and raw_value is not None) else self._clipboards.get(clip_owner, "")
                _copy_extract_js = (
                    "const __ffCopy=()=>{"
                    "let txt='';"
                    "try{"
                    "const dt=typeof DataTransfer==='function'?new DataTransfer():null;"
                    "if(dt&&typeof ClipboardEvent==='function'){"
                    "const cev=new ClipboardEvent('copy',{bubbles:true,cancelable:true,composed:true,clipboardData:dt});"
                    "e.dispatchEvent(cev);"
                    "txt=dt.getData('text/plain')||'';"
                    "}}catch(_){}"
                    "if(!txt){try{txt=String(window.getSelection?.()?.toString()||'');}catch(_){}}"
                    "if(!txt&&(e.tagName==='TEXTAREA'||e.tagName==='INPUT')){"
                    "try{"
                    "const ss=typeof e.selectionStart==='number'?e.selectionStart:0;"
                    "const se=typeof e.selectionEnd==='number'?e.selectionEnd:0;"
                    "txt=(se>ss)?String(e.value||'').slice(ss,se):String(e.value||'');"
                    "}catch(_){}}"
                    "if(!txt){try{"
                    "const mon=window.monaco?.editor?.getModels?.();"
                    "if(Array.isArray(mon)&&mon.length){txt=String(mon[mon.length-1]?.getValue?.()||'');}"
                    "}catch(_){}}"
                    "if(!txt){try{"
                    "const cm=e.closest?.('.cm-editor');"
                    "const docStr=cm?.cmView?.view?.state?.doc?.toString?.();"
                    "if(typeof docStr==='string'&&docStr){txt=docStr;}"
                    "}catch(_){}}"
                    "return txt;};"
                )
                _paste_apply_js = (
                    f"const __ffPasteVal={json.dumps(_paste_text)};"
                    "const __ffPaste=()=>{"
                    "if(typeof e.focus==='function')e.focus({preventScroll:true});"
                    "let handled=false;"
                    "try{"
                    "const dt=typeof DataTransfer==='function'?new DataTransfer():null;"
                    "if(dt&&typeof ClipboardEvent==='function'){"
                    "dt.setData('text/plain',__ffPasteVal);"
                    "const pev=new ClipboardEvent('paste',{bubbles:true,cancelable:true,composed:true,clipboardData:dt});"
                    "handled=!e.dispatchEvent(pev);"
                    "}}catch(_){}"
                    "if(!handled){"
                    "if(e.tagName==='TEXTAREA'||e.tagName==='INPUT'){"
                    "if(e.readOnly)return {error:'TARGET_NOT_EDITABLE'};"
                    "const proto=e.tagName==='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;"
                    "const setter=Object.getOwnPropertyDescriptor(proto,'value')?.set;"
                    "const cur=String(e.value||'');"
                    "const ss=typeof e.selectionStart==='number'?e.selectionStart:cur.length;"
                    "const se=typeof e.selectionEnd==='number'?e.selectionEnd:cur.length;"
                    "const nxt=cur.slice(0,ss)+__ffPasteVal+cur.slice(se);"
                    "if(setter)setter.call(e,nxt);else e.value=nxt;"
                    "try{e.setSelectionRange(ss+__ffPasteVal.length,ss+__ffPasteVal.length);}catch(_){}"
                    "const ie=typeof InputEvent==='function'?new InputEvent('input',{bubbles:true,composed:true,inputType:'insertFromPaste',data:__ffPasteVal}):new Event('input',{bubbles:true,composed:true});"
                    "e.dispatchEvent(ie);e.dispatchEvent(new Event('change',{bubbles:true}));"
                    "}else if(e.isContentEditable){"
                    "try{document.execCommand('insertText',false,__ffPasteVal);}catch(_){e.textContent=(e.textContent||'')+__ffPasteVal;}"
                    "}}"
                    "return {mode:'virtual-clipboard-paste',pasted_len:__ffPasteVal.length};};"
                )
                press_js = (
                    f"const ks={json.dumps(press_spec or {})};"
                    + _copy_extract_js
                    + _paste_apply_js
                    + "if(typeof e.focus==='function')e.focus({preventScroll:true});"
                    "const kinit={...ks,bubbles:true,cancelable:true,composed:true,view:window};"
                    "const proceed=e.dispatchEvent(new KeyboardEvent('keydown',kinit));"
                    "e.dispatchEvent(new KeyboardEvent('keyup',kinit));"
                    "const hasMods=Boolean(ks.ctrlKey||ks.shiftKey||ks.altKey||ks.metaKey);"
                    "const kl=String(ks.key||'').toLowerCase();"
                    "let detail='dispatched';"
                    "if((ks.ctrlKey||ks.metaKey)&&!ks.altKey&&kl==='a'){"
                    "try{if(typeof e.select==='function')e.select();else document.execCommand('selectAll');}catch(_){}"
                    "detail={mode:'press-select-all'};"
                    "}else if((ks.ctrlKey||ks.metaKey)&&!ks.altKey&&(kl==='c'||kl==='x')){"
                    "const __cp=__ffCopy();"
                    "detail={mode:'press-copy',clipboard_text:__cp,clipboard_len:__cp.length};"
                    "}else if((ks.ctrlKey||ks.metaKey)&&!ks.altKey&&kl==='v'){"
                    "detail=__ffPaste();"
                    "}else if(!proceed){detail='prevented_by_page';}"
                    "else if(ks.key==='Enter'&&!hasMods&&e.tagName!=='TEXTAREA'&&e.form){"
                    "const __FC=window.HTMLFormElement||(typeof HTMLFormElement!=='undefined'?HTMLFormElement:null);"
                    "const __reqSub=(__FC&&__FC.prototype&&typeof __FC.prototype.requestSubmit==='function')?__FC.prototype.requestSubmit:(typeof e.form.requestSubmit==='function'?e.form.requestSubmit:null);"
                    "if(__reqSub){"
                    "const isSub=(e.tagName==='BUTTON'&&String(e.type||'submit').toLowerCase()==='submit')||(e.tagName==='INPUT'&&['submit','image'].includes(String(e.type||'').toLowerCase()));"
                    "if(isSub)__reqSub.call(e.form,e);else __reqSub.call(e.form);detail='form_submitted';}}"
                )
                copy_js = (
                    _copy_extract_js
                    + "if(typeof e.focus==='function')e.focus({preventScroll:true});"
                    "const __cp=__ffCopy();"
                    "const detail={mode:'virtual-clipboard-copy',clipboard_text:__cp,clipboard_len:__cp.length};"
                )
                paste_js = (
                    _paste_apply_js
                    + "const __pr=__ffPaste();if(__pr&&__pr.error)return __pr;const detail=__pr;"
                )

                action_js = {
                    "fill": (
                        "if(e.readOnly)return {error:'TARGET_NOT_EDITABLE'};"
                        "const tag=e.tagName;"
                        "const typ=String(e.type||'').toLowerCase();"
                        "const badInput=['button','submit','reset','image','checkbox','radio','file','hidden'].includes(typ);"
                        "if((tag==='INPUT'&&badInput)||(!['INPUT','TEXTAREA'].includes(tag)&&!e.isContentEditable))"
                        "return {error:'TARGET_NOT_EDITABLE'};"
                        "if(typeof e.focus==='function')e.focus({preventScroll:true});"
                        f"const val={json.dumps(value_payload)};"
                        "if(e.isContentEditable){e.textContent=val;}else{"
                        "const proto=tag==='TEXTAREA'?HTMLTextAreaElement.prototype:HTMLInputElement.prototype;"
                        "const setter=Object.getOwnPropertyDescriptor(proto,'value')?.set;"
                        "if(setter)setter.call(e,val);else e.value=val;}"
                        "const ie=typeof InputEvent==='function'?new InputEvent('input',{bubbles:true,composed:true,inputType:'insertText',data:val}):new Event('input',{bubbles:true,composed:true});"
                        "e.dispatchEvent(ie);e.dispatchEvent(new Event('change',{bubbles:true}));"
                        "const detail={mode:'dom-value-setter'};"
                    ),
                    "click": "let __ffSubmitVia=null;" + dom_click_js + "const detail=__ffSubmitVia?{mode:'dom-click',form_submit:__ffSubmitVia}:{mode:'dom-click'};",
                    "select": (
                        "if(e.tagName!=='SELECT')return {error:'TARGET_NOT_SELECT'};"
                        f"const rawVals={json.dumps(value_payload)};"
                        "const wanted=Array.isArray(rawVals)?rawVals.map(String):[String(rawVals)];"
                        "if(!wanted.length||(!e.multiple&&wanted.length>1))return {error:'ACTION_INVALID'};"
                        "const opts=[...e.options];const matched=[];"
                        "for(const w of wanted){const opt=opts.find(o=>!o.disabled&&o.value===w)||opts.find(o=>!o.disabled&&String(o.textContent||'').trim()===w);"
                        "if(!opt)return {error:'OPTION_NOT_FOUND'};matched.push(opt);}"
                        "if(typeof e.focus==='function')e.focus({preventScroll:true});"
                        "if(e.multiple){const picked=new Set(matched);for(const o of opts)o.selected=picked.has(o);}"
                        "else{for(const o of opts)o.selected=(o===matched[0]);e.value=matched[0].value;}"
                        "e.dispatchEvent(new Event('input',{bubbles:true,composed:true}));"
                        "e.dispatchEvent(new Event('change',{bubbles:true}));"
                        "const detail={mode:'dom-select',selected:[...(e.selectedOptions||opts.filter(o=>o.selected))].map(o=>o.value)};"
                    ),
                    "check": (
                        "const tag=e.tagName;const typ=String(e.type||'').toLowerCase();"
                        "const role=String(e.getAttribute?.('role')||'').toLowerCase();"
                        "const isNative=tag==='INPUT'&&(typ==='checkbox'||typ==='radio');"
                        "const isAria=['checkbox','radio','switch'].includes(role);"
                        "if(!isNative&&!isAria)return {error:'TARGET_NOT_EDITABLE'};"
                        "const cur=isNative?Boolean(e.checked):e.getAttribute('aria-checked')==='true';"
                        "let __ffSubmitVia=null;"
                        "if(!cur){" + dom_click_js + "}"
                        "const after=isNative?Boolean(e.checked):e.getAttribute('aria-checked')==='true';"
                        "if(!after)return {error:'ACTION_NO_EFFECT',attempted:true};"
                        "const detail={mode:'dom-check',checked:true};"
                    ),
                    "uncheck": (
                        "const tag=e.tagName;const typ=String(e.type||'').toLowerCase();"
                        "const role=String(e.getAttribute?.('role')||'').toLowerCase();"
                        "if((tag==='INPUT'&&typ==='radio')||role==='radio')return {error:'TARGET_NOT_EDITABLE'};"
                        "const isNative=tag==='INPUT'&&typ==='checkbox';"
                        "const isAria=['checkbox','switch'].includes(role);"
                        "if(!isNative&&!isAria)return {error:'TARGET_NOT_EDITABLE'};"
                        "const cur=isNative?Boolean(e.checked):e.getAttribute('aria-checked')==='true';"
                        "let __ffSubmitVia=null;"
                        "if(cur){" + dom_click_js + "}"
                        "const after=isNative?Boolean(e.checked):e.getAttribute('aria-checked')==='true';"
                        "if(after)return {error:'ACTION_NO_EFFECT',attempted:true};"
                        "const detail={mode:'dom-check',checked:false};"
                    ),
                    "press": press_js,
                    "copy": copy_js,
                    "paste": paste_js,
                }[operation]
                url_before = rec["url"]
                rec["snapshot"] = None
                rec["snapshot_refs"] = {}
                child_expression = "(()=>{" + locate_js + action_js + "return {acted:true,url:location.href,title:document.title,detail:detail};})()"
                expression = "(()=>{" + host_guard_js + locate_js + action_js + "return {acted:true,url:location.href,title:document.title,detail:detail};})()"
                # Only explicit semantic locators may wait for hydration. A returned
                # TARGET_NOT_FOUND is produced before any input; never replay an
                # exception, ambiguous action, failed postcondition or changed URL.
                deadline = time.monotonic() + min(max(timeout, 0.0), 1.0)
                resolution_attempts = 0
                if target_frame is not None:
                    while True:
                        resolution_attempts += 1
                        outcome = self._eval_in_frame(rec, target_frame, child_expression, timeout_s=min(timeout, 10.0))
                        if (not semantic_target or not isinstance(outcome, dict)
                                or outcome.get("error") != "TARGET_NOT_FOUND"
                                or outcome.get("attempted") is not None
                                or resolution_attempts >= 4 or time.monotonic() >= deadline):
                            break
                        time.sleep(min(0.15, max(0.0, deadline - time.monotonic())))
                else:
                    while True:
                        resolution_attempts += 1
                        outcome = self._eval(rec, expression, timeout_s=min(timeout, 10.0))
                        if (not semantic_target or not isinstance(outcome, dict)
                                or outcome.get("error") != "TARGET_NOT_FOUND"
                                or outcome.get("attempted") is not None
                                or resolution_attempts >= 4 or time.monotonic() >= deadline):
                            break
                        time.sleep(min(0.15, max(0.0, deadline - time.monotonic())))

                    # If top-level document didn't find a non-ref target (and nothing was attempted),
                    # safely probe same-origin and cross-origin OOPIF child frames read-only first.
                    if (isinstance(outcome, dict)
                            and outcome.get("error") == "TARGET_NOT_FOUND"
                            and outcome.get("attempted") is None
                            and not has_explicit_frame
                            and not used_ref_target
                            and has_explicit_target
                            and self._cdp.connected()):
                        locate_only_expr = "(()=>{" + locate_js + "return {found:true};})()"
                        matched_frames: list[dict[str, Any]] = []
                        child_error: str | None = None
                        for cf in self._discover_frames(rec, timeout_s=min(timeout, 5.0)):
                            if cf.get("kind") == "main":
                                continue
                            try:
                                probe = self._eval_in_frame(rec, cf, locate_only_expr, timeout_s=min(timeout, 5.0))
                            except OwnerChromeSecondaryError:
                                continue
                            if not isinstance(probe, dict):
                                continue
                            if probe.get("found") is True:
                                matched_frames.append(cf)
                            elif probe.get("error") == "TARGET_AMBIGUOUS":
                                child_error = "TARGET_AMBIGUOUS"
                                break
                            elif probe.get("error") == "TARGET_DISABLED" and child_error is None:
                                child_error = "TARGET_DISABLED"
                        if child_error == "TARGET_AMBIGUOUS" or len(matched_frames) > 1:
                            raise OwnerChromeSecondaryError(
                                "TARGET_AMBIGUOUS",
                                "target matched in multiple frames; pass frame_id or locator from observe",
                                attempted=False,
                                retry_safe=False,
                            )
                        if len(matched_frames) == 1:
                            target_frame = matched_frames[0]
                            outcome = self._eval_in_frame(rec, target_frame, child_expression, timeout_s=min(timeout, 10.0))
                        elif child_error == "TARGET_DISABLED":
                            outcome = {"error": "TARGET_DISABLED"}

                if not isinstance(outcome, dict) or outcome.get("error"):
                    outcome_dict = outcome if isinstance(outcome, dict) else {}
                    err_code = str(outcome_dict.get("error") or "ACTION_FAILED")
                    was_attempted = bool(outcome_dict.get("attempted", False))
                    extra_err = {k: v for k, v in outcome_dict.items() if k not in {"error", "attempted"}}
                    raise OwnerChromeSecondaryError(err_code, attempted=was_attempted, retry_safe=False, **extra_err)

                acted_frame_url: str | None = None
                if target_frame is not None:
                    acted_frame_url = str(outcome.get("url") or target_frame.get("url") or "")
                    try:
                        fresh_top = self._eval(rec, "({url:location.href,title:document.title})", timeout_s=2.0)
                        if isinstance(fresh_top, dict) and fresh_top.get("url"):
                            rec["url"] = str(fresh_top["url"])
                            rec["title"] = str(fresh_top.get("title") or rec["title"])
                    except OwnerChromeSecondaryError:
                        pass
                else:
                    rec["url"] = str(outcome.get("url") or rec["url"])
                    rec["title"] = str(outcome.get("title") or rec["title"])
                verified = True
                if condition is not None:
                    verified = self._check_postcondition(rec, condition, timeout_s=min(timeout, 8.0), frame=target_frame)
                    if not verified:
                        raise OwnerChromeSecondaryError("POSTCONDITION_FAILED", "postcondition not met", attempted=True, retry_safe=False)
                    try:
                        fresh = self._eval(rec, "({url:location.href,title:document.title})", timeout_s=2.0)
                        if isinstance(fresh, dict) and fresh.get("url"):
                            rec["url"] = str(fresh["url"])
                            rec["title"] = str(fresh.get("title") or rec["title"])
                    except OwnerChromeSecondaryError:
                        pass
                _det = outcome.get("detail")
                _clip_extra: dict[str, Any] = {}
                if isinstance(_det, dict) and isinstance(_det.get("clipboard_text"), str):
                    self._clipboards[clip_owner] = _det["clipboard_text"]
                    _clip_extra["clipboard_text"] = _det["clipboard_text"]
                    _clip_extra["clipboard_len"] = len(_det["clipboard_text"])
                if isinstance(_det, dict) and isinstance(_det.get("pasted_len"), int):
                    _clip_extra["pasted_len"] = _det["pasted_len"]
                act_out: dict[str, Any] = {
                    "ok": True,
                    "acted": True,
                    "verified": verified,
                    "action": operation,
                    "resolution_attempts": resolution_attempts,
                    "detail": _det,
                    **_clip_extra,
                    "tab_id": rec["tab_id"],
                    "target_id": rec["target_id"],
                    "url": rec["url"],
                    "url_before": url_before,
                    "url_after": rec["url"],
                    "navigated": url_before != rec["url"],
                    "title": rec["title"],
                    "trusted_input": False,
                    "physical_input_used": False,
                    "route": ROUTE_NAME,
                }
                if target_frame is not None:
                    act_out["frame_id"] = target_frame["frame_id"]
                    act_out["frame_url"] = acted_frame_url or str(target_frame.get("url") or "")
                    act_out["cross_origin"] = bool(target_frame.get("cross_origin"))
                return act_out

            if op == "evaluate":
                self._check_expected_host(rec, args.get("expected_host"))
                expr = args.get("expression")
                if not isinstance(expr, str) or not expr or len(expr) > 32768:
                    raise OwnerChromeSecondaryError("SCRIPT_INVALID", "invalid expression", attempted=False)
                t_s = float(args.get("timeout_s", 10.0))
                if not 0 < t_s <= 15.0:
                    raise OwnerChromeSecondaryError("TIMEOUT_INVALID", "timeout_s must be in (0, 15]", attempted=False)
                req_frame_id = args.get("frame_id")
                req_frame_url = args.get("frame_url")
                has_explicit_frame = (
                    (isinstance(req_frame_id, str) and bool(req_frame_id.strip()))
                    or (isinstance(req_frame_url, str) and bool(req_frame_url.strip()))
                )
                if has_explicit_frame:
                    chosen_frame = self._resolve_frame(
                        rec,
                        frame_id=req_frame_id if isinstance(req_frame_id, str) else None,
                        frame_url=req_frame_url if isinstance(req_frame_url, str) else None,
                        timeout_s=min(t_s, 5.0),
                    )
                    val = self._eval_in_frame(rec, chosen_frame, expr, timeout_s=t_s)
                    out_eval: dict[str, Any] = {
                        "tab_id": rec["tab_id"],
                        "target_id": rec["target_id"],
                        "value": val,
                    }
                    if chosen_frame.get("kind") != "main":
                        out_eval["frame_id"] = chosen_frame["frame_id"]
                        out_eval["frame_url"] = str(chosen_frame.get("url") or "")
                        out_eval["cross_origin"] = bool(chosen_frame.get("cross_origin"))
                    return out_eval
                val = self._eval(rec, expr, timeout_s=t_s)
                return {"tab_id": rec["tab_id"], "target_id": rec["target_id"], "value": val}

            raise OwnerChromeSecondaryError("OP_UNSUPPORTED", f"unsupported op: {op}", attempted=False)

    def shutdown(self, *, close_targets: bool = True) -> dict[str, Any]:
        with self._lock:
            self._stopping = True
            closed = 0
            unconfirmed: list[str] = []
            if close_targets:
                for rec in list(self._targets.values()):
                    res = self._close_single_target(rec, timeout_s=3.0)
                    if res["target_closed_in_browser"]:
                        closed += 1
                    else:
                        unconfirmed.append(rec["tab_id"])
            self._cdp.reset()
            return {"stopped": True, "closed": closed, "unconfirmed": unconfirmed, "primary_window_untouched": True}

    def stop(self) -> None:
        self.shutdown(close_targets=True)
