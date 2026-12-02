"""Short, explicitly authorized access to a window-backed owner Chrome tab."""
from __future__ import annotations

import ctypes
from ctypes import wintypes as wt
import os
import re
import subprocess
import time
from pathlib import Path

from cua_desktop_identity import DesktopIdentityError, require_input_desktop
from cua_physical_runtime import PhysicalRuntimeError, Win32TargetApi

FLASH_SECONDS = 0.5
DEFAULT_WARN_MS = 2500
HOST = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
TARGET_ID = re.compile(r"[0-9a-fA-F]{32}")


class FlashError(RuntimeError):
    def __init__(self, code, **details):
        super().__init__(code)
        self.details = details


def parse_request(args):
    required = {"target_hwnd", "host", "click", "agent_id", "task_id", "mode_generation"}
    optional = {"target_id", "warn_ms", "submit_click"}
    if not required <= args.keys() or args.keys() - required - optional:
        raise FlashError("CHROME_FLASH_ARGUMENTS_INVALID")
    hwnd, target_id, host = args["target_hwnd"], args.get("target_id"), args["host"]
    if type(hwnd) is not int or hwnd <= 0 or hwnd >= 2 ** (ctypes.sizeof(wt.HWND) * 8):
        raise FlashError("CHROME_FLASH_HWND_INVALID")
    if "target_id" in args and (not isinstance(target_id, str) or not TARGET_ID.fullmatch(target_id)):
        raise FlashError("CHROME_FLASH_TARGET_ID_INVALID")
    if not isinstance(host, str) or not HOST.fullmatch(host):
        raise FlashError("CHROME_FLASH_HOST_INVALID")
    if (any(not isinstance(args[key], str) or not args[key] for key in ("agent_id", "task_id"))
            or type(args["mode_generation"]) is not int or args["mode_generation"] <= 0):
        raise FlashError("CHROME_FLASH_SCOPE_INVALID")
    warn_ms = args.get("warn_ms", DEFAULT_WARN_MS)
    if type(warn_ms) is not int or not 1000 <= warn_ms <= 5000:
        raise FlashError("CHROME_FLASH_WARN_MS_INVALID")
    for key in ("click", "submit_click"):
        if key in args:
            point = args[key]
            if (not isinstance(point, list) or len(point) != 2
                    or any(type(axis) is not int or not -32768 <= axis <= 32767 for axis in point)):
                raise FlashError("CHROME_FLASH_POINT_INVALID", field=key)
    return warn_ms


def show_toast(host):
    script = Path(__file__).with_name("cua_chrome_flash_toast.ps1")
    try:
        subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
             "-ExecutionPolicy", "Bypass", "-File", str(script)],
            env={**os.environ, "FF_CHROME_FLASH_TOAST_TEXT": f"Короткий автологин на {host} (~0.5 сек)"},
            creationflags=subprocess.CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=True, timeout=4,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise FlashError("CHROME_FLASH_TOAST_UNAVAILABLE") from exc


def require_interactive(hwnd=None):
    try:
        identity = require_input_desktop(hwnd)
        if identity["input"].casefold() != "default":
            raise DesktopIdentityError("NON_DEFAULT_INPUT_DESKTOP")
        if hwnd is None:
            require_active_session()
    except (DesktopIdentityError, OSError) as exc:
        code = ("CHROME_FLASH_WINDOW_DESKTOP_MISMATCH"
                if hwnd is not None and str(exc) == "PHYSICAL_INPUT_DESKTOP_MISMATCH"
                else "CHROME_FLASH_DESKTOP_UNAVAILABLE")
        raise FlashError(code, reason=str(exc)) from exc


def require_active_session():
    # OpenInputDesktop can return Default even in a disconnected RDP session.
    api = ctypes.WinDLL("wtsapi32", use_last_error=True)
    query = api.WTSQuerySessionInformationW
    query.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.DWORD)]
    query.restype = wt.BOOL
    api.WTSFreeMemory.argtypes = [ctypes.c_void_p]
    api.WTSFreeMemory.restype = None
    value, size = ctypes.c_void_p(), wt.DWORD()
    try:
        if (not query(None, 0xFFFFFFFF, 8, ctypes.byref(value), ctypes.byref(size))
                or not value or size.value != ctypes.sizeof(ctypes.c_int)
                or ctypes.cast(value, ctypes.POINTER(ctypes.c_int)).contents.value != 0):
            raise FlashError("CHROME_FLASH_DESKTOP_UNAVAILABLE", reason="SESSION_NOT_ACTIVE")
    finally:
        if value:
            api.WTSFreeMemory(value)


class ChromeFlashWindows(Win32TargetApi):
    def __init__(self):
        super().__init__()
        signatures = {
            "IsWindowVisible": ([wt.HWND], wt.BOOL),
            "IsIconic": ([wt.HWND], wt.BOOL),
            "GetClassNameW": ([wt.HWND, wt.LPWSTR, ctypes.c_int], ctypes.c_int),
            "ShowWindowAsync": ([wt.HWND, ctypes.c_int], wt.BOOL),
            "SetForegroundWindow": ([wt.HWND], wt.BOOL),
            "GetAncestor": ([wt.HWND, wt.UINT], wt.HWND),
            "WindowFromPoint": ([wt.POINT], wt.HWND),
            "ScreenToClient": ([wt.HWND, ctypes.POINTER(wt.POINT)], wt.BOOL),
            "ChildWindowFromPointEx": ([wt.HWND, wt.POINT, wt.UINT], wt.HWND),
        }
        for name, (args, result) in signatures.items():
            fn = getattr(self.user32, name)
            fn.argtypes, fn.restype = args, result

    def identity(self, hwnd):
        target = self.fingerprint(hwnd, 0)
        return (target.hwnd, target.pid, target.process_start_ns)

    def window_class(self, hwnd):
        name = ctypes.create_unicode_buffer(128)
        self.user32.GetClassNameW(hwnd, name, len(name))
        return name.value

    def state(self, hwnd):
        if not self.user32.IsWindowVisible(hwnd):
            return "hidden"
        return "minimized" if self.user32.IsIconic(hwnd) else "visible"

    def expose(self, hwnd, state):
        if state != "visible":
            # SW_RESTORE for an iconic window, SW_SHOWNOACTIVATE otherwise.
            if not self.user32.ShowWindowAsync(hwnd, 9 if state == "minimized" else 4):
                raise FlashError("CHROME_FLASH_SHOW_FAILED")
        self.raise_focus(hwnd)

    def raise_focus(self, hwnd):
        self.user32.SetForegroundWindow(hwnd)

    def point_matches(self, hwnd, point):
        hit = self.user32.WindowFromPoint(wt.POINT(*point))
        root = self.user32.GetAncestor(hit, 2) if hit else None  # GA_ROOT
        if root != hwnd:
            return False
        # Chromium marks its legacy renderer HWND WS_EX_TRANSPARENT. Windows
        # may return the Chrome frame itself from the global hit test.
        for _ in range(8):
            if self.window_class(hit) == "Chrome_RenderWidgetHostHWND":
                return True
            client_point = wt.POINT(*point)
            if not self.user32.ScreenToClient(hit, ctypes.byref(client_point)):
                break
            child = self.user32.ChildWindowFromPointEx(hit, client_point, 3)  # skip invisible/disabled
            if not child or child == hit:
                break
            hit = child
        return False

    def restore_window(self, hwnd, state):
        if state != "visible" and self.state(hwnd) != state:
            # SW_HIDE or SW_SHOWMINNOACTIVE.
            if not self.user32.ShowWindowAsync(hwnd, 0 if state == "hidden" else 7):
                raise FlashError("CHROME_FLASH_RESTORE_WINDOW_FAILED")

    def restore_foreground(self, hwnd):
        if self.foreground() != hwnd:
            self.user32.SetForegroundWindow(hwnd)


def flash(args, warn_ms, *, win, probe, check, owner_check, input_epoch, send, notify, toast=show_toast,
          desktop=require_interactive, clock=time.monotonic, sleep=time.sleep):
    hwnd = args["target_hwnd"]
    desktop()
    desktop(hwnd)
    check()
    owner_check()
    target = win.identity(hwnd)
    if not win.foreground():
        raise FlashError("CHROME_FLASH_DESKTOP_UNAVAILABLE", reason="NO_FOREGROUND_WINDOW")
    if win.window_class(hwnd) != "Chrome_WidgetWin_1":
        raise FlashError("CHROME_FLASH_NOT_CHROME_WINDOW")
    epoch = input_epoch()
    tab = probe(target[1], args.get("target_id"), active=False).get("target_id")
    if not isinstance(tab, str) or not TARGET_ID.fullmatch(tab):
        raise FlashError("CHROME_FLASH_TARGET_ID_INVALID")
    try:
        notified = notify()
    except OSError as exc:
        raise FlashError("CHROME_FLASH_STOP_NOTICE_UNAVAILABLE") from exc
    if not notified:
        raise FlashError("CHROME_FLASH_STOP_NOTICE_UNAVAILABLE")
    toast(args["host"])
    deadline = clock() + warn_ms / 1000
    while (remaining := deadline - clock()) > 0:
        check()
        desktop()
        owner_check()
        if input_epoch() != epoch:
            raise FlashError("OWNER_ACTIVE")
        sleep(min(remaining, 0.05))
    owner_check()
    previous_hwnd = win.foreground()
    if not previous_hwnd:
        raise FlashError("CHROME_FLASH_DESKTOP_UNAVAILABLE", reason="NO_FOREGROUND_WINDOW")
    previous = win.identity(previous_hwnd)
    cursor = win.cursor()
    state = win.state(hwnd)
    clicks = []
    cleanup_errors = []
    input_attempted = False
    moved = False
    restore_context = False
    phase = "focus"
    started = clock()

    def guard(*, focused=True):
        desktop()
        desktop(hwnd)
        check()
        if input_epoch() != epoch:
            raise FlashError("OWNER_ACTIVE")
        if win.identity(hwnd) != target:
            raise FlashError("CHROME_FLASH_TARGET_CHANGED")
        if clock() - started >= FLASH_SECONDS:
            raise FlashError("CHROME_FLASH_DEADLINE")
        if focused and win.foreground() != hwnd:
            raise FlashError("CHROME_FLASH_FOCUS_LOST")
        if not focused and not moved and win.foreground() != previous_hwnd:
            raise FlashError("CHROME_FLASH_FOREGROUND_CHANGED")

    def click(key):
        nonlocal input_attempted
        point = args[key]
        guard()
        if not win.point_matches(hwnd, point):
            raise FlashError("CHROME_FLASH_POINT_OBSCURED", field=key)
        guard()
        input_attempted = True
        send("mouse_click_at", *point)
        clicks.append(key)

    try:
        guard(focused=False)
        moved = True
        win.expose(hwnd, state)
        focus_deadline = started + 0.22
        focus_retry = caption_tried = False

        def guard_activation():
            guard(focused=False)
            if win.foreground() not in {previous_hwnd, hwnd, 0}:
                raise FlashError("CHROME_FLASH_FOREGROUND_CHANGED")

        while win.foreground() != hwnd:
            guard_activation()
            if clock() >= focus_deadline:
                raise FlashError("CHROME_FLASH_FOCUS_NOT_GRANTED")
            if not focus_retry and clock() >= started + 0.04 and win.state(hwnd) == "visible":
                focus_retry = True
                win.raise_focus(hwnd)
            if not caption_tried and clock() >= started + 0.07 and win.state(hwnd) == "visible":
                caption_tried = True
                try:
                    point = win.caption_activation_point(hwnd, guard_activation)
                except PhysicalRuntimeError as exc:
                    if exc.code != "ACTIVATION_CAPTION_UNAVAILABLE":
                        raise
                else:
                    guard_activation()
                    if win.foreground() != hwnd:
                        input_attempted = True
                        send("mouse_click_at", *point)
                        clicks.append("activate")
            sleep(0.01)
        phase = "target_check"
        probe(target[1], tab, active=True)
        phase = "autofill_click"
        click("click")
        sleep(0.07)
        if "submit_click" in args:
            phase = "submit_click"
            while True:
                guard()
                if probe(target[1], tab, active=True).get("password_autofilled"):
                    break
                if clock() - started >= FLASH_SECONDS - 0.15:
                    raise FlashError("CHROME_FLASH_AUTOFILL_UNCONFIRMED")
                sleep(0.02)
            click("submit_click")
            sleep(0.04)
        if input_epoch() != epoch:
            raise FlashError("OWNER_ACTIVE")
    except Exception as exc:
        failure = exc
    else:
        failure = None
    finally:
        if moved:
            # Restoration is permitted after Stop/expiry. Never reuse a stale
            # HWND or take the desktop back from someone who just used it.
            def cleanup(name, fn, *, active=True):
                try:
                    if active:
                        desktop()
                    fn()
                except Exception:
                    if name not in cleanup_errors:
                        cleanup_errors.append(name)

            def restore_window():
                if win.identity(hwnd) != target:
                    raise FlashError("CHROME_FLASH_TARGET_CHANGED")
                win.restore_window(hwnd, state)
                end = clock() + 0.12
                while win.state(hwnd) != state:
                    if clock() >= end or win.identity(hwnd) != target:
                        raise FlashError("CHROME_FLASH_RESTORE_WINDOW_FAILED")
                    sleep(0.01)

            def restore_focus():
                if (restore_context and win.identity(previous_hwnd) == previous
                        and win.foreground() in allowed_foreground and input_epoch() == epoch):
                    win.restore_foreground(previous_hwnd)
                elif restore_context:
                    raise FlashError("CHROME_FLASH_RESTORE_FOCUS_FAILED")

            def verify_focus():
                if restore_context and win.foreground() != previous_hwnd:
                    raise FlashError("CHROME_FLASH_RESTORE_FOCUS_FAILED")

            def restore_cursor():
                if restore_context and input_epoch() == epoch and input_attempted:
                    send("mouse_move_at", *cursor)
                    end = clock() + 0.05
                    while win.cursor() != cursor:
                        if clock() >= end or input_epoch() != epoch:
                            raise FlashError("CHROME_FLASH_RESTORE_CURSOR_FAILED")
                        sleep(0.005)

            allowed_foreground = {hwnd, previous_hwnd, 0}
            def snapshot_cleanup_context():
                nonlocal restore_context
                restore_context = win.foreground() in allowed_foreground and input_epoch() == epoch

            cleanup("context", snapshot_cleanup_context)
            # Hiding/minimizing may cause Windows to choose another window.
            # Restore focus while Chrome is still foreground.
            cleanup("foreground", restore_focus)
            # SW_HIDE and SW_SHOWMINNOACTIVE can roll back our own window
            # even if Windows switched to the lock screen during the flash.
            cleanup("window", restore_window, active=False)
            cleanup("foreground", verify_focus)
            cleanup("cursor", restore_cursor)
    elapsed_ms = round((clock() - started) * 1000) if moved else 0
    details = {"phase": phase, "clicks_sent": clicks, "visible_ms": elapsed_ms,
               "input_attempted": input_attempted, "cleanup_errors": cleanup_errors,
               "context_restored": moved and restore_context and not cleanup_errors,
               "retry_safe": not moved}
    if failure is not None:
        code = getattr(failure, "code", str(failure))
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]*", code):
            code = "CHROME_FLASH_FAILED"
        raise FlashError(code, **{**getattr(failure, "details", {}), **details}) from failure
    if cleanup_errors:
        raise FlashError("CHROME_FLASH_RESTORE_INCOMPLETE", **details)
    return {**details, "host": args["host"],
            "autofill": "password_field_matched_autofill" if "submit_click" in clicks else "not_verified",
            "submit_click_sent": "submit_click" in clicks}
