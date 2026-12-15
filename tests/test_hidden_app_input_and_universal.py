"""Tests for universal hidden app discovery/Electron isolation, PW_RENDERFULLCONTENT capture, and app_input."""
from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes as w
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOT = REPO_ROOT / "runtime" / "bridge-v3"
if str(RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(RUNTIME_ROOT))

import ff_hub_apps
import cua_hidden_capture


class UniversalHiddenAppTests(unittest.TestCase):
    def test_generic_electron_gets_isolated_background_route(self):
        with tempfile.TemporaryDirectory() as td:
            app_dir = Path(td) / "CustomElectron"
            (app_dir / "resources").mkdir(parents=True)
            (app_dir / "resources" / "app.asar").write_bytes(b"asar")
            exe = app_dir / "CustomElectron.exe"
            exe.write_bytes(b"MZ")
            plan = ff_hub_apps.plan(str(exe))
            self.assertTrue(plan["app"]["found"])
            self.assertEqual(plan["app"]["kind"], "electron")
            self.assertTrue(plan["background_possible"])
            self.assertEqual(plan["recommended"]["route"], "hidden_desktop_electron_isolated")
            self.assertTrue(plan["recommended"].get("launch_allowed", True))

    def test_known_aliases_and_candidates_cover_common_apps(self):
        for alias in ("telegram", "discord", "vlc", "calc", "7zip", "obs"):
            self.assertIn(alias, ff_hub_apps.KNOWN)
        self.assertEqual(ff_hub_apps.ALIASES["telegram desktop"], "telegram")
        self.assertEqual(ff_hub_apps.ALIASES["calculator"], "calc")

    def test_printwindow_prefers_renderfullcontent_flag_2_first(self):
        calls = []

        class _FakeU:
            def GetWindowRect(self, hwnd, rect_ptr):
                r = rect_ptr._obj
                r.left, r.top, r.right, r.bottom = 0, 0, 10, 10
                return 1
            def GetDC(self, hwnd): return 111
            def ReleaseDC(self, hwnd, dc): return 1
            def PrintWindow(self, hwnd, hdc, flags):
                calls.append(flags)
                return 1 if flags == 2 else 0

        class _FakeG:
            def CreateCompatibleDC(self, dc): return 222
            def CreateCompatibleBitmap(self, dc, w_, h_): return 333
            def SelectObject(self, dc, obj): return 444
            def DeleteObject(self, obj): return 1
            def DeleteDC(self, dc): return 1
            def GetDIBits(self, dc, bmp, s, h_, buf, info, u): return h_

        pw = object.__new__(cua_hidden_capture.Win32PrintWindow)
        pw.u = _FakeU()
        pw.g = _FakeG()
        width, height, raw = pw.capture(12345)
        self.assertEqual((width, height), (10, 10))
        self.assertEqual(len(raw), 10 * 10 * 4)
        self.assertEqual(calls, [2])

    @unittest.skipUnless(os.name == "nt", "Windows-only live hidden desktop test")
    def test_live_hidden_notepad_input_capture_and_zero_owner_hijack(self):
        from cua_hidden_desktop import HiddenDesktopSession
        u = ctypes.WinDLL("user32")
        fg_before = u.GetForegroundWindow()
        pt_before = w.POINT()
        u.GetCursorPos(ctypes.byref(pt_before))

        with HiddenDesktopSession(RUNTIME_ROOT, allow_generic_launch=True) as sess:
            launched = sess.request({"command": "launch_app", "app": "notepad"})
            hwnd = launched["hwnd"]
            pid = launched["pid"]
            ct = launched["create_time"]

            res_type = sess.request({
                "command": "hwnd_input", "hwnd": hwnd, "pid": pid, "create_time": ct,
                "action": "type", "text": "Hello Hidden Bridge 2026!",
            })
            self.assertTrue(res_type["ok"])
            self.assertFalse(res_type["physical_input_used"])

            res_key = sess.request({
                "command": "hwnd_input", "hwnd": hwnd, "pid": pid, "create_time": ct,
                "action": "key", "key": "enter",
            })
            self.assertTrue(res_key["ok"])

            doc = sess.request({"command": "read_text", "hwnd": hwnd, "pid": pid, "create_time": ct})
            self.assertIn("Hello Hidden Bridge 2026!", doc.get("value", ""))

            cap = sess.request({"command": "capture_window", "hwnd": hwnd, "pid": pid, "create_time": ct})
            png = base64.b64decode(cap["image_base64"])
            self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
            self.assertGreater(len(png), 500)

        fg_after = u.GetForegroundWindow()
        pt_after = w.POINT()
        u.GetCursorPos(ctypes.byref(pt_after))
        self.assertEqual(fg_before, fg_after)
        self.assertEqual((pt_before.x, pt_before.y), (pt_after.x, pt_after.y))


    def test_windowsapps_msix_alias_gets_hidden_route(self):
        exe = r"C:\Users\user\AppData\Local\Microsoft\WindowsApps\MyStoreApp.exe"
        opts = ff_hub_apps.routes({"found": True, "kind": "packaged_uwp", "name": "MyStoreApp.exe", "executable": exe})
        msix = next((r for r in opts if r["route"] == "hidden_desktop_msix_alias"), None)
        self.assertIsNotNone(msix)
        self.assertTrue(msix["launch_allowed"])
        self.assertEqual(msix["status"], "expected")

    def test_watch_owned_window_detects_changed_bbox(self):
        w_, h_ = 16, 16
        frame1 = bytearray(w_ * h_ * 4)
        frame2 = bytearray(w_ * h_ * 4)
        # Modify pixel at (8, 8)
        off = (8 * w_ + 8) * 4
        frame2[off:off + 3] = b"\xff\xff\xff"
        frames = [(w_, h_, bytes(frame1)), (w_, h_, bytes(frame2))]
        idx = {"i": 0}

        class _FakeBackend:
            def capture(self, hwnd):
                i = min(idx["i"], len(frames) - 1)
                idx["i"] += 1
                return frames[i]

        res = cua_hidden_capture.watch_owned_window(
            123, lambda h: h == 123, timeout_ms=1000, poll_ms=20,
            backend=_FakeBackend(),
            identity=lambda h: {"current": "FFBridge-Agent-test", "input": "Default", "target": "FFBridge-Agent-test"},
        )
        self.assertTrue(res["changed"])
        self.assertEqual(res["frames_checked"], 2)
        self.assertIsNotNone(res["changed_bbox"])
        self.assertTrue(base64.b64decode(res["image_base64"]).startswith(b"\x89PNG\r\n\x1a\n"))


if __name__ == "__main__":
    unittest.main()
