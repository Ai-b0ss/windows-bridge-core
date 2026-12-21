"""Unit tests for ff_sdk v4.1.0 (runs on both Linux VM and Windows)."""
from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ff_sdk import FFBridgeCore, FFBridgeError, FFWorkstationSDK, __version__
from ff_sdk.drive import DriveClient
from ff_sdk.files import FilesClient
from ff_sdk.shell import CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, ZERO_CONSOLE_FLAGS, ShellClient
from ff_sdk.tg import TgProxy


class _MockBridgeServer:
    """In-process loopback HTTP server mimicking FF Windows Bridge v3 /rpc."""

    def __init__(self, expected_key: str = "test-secret-key") -> None:
        self.expected_key = expected_key
        self.calls: list[dict] = []
        self.desktop_mode = "coexist"
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                pass

            def do_POST(self) -> None:
                key = self.headers.get("X-FF3-Key")
                if key != outer.expected_key:
                    self.send_response(401)
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": False, "error": {"code": "UNAUTHORIZED", "message": "bad key"}}).encode())
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                outer.calls.append(body)
                op = body.get("op")
                args = body.get("args") or {}

                if op == "ping":
                    resp = {"ok": True, "result": {"pong": True, "device": "TEST-PC"}}
                elif op == "desktop_mode_status":
                    resp = {"ok": True, "result": {"mode": outer.desktop_mode}}
                elif op == "gui_list_windows":
                    resp = {"ok": True, "result": {"windows": [{"title": "VS Code", "hwnd": 101}]}}
                elif op == "fail_op":
                    resp = {"ok": False, "error": {"code": "BOOM", "message": "simulated failure"}}
                elif op == "flat_fail_op":
                    resp = {
                        "schema": "ff-win-v3-result-v1",
                        "ok": False,
                        "error_code": "INTERACTIVE_SESSION_REQUIRED",
                        "message": "INTERACTIVE_SESSION_REQUIRED",
                        "details": {"execution_context": "background"},
                    }
                elif op == "hub":
                    hop = args.get("op")
                    hargs = args.get("args") or {}
                    if hop == "capabilities":
                        resp = {"ok": True, "result": {"schema": "ff-hub-v1", "operations": ["session_open", "owner_chrome_hidden"]}}
                    elif hop == "session_open":
                        resp = {"ok": True, "result": {"session_id": "ses-00001111222233334444555566667777"}}
                    elif hop == "session_close":
                        resp = {"ok": True, "result": {"closed": True, "cleanup_verified": True, "resources_retained": 0}}
                    elif hop == "route_plan":
                        resp = {"ok": True, "result": {"selected_route": "owner_chrome_profile1_hidden_secondary"}}
                    elif hop == "owner_chrome_hidden":
                        cmd = hargs.get("command")
                        if cmd == "status":
                            resp = {"ok": True, "result": {"connected": True, "profile_dir_name": "Profile 1"}}
                        elif cmd == "open":
                            resp = {"ok": True, "result": {"target_id": "tab-42", "url": hargs.get("url")}}
                        elif cmd == "read":
                            resp = {"ok": True, "result": {"target_id": hargs.get("target_id"), "text": "Hello FreeHand"}}
                        elif cmd == "close":
                            resp = {"ok": True, "result": {"closed": True}}
                        else:
                            resp = {"ok": True, "result": {"command": cmd}}
                    elif hop == "site_read":
                        resp = {"ok": True, "result": {"url": hargs.get("url"), "title": "Example"}}
                    else:
                        resp = {"ok": False, "error": {"code": "UNKNOWN_HUB_OP", "message": str(hop)}}
                else:
                    resp = {"ok": False, "error": {"code": "UNKNOWN_OP", "message": str(op)}}

                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class TestFFSDK(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.srv = _MockBridgeServer()
        cls.srv.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.stop()

    def setUp(self) -> None:
        self.srv.calls.clear()
        self.srv.desktop_mode = "coexist"
        self.core = FFBridgeCore(port=self.srv.port, secret=self.srv.expected_key, timeout=5.0)
        self.sdk = FFWorkstationSDK(core=self.core)

    def test_01_core_ping_batch_and_auth_error(self) -> None:
        res = self.sdk.core.ping()
        self.assertTrue(res["pong"])
        self.assertNotIn(self.srv.expected_key, repr(self.core))

        batch = self.sdk.batch([{"op": "ping"}, {"op": "fail_op"}, {"op": "ping"}], stop_on_error=False)
        self.assertEqual(len(batch), 3)
        self.assertTrue(batch[0]["ok"])
        self.assertFalse(batch[1]["ok"])
        self.assertEqual(batch[1]["error"]["code"], "BOOM")
        self.assertTrue(batch[2]["ok"])

        batch_stop = self.sdk.batch([{"op": "fail_op"}, {"op": "ping"}], stop_on_error=True)
        self.assertEqual(len(batch_stop), 1)

        bad_core = FFBridgeCore(port=self.srv.port, secret="wrong-key", timeout=5.0)
        with self.assertRaises(FFBridgeError) as ctx:
            bad_core.ping()
        self.assertEqual(ctx.exception.status, 401)

    def test_02_hub_session_lifecycle_and_cleanup_on_exception(self) -> None:
        caps = self.sdk.hub.capabilities()
        self.assertEqual(caps["schema"], "ff-hub-v1")

        with self.assertRaises(ValueError):
            with self.sdk.hub.session(agent_id="unit-test", task_id="t1") as s:
                self.assertTrue(s.session_id.startswith("ses-"))
                plan = s.route_plan()
                self.assertEqual(plan["selected_route"], "owner_chrome_profile1_hidden_secondary")
                raise ValueError("trigger cleanup")

        hub_ops = [c["args"]["op"] for c in self.srv.calls if c["op"] == "hub"]
        self.assertIn("session_open", hub_ops)
        self.assertIn("route_plan", hub_ops)
        self.assertEqual(hub_ops[-1], "session_close")

    def test_03_chrome_session_and_oneshot(self) -> None:
        st = self.sdk.chrome.status()
        self.assertTrue(st["connected"])

        with self.sdk.chrome.session() as c:
            tab = c.open("https://example.com")
            self.assertEqual(tab["target_id"], "tab-42")
            data = c.read(tab["target_id"])
            self.assertEqual(data["text"], "Hello FreeHand")
            sr = c.site_read("https://example.com")
            self.assertEqual(sr["title"], "Example")
            closed = c.close_tab(tab["target_id"])
            self.assertTrue(closed["closed"])

        open_calls = [
            c["args"] for c in self.srv.calls
            if c["op"] == "hub" and c["args"].get("op") == "owner_chrome_hidden"
            and (c["args"].get("args") or {}).get("command") == "open"
        ]
        self.assertEqual(len(open_calls), 1)
        self.assertTrue(open_calls[0].get("request_key"))

    def test_04_gui_fail_closed_guard(self) -> None:
        self.assertFalse(self.sdk.gui.is_dedicated())
        with self.assertRaises(FFBridgeError) as ctx:
            self.sdk.gui.require_dedicated()
        self.assertEqual(ctx.exception.code, "DESKTOP_MODE_NOT_DEDICATED")

        self.srv.desktop_mode = "dedicated"
        self.assertTrue(self.sdk.gui.is_dedicated())
        self.assertEqual(self.sdk.gui.require_dedicated()["mode"], "dedicated")
        self.assertEqual(self.sdk.gui.windows()["windows"][0]["hwnd"], 101)

    def test_05_shell_zero_console_flags_and_utf8(self) -> None:
        DETACHED_PROCESS = 0x00000008
        self.assertEqual(ZERO_CONSOLE_FLAGS, CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        self.assertEqual(ZERO_CONSOLE_FLAGS & DETACHED_PROCESS, 0)

        sh = ShellClient(default_timeout=10.0)
        res = sh.run([sys.executable, "-c", "print('hello_ff_sdk')"])
        self.assertTrue(res.ok)
        self.assertEqual(res.stdout.strip(), "hello_ff_sdk")

        with self.assertRaises(RuntimeError):
            sh.run([sys.executable, "-c", "import sys; sys.exit(3)"], check=True)

    def test_06_tg_lazy_proxy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / "tg_sdk.py"
            stub.write_text(
                "class TelegramBridgeClient:\n"
                "    def __init__(self, base_dir=None): self.base_dir = base_dir\n"
                "    def status(self): return {'ok': True, 'stub': True}\n"
                "    def sql(self, q): return [{'q': q}]\n",
                encoding="utf-8",
            )
            proxy = TgProxy(base_dir=td)
            self.assertEqual(proxy.status()["stub"], True)
            self.assertEqual(proxy.sql("SELECT 1")[0]["q"], "SELECT 1")

        missing = TgProxy(base_dir="/nonexistent/path/tg")
        with self.assertRaises(FFBridgeError) as ctx:
            missing.status()
        self.assertEqual(ctx.exception.code, "TG_SDK_NOT_FOUND")

    def test_07_drive_parser_and_validation(self) -> None:
        r = DriveClient._parse_verified(
            "VERIFIED agentdrive:Agent-Direct-Uploads/p/a.zip 0123456789abcdef0123456789abcdef\n",
            "",
            0,
        )
        self.assertEqual(r.remote_path, "agentdrive:Agent-Direct-Uploads/p/a.zip")
        self.assertEqual(r.md5, "0123456789abcdef0123456789abcdef")

        with self.assertRaises(FFBridgeError) as ctx1:
            DriveClient._parse_verified("", "Error 403: RATE_LIMIT_EXCEEDED", 1)
        self.assertEqual(ctx1.exception.code, "CLOUD_RATE_LIMIT")

        with self.assertRaises(FFBridgeError) as ctx2:
            DriveClient._parse_verified("done without checksum", "", 0)
        self.assertEqual(ctx2.exception.code, "DRIVE_UNVERIFIED")

        drv = DriveClient()
        with self.assertRaises(FFBridgeError) as ctx3:
            drv.stream_bytes(b"abc", "../bad", ".bin")
        self.assertEqual(ctx3.exception.code, "DRIVE_INVALID_PROJECT")

        self.assertGreater(drv.disk_free_gb("/"), 0.0)

    def test_08_files_atomic_write_patch_and_search(self) -> None:
        fc = FilesClient()
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sub" / "sample.py"
            w = fc.write(p, "alpha = 1\nbeta = 2\nalpha = 1\n")
            self.assertEqual(w["sha256"], fc.sha256(p))

            rd = fc.read(p, offset=1, length=1)
            self.assertEqual(rd["content"], "beta = 2\n")
            self.assertEqual(rd["total_lines"], 3)

            # Ambiguous patch must fail closed
            with self.assertRaises(FFBridgeError) as amb:
                fc.patch(p, "alpha = 1", "alpha = 9")
            self.assertEqual(amb.exception.code, "PATCH_AMBIGUOUS")

            # SHA mismatch must fail closed
            with self.assertRaises(FFBridgeError) as mis:
                fc.patch(p, "beta = 2", "beta = 42", expected_sha256="0" * 64)
            self.assertEqual(mis.exception.code, "PATCH_SHA_MISMATCH")

            # Exact guarded patch succeeds
            patched = fc.patch(p, "beta = 2", "beta = 42", expected_sha256=w["sha256"])
            self.assertEqual(patched["replacements"], 1)
            self.assertIn("beta = 42", fc.read(p)["content"])

            # Search & ls
            hits = fc.search("beta = 42", td)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["line"], 2)
            entries = fc.ls(td, recursive=True)
            self.assertTrue(any(e["name"].endswith("sample.py") for e in entries))

    def test_09_help_budget_and_bench(self) -> None:
        self.assertEqual(self.sdk.version, __version__)
        overview = self.sdk.help()
        self.assertLess(len(overview), 1700)
        for mod in ("core", "hub", "chrome", "files", "tg", "drive", "shell", "gui"):
            self.assertIn(f"ff.{mod}", overview)
            self.assertIn(f"ff.{mod}", self.sdk.help(mod))
        self.assertIn("Unknown module", self.sdk.help("nope"))

        b = self.sdk.bench()
        self.assertEqual(b["version"], __version__)
        self.assertIsInstance(b["core_ping_ms"], float)
        self.assertIsInstance(b["gui_mode_ms"], float)
        self.assertIsInstance(b["files_ls_ms"], float)

    def test_10_flat_v3_error_and_non_sticky_fallback(self) -> None:
        from unittest import mock
        import ff_sdk.core as core_mod

        with self.assertRaises(FFBridgeError) as ctx:
            self.core.rpc("flat_fail_op")
        self.assertEqual(ctx.exception.code, "INTERACTIVE_SESSION_REQUIRED")
        self.assertIn("INTERACTIVE_SESSION_REQUIRED", ctx.exception.message)
        self.assertNotIn("{}", str(ctx.exception))

        # Simulate primary port down briefly -> fallback answers non-interactive op -> primary recovers.
        # Interactive ops (hub) must NEVER route to background fallback port, and primary port must stay primary.
        bg_srv = _MockBridgeServer(expected_key="test-secret-key")
        bg_srv.start()
        try:
            with mock.patch.object(core_mod, "DEFAULT_BRIDGE_PORT", 1), \
                 mock.patch.object(core_mod, "FALLBACK_BRIDGE_PORTS", (1, bg_srv.port)):
                auto_core = FFBridgeCore(secret="test-secret-key", timeout=2.0)
                # Non-interactive op falls back temporarily without mutating primary base_url
                res = auto_core.ping()
                self.assertTrue(res["pong"])
                self.assertEqual(auto_core.base_url, "http://127.0.0.1:1")
                # Interactive op ('hub') must NOT hit background fallback port
                bg_srv.calls.clear()
                with self.assertRaises(FFBridgeError) as hub_ctx:
                    auto_core.rpc("hub", {"op": "capabilities", "args": {}})
                self.assertEqual(hub_ctx.exception.code, "BRIDGE_UNREACHABLE")
                self.assertEqual(bg_srv.calls, [])
        finally:
            bg_srv.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
