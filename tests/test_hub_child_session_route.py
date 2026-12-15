"""Unit tests for Universal Hub Child Session routing (app_open/windows/capture/input/watch/close)."""
from __future__ import annotations

import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime" / "bridge-v3"))

import ff_hub  # noqa: E402


class _MockChildWorker(http.server.BaseHTTPRequestHandler):
    state: dict = {}

    def log_message(self, fmt, *args):
        return

    def _send_json(self, code: int, obj: dict):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"ok": True, "service": "mock-child-worker", "session_id": 2, "pid": 9999, "elevated": True, "width": 1280, "height": 720})
        elif self.path == "/windows":
            self._send_json(200, {"ok": True, "session_id": 2, "windows": list(self.state["windows"])})
        elif self.path == "/screenshot":
            self.state["frame_idx"] += 1
            png = b"\x89PNG\r\n\x1a\nFRAME_" + str(self.state["frame_idx"]).encode("ascii")
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("X-Width", "1280")
            self.send_header("X-Height", "720")
            self.send_header("Content-Length", str(len(png)))
            self.end_headers()
            self.wfile.write(png)
        else:
            self._send_json(404, {"ok": False})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/launch":
            self.state["launches"].append(body)
            self.state["windows"].append({"hwnd": 55501, "pid": 44401, "title": "Calculator"})
            self._send_json(200, {"ok": True, "launched": body.get("target"), "mode": "shell", "pid": 44401})
        elif self.path == "/input":
            self.state["inputs"].append(body)
            self._send_json(200, {"ok": True, "action": body.get("action"), "session_id": 2})
        elif self.path == "/close":
            self.state["closes"].append(body)
            self.state["windows"].clear()
            self._send_json(200, {"ok": True, "closed": True})
        else:
            self._send_json(404, {"ok": False})


class TestHubChildSessionRoute(unittest.TestCase):
    def setUp(self):
        self.state = {"windows": [], "launches": [], "inputs": [], "closes": [], "frame_idx": 0}
        _MockChildWorker.state = self.state
        self.srv = socketserver.TCPServer(("127.0.0.1", 0), _MockChildWorker)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()
        self.prev_env = os.environ.get("FF_CHILD_SESSION_WORKER_URL")
        os.environ["FF_CHILD_SESSION_WORKER_URL"] = f"http://127.0.0.1:{self.port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.hub = ff_hub.Hub(Path(self.tmp.name))

    def tearDown(self):
        self.hub.shutdown()
        self.srv.shutdown()
        self.srv.server_close()
        if self.prev_env is None:
            os.environ.pop("FF_CHILD_SESSION_WORKER_URL", None)
        else:
            os.environ["FF_CHILD_SESSION_WORKER_URL"] = self.prev_env
        try:
            self.tmp.cleanup()
        except PermissionError:
            pass

    def _open_session(self):
        res = self.hub.dispatch({"op": "session_open", "args": {"agent_id": "test-agent", "task_id": "t-cs"}})
        return res["session_id"], res["session_secret"]

    def test_uwp_child_session_lifecycle(self):
        sid, sec = self._open_session()
        st = self.hub.status()
        self.assertTrue(st["child_session"]["available"])
        self.assertEqual(st["child_session"]["session_id"], 2)
        self.assertTrue(st["child_session"]["elevated"])

        opened = self.hub.dispatch({
            "op": "app_open",
            "request_key": "rk-open-1",
            "session_id": sid,
            "session_secret": sec,
            "args": {"app": "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"},
        })
        self.assertEqual(opened["control_route"], "child_session")
        self.assertEqual(opened["session_id"], 2)
        self.assertTrue(opened["elevated"])
        self.assertFalse(opened["visible_to_owner"])
        app_id = opened["app_id"]

        wins = self.hub.dispatch({"op": "app_windows", "session_id": sid, "session_secret": sec, "args": {"app_id": app_id}})
        self.assertEqual(len(wins["windows"]), 1)
        self.assertEqual(wins["windows"][0]["title"], "Calculator")

        cap = self.hub.dispatch({"op": "app_capture", "session_id": sid, "session_secret": sec, "args": {"app_id": app_id}})
        self.assertEqual(cap["control_route"], "child_session")
        self.assertEqual(cap["mime_type"], "image/png")
        self.assertTrue(cap["sha256"])

        inp = self.hub.dispatch({
            "op": "app_input",
            "request_key": "rk-input-1",
            "session_id": sid,
            "session_secret": sec,
            "args": {"app_id": app_id, "action": "type", "text": "123+456="},
        })
        self.assertTrue(inp["ok"])
        self.assertEqual(self.state["inputs"][0]["text"], "123+456=")

        watched = self.hub.dispatch({
            "op": "app_watch",
            "session_id": sid,
            "session_secret": sec,
            "args": {"app_id": app_id, "prev_sha256": cap["sha256"], "timeout_ms": 1000, "poll_ms": 50},
        })
        self.assertTrue(watched["changed"])
        self.assertNotEqual(watched["sha256"], cap["sha256"])

        closed = self.hub.dispatch({"op": "app_close", "request_key": "rk-close-1", "session_id": sid, "session_secret": sec, "args": {"app_id": app_id}})
        self.assertTrue(closed["closed"])
        self.assertEqual(len(self.state["closes"]), 1)


if __name__ == "__main__":
    unittest.main()
