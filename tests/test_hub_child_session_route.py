"""Unit tests for Universal Hub Child Session & Realtime Stream routing."""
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


class _MockRealtimeServer(http.server.BaseHTTPRequestHandler):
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
            self._send_json(200, {
                "ok": True, "version": "1.1.0", "pid": 8888,
                "stream": {"running": True, "idle_fps": 2.0, "active_fps": 25.0, "frame_id": 7, "buffered_frames": 7, "ffmpeg_available": True},
            })
        elif self.path.startswith("/frame/latest"):
            self._send_json(200, {
                "ok": True, "frame_id": 7, "width": 1280, "height": 720,
                "sha256": "abc777", "change_ratio": 0.012, "dirty_bbox": [100, 100, 300, 200],
                "is_crop": True, "image_mime": "image/jpeg", "image_base64": "ZmFrZWpwZw==",
            })
        else:
            self._send_json(404, {"ok": False})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/clip":
            self.state["clips"].append(body)
            self._send_json(200, {"ok": True, "mime_type": "video/mp4", "path": "C:/tmp/mock.mp4", "bytes": 4096, "keyframes": 5, "duration_s": 1.5})
        elif self.path == "/wait-change":
            self.state["waits"].append(body)
            self._send_json(200, {"ok": True, "changed": True, "elapsed_ms": 22, "frame_id": 8, "sha256": "abc888", "is_crop": True})
        elif self.path == "/batch":
            self.state["batches"].append(body)
            self._send_json(200, {
                "ok": True, "steps": [{"step": 1, "action": "type", "ok": True, "ms": 12.0, "frame_id": 9}],
                "elapsed_ms": 45.0, "start_frame_id": 7, "end_frame_id": 9,
                "clip": {"ok": True, "mime_type": "video/mp4", "path": "C:/tmp/batch.mp4", "bytes": 8192},
            })
        else:
            self._send_json(404, {"ok": False})


class TestHubChildSessionRoute(unittest.TestCase):
    def setUp(self):
        self.state = {"windows": [], "launches": [], "inputs": [], "closes": [], "frame_idx": 0}
        self.rt_state = {"clips": [], "waits": [], "batches": []}
        _MockChildWorker.state = self.state
        _MockRealtimeServer.state = self.rt_state
        self.srv = socketserver.TCPServer(("127.0.0.1", 0), _MockChildWorker)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

        self.rt_srv = socketserver.TCPServer(("127.0.0.1", 0), _MockRealtimeServer)
        self.rt_port = self.rt_srv.server_address[1]
        self.rt_thread = threading.Thread(target=self.rt_srv.serve_forever, daemon=True)
        self.rt_thread.start()

        self.prev_env = os.environ.get("FF_CHILD_SESSION_WORKER_URL")
        self.prev_rt_env = os.environ.get("FF_REALTIME_URL")
        os.environ["FF_CHILD_SESSION_WORKER_URL"] = f"http://127.0.0.1:{self.port}"
        os.environ["FF_REALTIME_URL"] = f"http://127.0.0.1:{self.rt_port}"
        self.tmp = tempfile.TemporaryDirectory()
        self.hub = ff_hub.Hub(Path(self.tmp.name))

    def tearDown(self):
        try:
            self.hub.shutdown()
        finally:
            self.hub.store.close()
        self.srv.shutdown()
        self.srv.server_close()
        self.rt_srv.shutdown()
        self.rt_srv.server_close()
        if self.prev_env is None:
            os.environ.pop("FF_CHILD_SESSION_WORKER_URL", None)
        else:
            os.environ["FF_CHILD_SESSION_WORKER_URL"] = self.prev_env
        if self.prev_rt_env is None:
            os.environ.pop("FF_REALTIME_URL", None)
        else:
            os.environ["FF_REALTIME_URL"] = self.prev_rt_env
        self.tmp.cleanup()

    def _open_session(self):
        res = self.hub.dispatch({"op": "session_open", "args": {"agent_id": "test-agent", "task_id": "t-cs"}})
        return res["session_id"], res["session_secret"]

    def test_uwp_child_session_lifecycle(self):
        sid, sec = self._open_session()
        st = self.hub.status()
        self.assertTrue(st["child_session"]["available"])
        self.assertEqual(st["child_session"]["session_id"], 2)
        self.assertTrue(st["child_session"]["elevated"])
        self.assertTrue(st["realtime_stream"]["available"])
        self.assertEqual(st["realtime_stream"]["active_fps"], 25.0)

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

    def test_realtime_diff_clip_batch_and_wait_change(self):
        sid, sec = self._open_session()
        opened = self.hub.dispatch({
            "op": "app_open",
            "request_key": "rk-open-rt",
            "session_id": sid,
            "session_secret": sec,
            "args": {"app": "Microsoft.WindowsCalculator_8wekyb3d8bbwe!App"},
        })
        app_id = opened["app_id"]

        diff = self.hub.dispatch({
            "op": "app_capture",
            "session_id": sid,
            "session_secret": sec,
            "args": {"app_id": app_id, "mode": "diff"},
        })
        self.assertEqual(diff["capture_mode"], "diff")
        self.assertTrue(diff["is_crop"])
        self.assertEqual(diff["frame_id"], 7)

        clip = self.hub.dispatch({
            "op": "app_capture",
            "session_id": sid,
            "session_secret": sec,
            "args": {"app_id": app_id, "mode": "clip", "seconds": 2.5, "fps": 12},
        })
        self.assertEqual(clip["capture_mode"], "clip")
        self.assertEqual(clip["mime_type"], "video/mp4")
        self.assertEqual(self.rt_state["clips"][0]["fps"], 12)

        batch = self.hub.dispatch({
            "op": "app_input",
            "request_key": "rk-batch-1",
            "session_id": sid,
            "session_secret": sec,
            "args": {
                "app_id": app_id,
                "actions": [{"action": "type", "text": "99+1="}],
                "record_clip": True,
            },
        })
        self.assertTrue(batch["ok"])
        self.assertEqual(batch["clip"]["mime_type"], "video/mp4")
        self.assertEqual(len(self.rt_state["batches"]), 1)

        rt_watch = self.hub.dispatch({
            "op": "app_watch",
            "session_id": sid,
            "session_secret": sec,
            "args": {"app_id": app_id, "after_frame_id": 7, "timeout_ms": 1000},
        })
        self.assertEqual(rt_watch["watch_mode"], "realtime")
        self.assertTrue(rt_watch["changed"])
        self.assertEqual(rt_watch["frame_id"], 8)


if __name__ == "__main__":
    unittest.main()
