"""Unit tests for ff_sdk v4.2.0 modules: Warm REPL, FTS5 Index, ARIA Distiller, Job Sandbox, Git, Events."""
from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from ff_sdk import FFBridgeError, __version__, distill_observe_payload
from ff_sdk.events import EventsClient
from ff_sdk.git import GitClient
from ff_sdk.index import CodeIndexClient
from ff_sdk.repl import ReplClient
from ff_sdk.repl_daemon import WarmReplEngine, create_server
from ff_sdk.shell import ShellClient


class TestFFSDKv42(unittest.TestCase):
    def test_01_warm_repl_daemon_and_client(self) -> None:
        token = "test-repl-bearer-token-1234567890"
        engine = WarmReplEngine(preload_ff=False)
        httpd = create_server("127.0.0.1", 0, token=token, engine=engine)
        port = httpd.server_address[1]
        th = threading.Thread(target=httpd.serve_forever, daemon=True)
        th.start()
        try:
            client = ReplClient(port=port, token=token)
            self.assertTrue(client.is_running())
            st = client.status()
            self.assertEqual(st["service"], "ff-warm-repl")

            # State persists across calls in same session
            r1 = client.eval("x = 21 * 2\nprint(x)", session_id="s1", auto_start=False)
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["stdout"].strip(), "42")

            r2 = client.eval("print(x + 8)", session_id="s1", auto_start=False)
            self.assertTrue(r2["ok"])
            self.assertEqual(r2["stdout"].strip(), "50")

            # Isolated session does not see `x`
            r3 = client.eval("print(x)", session_id="s2", auto_start=False)
            self.assertFalse(r3["ok"])
            self.assertIn("NameError", r3["stderr"])

            # Reset clears state
            client.reset("s1")
            r4 = client.eval("print('x' in globals())", session_id="s1", auto_start=False)
            self.assertEqual(r4["stdout"].strip(), "False")

            # Unauthorized fails with 401
            bad = ReplClient(port=port, token="wrong-token")
            with self.assertRaises(FFBridgeError) as ctx:
                bad.status()
            self.assertEqual(ctx.exception.status, 401)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_02_code_index_fts5_incremental_and_search(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "repo"
            src.mkdir()
            (src / "alpha.py").write_text("def compute_magic_flux():\n    return 9001\n", encoding="utf-8")
            (src / "beta.md").write_text("# Notes\nUse FreeHand thin kernel for low latency.\n", encoding="utf-8")
            db = Path(td) / "idx.sqlite3"

            idx = CodeIndexClient(db_path=db)
            b1 = idx.build([src])
            self.assertTrue(b1["ok"])
            self.assertEqual(b1["indexed"], 2)
            self.assertEqual(b1["total_files"], 2)

            # Second build skips unchanged files
            b2 = idx.build([src])
            self.assertEqual(b2["indexed"], 0)
            self.assertEqual(b2["skipped_unchanged"], 2)

            hits = idx.search("compute_magic_flux")
            self.assertEqual(len(hits), 1)
            self.assertTrue(hits[0]["path"].endswith("alpha.py"))

            st = idx.stats()
            self.assertTrue(st["built"])
            self.assertEqual(st["total_files"], 2)

    def test_03_aria_distill_compression(self) -> None:
        raw = {
            "url": "https://example.com/app",
            "title": "Dashboard",
            "generation": 7,
            "elements": [
                {"role": "button", "name": "Submit Order", "ref": "e1", "extra": "noise" * 50},
                {"role": "textbox", "name": "Search query", "ref": "e2", "extra": "noise" * 50},
            ],
            "text": "Hello world " * 400,
        }
        distilled = distill_observe_payload(raw, max_items=10, max_text_chars=200)
        self.assertEqual(distilled["shown_elements"], 2)
        self.assertIn('[1] button "Submit Order" (e1)', distilled["aria_map"])
        self.assertIn('[2] textbox "Search query" (e2)', distilled["aria_map"])
        self.assertTrue(distilled["text_excerpt"].endswith("...[truncated]"))

    def test_04_shell_run_sandboxed(self) -> None:
        sh = ShellClient(default_timeout=10.0)
        res = sh.run_sandboxed([sys.executable, "-c", "print('sandboxed_ok')"], max_memory_mb=256)
        self.assertTrue(res.ok)
        self.assertEqual(res.stdout.strip(), "sandboxed_ok")

    def test_05_git_and_events_smoke(self) -> None:
        self.assertEqual(__version__, "4.2.0")
        gc = GitClient()
        self.assertEqual(gc.repos("/nonexistent/dir"), [])

        class _StubSDK:
            class tg:
                @staticmethod
                def events(after_seq=0, limit=30, timeout=0.0):
                    return {"last_seq": 5, "events": [{"seq": 5, "text": "ping"}]}
            class core:
                @staticmethod
                def ping():
                    return {"ok": True}
            class repl:
                @staticmethod
                def is_running():
                    return True
            class drive:
                @staticmethod
                def disk_free_gb():
                    return 12.5

        ev = EventsClient(_StubSDK()).poll(after_tg_seq=4)
        self.assertTrue(ev["tg"]["ok"])
        self.assertEqual(ev["tg"]["count"], 1)
        self.assertTrue(ev["health"]["bridge_ok"])
        self.assertTrue(ev["health"]["repl_running"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
