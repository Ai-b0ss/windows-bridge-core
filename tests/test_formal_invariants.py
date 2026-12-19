"""Cross-platform formal invariant & hardening regression tests."""
from __future__ import annotations

import http.client
import importlib.util
import json
import os
import random
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNTIME_DIR = REPO_ROOT / "runtime" / "bridge-v3"
for p in (str(REPO_ROOT), str(RUNTIME_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from ff_sdk.files import FilesClient
from ff_sdk.index import CodeIndexClient
from ff_sdk.repl_daemon import MAX_BODY_BYTES, WarmReplEngine, create_server


class TestFormalSpecArtifacts(unittest.TestCase):
    def test_schemas_and_tla_specs_present_and_valid(self) -> None:
        spec_root = REPO_ROOT / "formal-spec"
        schemas = sorted((spec_root / "schemas").glob("*.schema.json"))
        self.assertEqual(len(schemas), 5)
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            Draft202012Validator = None

        for sp in schemas:
            data = json.loads(sp.read_text(encoding="utf-8-sig"))
            self.assertEqual(data.get("$schema"), "https://json-schema.org/draft/2020-12/schema")
            if Draft202012Validator is not None:
                Draft202012Validator.check_schema(data)

        tla_files = sorted((spec_root / "tla").glob("*.tla"))
        cfg_files = sorted((spec_root / "tla").glob("*.cfg"))
        self.assertEqual(len(tla_files), 3)
        self.assertEqual(len(cfg_files), 3)

        vectors = json.loads((spec_root / "contracts" / "secret_scrub_vectors.json").read_text(encoding="utf-8-sig"))
        self.assertGreaterEqual(len(vectors), 32)


class TestIndexInvariants(unittest.TestCase):
    def test_no_premature_fts5_deletion_on_max_files_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            for i in range(10):
                (root / f"f{i:02d}.py").write_text(f"token_{i} = {i}\n", encoding="utf-8")
            idx = CodeIndexClient(db_path=Path(td) / "code_index.sqlite3")
            full = idx.build([root], max_files=100)
            self.assertEqual(full["total_files"], 10)
            self.assertFalse(full.get("truncated", False))

            trunc = idx.build([root], max_files=3)
            self.assertTrue(trunc.get("truncated", False))
            self.assertEqual(trunc["pruned"], 0)
            self.assertEqual(trunc["total_files"], 10)
            self.assertTrue(idx.search("token_9", limit=5))

    def test_root_case_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "RepoCase"
            root.mkdir()
            (root / "keep.py").write_text("alpha = 1\n", encoding="utf-8")
            f_del = root / "del.py"
            f_del.write_text("beta = 2\n", encoding="utf-8")

            idx = CodeIndexClient(db_path=Path(td) / "code_index.sqlite3")
            idx.build([str(root).upper() if os.name == "nt" else str(root)], max_files=50)
            self.assertEqual(idx.stats()["total_files"], 2)

            f_del.unlink()
            res = idx.build([str(root).lower() if os.name == "nt" else str(root)], max_files=50)
            self.assertEqual(res["pruned"], 1)
            self.assertEqual(res["total_files"], 1)


class TestReplDaemonInvariants(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = WarmReplEngine(preload_ff=False)
        self.token = "test-token-1234567890123456"
        self.httpd = create_server("127.0.0.1", 0, token=self.token, engine=self.engine)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def _req(self, method: str, path: str, headers: dict[str, str] | None = None):
        hdrs = {"Authorization": f"Bearer {self.token}"}
        if headers:
            hdrs.update(headers)
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request(method, path, body=b"", headers=hdrs)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read().decode("utf-8"))
        finally:
            conn.close()

    def test_health_decoupled_from_eval_lock(self) -> None:
        started = threading.Event()
        release = threading.Event()
        self.engine._sessions["slow"] = {"started": started, "release": release}
        self.engine._session_meta["slow"] = {"created_at": time.time(), "last_used": time.time(), "evals": 0}
        t = threading.Thread(
            target=lambda: self.engine.eval_code("started.set(); release.wait(5)", session_id="slow"),
            daemon=True,
        )
        t.start()
        self.assertTrue(started.wait(2))
        try:
            t0 = time.perf_counter()
            status, payload = self._req("GET", "/health")
            self.assertEqual(status, 200)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload.get("eval_in_flight", False))
            self.assertLess((time.perf_counter() - t0) * 1000.0, 500.0)
        finally:
            release.set()
            t.join(timeout=3)

    def test_content_length_validation_and_cap(self) -> None:
        for bad_len in ("abc", "-5"):
            status, data = self._req("POST", "/eval", headers={"Content-Length": bad_len})
            self.assertEqual(status, 400)
            self.assertEqual(data.get("error"), "INVALID_CONTENT_LENGTH")

        status, data = self._req("POST", "/eval", headers={"Content-Length": str(MAX_BODY_BYTES + 1)})
        self.assertEqual(status, 413)
        self.assertEqual(data.get("error"), "PAYLOAD_TOO_LARGE")


class TestFilesBomInvariant(unittest.TestCase):
    def test_patch_preserves_bom_roundtrip(self) -> None:
        rng = random.Random(42)
        fc = FilesClient()
        for has_bom in (True, False):
            for _ in range(5):
                marker = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=8))
                repl = "".join(rng.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=8))
                with tempfile.TemporaryDirectory() as td:
                    p = Path(td) / "sample.txt"
                    text = f"head\n{marker}\ntail\n"
                    p.write_bytes((b"\xef\xbb\xbf" if has_bom else b"") + text.encode("utf-8"))
                    fc.patch(p, marker, repl)
                    after = p.read_bytes()
                    self.assertEqual(after.startswith(b"\xef\xbb\xbf"), has_bom)
                    self.assertEqual(after.decode("utf-8-sig" if has_bom else "utf-8"), text.replace(marker, repl, 1))


class TestRuntimeHardeningInvariants(unittest.TestCase):
    def test_ff_mcp_profiles_discovers_all_repo_ff_sdk_modules(self) -> None:
        import ff_mcp_profiles
        info = ff_mcp_profiles.detect_ff_sdk()
        mods = set(info["modules"])
        expected = {"chrome", "core", "drive", "events", "files", "git", "gui", "hub", "index", "repl", "shell", "tg"}
        self.assertTrue(expected.issubset(mods), f"Missing modules: {sorted(expected - mods)}")
        self.assertNotIn("repl_daemon", mods)

    def test_hub_store_maintain_expires_stale_permission_requests(self) -> None:
        import ff_hub_store
        now_box = [1_700_000_000.0]
        with tempfile.TemporaryDirectory() as td:
            store = ff_hub_store.HubStore(Path(td) / "hub.db", clock=lambda: now_box[0])
            try:
                store.record_permission_request(
                    {"agent_id": "a1", "task_id": "t1"}, "owner_chrome_hidden_secondary",
                    {"host": "example.com"}, "test",
                )
                self.assertEqual(len(store.permission_requests("pending")), 1)
                now_box[0] += 90_000.0  # > 24h
                rep = store.maintain()
                self.assertEqual(rep.get("permission_requests_expired"), 1)
                self.assertEqual(len(store.permission_requests("pending")), 0)
            finally:
                store.close()

    def test_file_lease_store_reclaims_stale_guard_safely(self) -> None:
        import cua_input_arbiter
        with tempfile.TemporaryDirectory() as td:
            store = cua_input_arbiter.FileLeaseStore(Path(td) / "lease.json", guard_ttl_ms=50)
            store.guard_path.write_text(json.dumps({"token": "old-tok", "expires_ns": 1}), encoding="utf-8")
            tok = store._enter_guard()
            self.assertTrue(tok)
            store._leave_guard(tok)
            self.assertFalse(store.guard_path.exists())


if __name__ == "__main__":
    unittest.main()
