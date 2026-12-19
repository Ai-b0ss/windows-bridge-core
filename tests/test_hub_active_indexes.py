"""Regression coverage for upgrading a store containing historical sessions."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime" / "bridge-v3"))
from ff_hub_store import HubStore


class ActiveIndexes(unittest.TestCase):
    def test_upgrade_and_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "hub.db"
            store = HubStore(path)
            try:
                store._db.execute("DROP INDEX sessions_active_created")
                store._db.execute("DROP INDEX resources_held_kind_created")
                session = store.open_session("test", "task")
                store.claim(session, "browser_tab", "tab")
            finally:
                store.close()
            for active in (True, False):
                store = HubStore(path)
                try:
                    self.assertEqual(len(store.sessions()), int(active))
                    self.assertEqual(len(store.resources(kind="browser_tab")), int(active))
                    for query, index in (
                        ("sessions WHERE state='active'", "sessions_active_created"),
                        ("resources WHERE state='held' AND kind='browser_tab'", "resources_held_kind_created"),
                    ):
                        plan = store._db.execute("EXPLAIN QUERY PLAN SELECT * FROM " + query + " ORDER BY created_at")
                        self.assertIn(index, " ".join(row[3] for row in plan))
                    if active:
                        store.close_session(session["session_id"])
                    self.assertEqual(store._db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                finally:
                    store.close()
