"""Regression tests for Hub SQLite surrogate sanitization and hidden-Chrome orphan target eviction."""
from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "runtime" / "bridge-v3"
if str(RUNTIME) not in sys.path:
    sys.path.insert(0, str(RUNTIME))

import cua_owner_chrome_secondary as owner_sec
import ff_hub
import ff_hub_store
from ff_hub_store import HubError, HubStore


class TestHubStoreSurrogateSanitization(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.now = [1000.0]
        self.store = HubStore(Path(self._tmp.name) / "hub.db", clock=lambda: self.now[0])
        self.addCleanup(self.store.close)
        self.session = self.store.open_session("agent-sur", "task-sur")

    def test_journal_execute_sanitizes_nested_surrogates_and_round_trips(self) -> None:
        nested_payload = {
            "expression": "ok-\ud800-expr",
            "items": ["\udc00", ("\ud83d\ude00", "valid-\U0001f600-\u043f\u0440\u0438\u0432\u0435\u0442")],
        }
        nested_result = {
            "value": "head-\ud800-mid-\udfff-tail",
            "key_\ud800": ["a-\udc00", {"inner": "\ud83d\ude00", "utf8": "\U0001f600 \u043f\u0440\u0438\u0432\u0435\u0442"}],
            "session_secret": "should-be-scrubbed-\ud800",
        }
        calls = [0]

        def run() -> dict:
            calls[0] += 1
            return nested_result

        first = self.store.journal_execute(self.session, "rk-surrogate-001", "owner_chrome_hidden", nested_payload, run)
        self.assertEqual(calls[0], 1)
        self.assertFalse(first["deduplicated"])

        # Deduplicated replay reads back valid UTF-8 JSON from SQLite with lone surrogates replaced by U+FFFD
        replay = self.store.journal_execute(self.session, "rk-surrogate-001", "owner_chrome_hidden", nested_payload, run)
        self.assertEqual(calls[0], 1)
        self.assertTrue(replay["deduplicated"])
        self.assertEqual(replay["value"], "head-\ufffd-mid-\ufffd-tail")
        self.assertEqual(replay["key_\ufffd"][0], "a-\ufffd")
        self.assertEqual(replay["key_\ufffd"][1]["inner"], "\ufffd\ufffd")
        self.assertEqual(replay["key_\ufffd"][1]["utf8"], "\U0001f600 \u043f\u0440\u0438\u0432\u0435\u0442")
        self.assertEqual(replay["session_secret"], "<redacted>")

        status = self.store.journal_status(self.session, "rk-surrogate-001")
        self.assertEqual(status["state"], "completed")
        self.assertEqual(status["response"]["value"], "head-\ufffd-mid-\ufffd-tail")

    def test_journal_execute_failed_error_with_surrogates_persists_cleanly(self) -> None:
        def failing() -> dict:
            raise HubError("SCRIPT_FAILED", "bad-\ud800-msg", snippet="err-\udc00-val", retry_safe=False)

        with self.assertRaises(HubError) as ctx:
            self.store.journal_execute(self.session, "rk-surrogate-fail", "owner_chrome_hidden", {"q": "\ud800"}, failing)
        self.assertEqual(ctx.exception.code, "SCRIPT_FAILED")

        status = self.store.journal_status(self.session, "rk-surrogate-fail")
        self.assertEqual(status["state"], "failed")
        self.assertEqual(status["response"]["message"], "bad-\ufffd-msg")
        self.assertEqual(status["response"]["details"]["snippet"], "err-\ufffd-val")

    def test_audit_resource_meta_permission_request_and_session_note_sanitize_surrogates(self) -> None:
        s2 = self.store.open_session("agent-note", "task-note", note="note-\ud800-ok")
        self.assertTrue(s2["session_id"].startswith("ses-"))

        with self.assertRaises(HubError) as bad_id:
            self.store.open_session("bad-\ud800-agent", "task-ok")
        self.assertEqual(bad_id.exception.code, "IDENTITY_INVALID")

        with self.assertRaises(HubError) as bad_auth:
            self.store.authenticate("ses-\ud800-bad", "secret")
        self.assertEqual(bad_auth.exception.code, "SESSION_INVALID")

        with self.assertRaises(HubError) as bad_rk:
            self.store.journal_execute(self.session, "rk-bad-\ud800-key", "op", {}, lambda: {})
        self.assertEqual(bad_rk.exception.code, "REQUEST_KEY_INVALID")

        self.store.audit("ev-\ud800", agent_id=self.session["agent_id"], task_id=self.session["task_id"],
                         session_id=self.session["session_id"], title="page-\ud800-\U0001f600", nested=["\udc00"])
        audits = self.store.read_audit(agent_id=self.session["agent_id"], task_id=self.session["task_id"], limit=5)
        last = audits[-1]
        self.assertEqual(last["event"], "ev-\ufffd")
        self.assertEqual(last["detail"]["title"], "page-\ufffd-\U0001f600")
        self.assertEqual(last["detail"]["nested"], ["\ufffd"])

        res = self.store.claim(self.session, "owner_chrome_hidden_target", "hsec-1", meta={"title": "t-\ud800"})
        self.assertEqual(res["meta"]["title"], "t-\ufffd")
        self.store.update_resource_meta(res["resource_id"], {"title": "t2-\udc00"})
        held = self.store.resources(session_id=self.session["session_id"], kind="owner_chrome_hidden_target")
        self.assertEqual(held[0]["meta"]["title"], "t2-\ufffd")

        pr = self.store.record_permission_request(self.session, "browser_script", {"host": "ex-\ud800.test"}, "why-\udc00")
        self.assertEqual(pr["state"], "pending")
        reqs = self.store.permission_requests()
        self.assertEqual(reqs[0]["target"]["host"], "ex-\ufffd.test")
        self.assertEqual(reqs[0]["reason"], "why-\ufffd")


class TestOrphanAndDeadTargetEviction(unittest.TestCase):
    def test_close_single_target_evicts_absent_target_on_cdp_rejected_and_success_false(self) -> None:
        mgr = owner_sec.OwnerChromeHiddenSecondaryManager(profile_dir_name="Default")
        rec1 = {"tab_id": "hsec-dead-1", "target_id": "TID-DEAD-1", "owner": "a\x1ft1", "created_at": 100.0}
        mgr._targets["hsec-dead-1"] = rec1

        cdp_rej = Mock()
        cdp_rej.connected.return_value = True
        cdp_rej.keepalive_status.return_value = {}

        def send_rej(method, params=None, **kw):
            if method == "Target.closeTarget":
                raise owner_sec.OwnerChromeSecondaryError("OWNER_CHROME_CDP_REJECTED", "No target with given id found")
            if method == "Target.getTargets":
                return {"targetInfos": [{"targetId": "SOME-OTHER-LIVE-TAB"}]}
            raise AssertionError(method)

        cdp_rej.send.side_effect = send_rej
        mgr._cdp = cdp_rej
        res1 = mgr.call("close_owner", {"owner": "a\x1ft1", "forget_unconfirmed": False})
        self.assertEqual(res1["closed"], 1)
        self.assertEqual(res1["unconfirmed"], [])
        self.assertEqual(res1["errors"], [])
        self.assertTrue(res1["results"][0]["already_absent"])
        self.assertEqual(mgr.status()["active_targets"], 0)

        # Target.closeTarget returns success=False, Target.getTargets confirms absent -> evicted cleanly
        rec2 = {"tab_id": "hsec-dead-2", "target_id": "TID-DEAD-2", "owner": "a\x1ft2", "created_at": 100.0}
        mgr._targets["hsec-dead-2"] = rec2
        cdp_false = Mock()
        cdp_false.connected.return_value = True
        cdp_false.send.side_effect = [
            {"success": False},
            {"targetInfos": []},
        ]
        mgr._cdp = cdp_false
        res2 = mgr._close_single_target(rec2)
        self.assertTrue(res2["target_closed_in_browser"])
        self.assertTrue(res2["already_absent"])
        self.assertNotIn("hsec-dead-2", mgr._targets)

    def test_close_single_target_retains_live_or_disconnected_target_fail_closed(self) -> None:
        mgr = owner_sec.OwnerChromeHiddenSecondaryManager(profile_dir_name="Default")

        # 1. CDP rejects closeTarget, BUT target is STILL present in Target.getTargets -> retain fail-closed!
        rec_live = {"tab_id": "hsec-live-1", "target_id": "TID-LIVE-1", "owner": "a\x1ft1", "created_at": 100.0}
        mgr._targets["hsec-live-1"] = rec_live
        cdp_live = Mock()
        cdp_live.connected.return_value = True

        def send_live(method, params=None, **kw):
            if method == "Target.closeTarget":
                raise owner_sec.OwnerChromeSecondaryError("OWNER_CHROME_CDP_REJECTED", "cannot close right now")
            if method == "Target.getTargets":
                return {"targetInfos": [{"targetId": "TID-LIVE-1"}]}
            raise AssertionError(method)

        cdp_live.send.side_effect = send_live
        mgr._cdp = cdp_live
        res_live = mgr._close_single_target(rec_live)
        self.assertFalse(res_live["target_closed_in_browser"])
        self.assertEqual(res_live["error_code"], "OWNER_CHROME_CDP_REJECTED")
        self.assertIn("hsec-live-1", mgr._targets)

        # 2. CDP disconnected -> never blindly drop target!
        cdp_disc = Mock()
        cdp_disc.connected.return_value = False
        cdp_disc.send.side_effect = owner_sec.OwnerChromeSecondaryError("OWNER_CHROME_CDP_DISCONNECTED", "socket closed")
        mgr._cdp = cdp_disc
        res_disc = mgr._close_single_target(rec_live)
        self.assertFalse(res_disc["target_closed_in_browser"])
        self.assertEqual(res_disc["error_code"], "OWNER_CHROME_CDP_DISCONNECTED")
        self.assertIn("hsec-live-1", mgr._targets)
        self.assertEqual(cdp_disc.send.call_count, 1)

    def test_close_target_and_reconcile_orphaned_targets(self) -> None:
        mgr = owner_sec.OwnerChromeHiddenSecondaryManager(profile_dir_name="Default")
        old_ts = time.time() - 300.0
        mgr._targets["hsec-active"] = {"tab_id": "hsec-active", "target_id": "TID-ACT", "owner": "active\x1ft1", "created_at": old_ts}
        mgr._targets["hsec-orphan-absent"] = {"tab_id": "hsec-orphan-absent", "target_id": "TID-ABS", "owner": "dead\x1ft2", "created_at": old_ts}
        mgr._targets["hsec-orphan-live"] = {"tab_id": "hsec-orphan-live", "target_id": "TID-LIVE-ORPH", "owner": "dead\x1ft3", "created_at": old_ts}
        mgr._targets["hsec-orphan-young"] = {"tab_id": "hsec-orphan-young", "target_id": "TID-YOUNG", "owner": "dead\x1ft4", "created_at": time.time()}

        # While disconnected: nothing dropped
        cdp_off = Mock()
        cdp_off.connected.return_value = False
        mgr._cdp = cdp_off
        rep_off = mgr.reconcile_orphaned_targets({"active\x1ft1"}, min_age_s=60.0)
        self.assertEqual(rep_off["skipped_reason"], "cdp_disconnected")
        self.assertEqual(len(mgr._targets), 4)

        # While connected: absent orphan evicted, live orphan closed & verified, active & young untouched
        live_browser_targets = {"TID-ACT", "TID-LIVE-ORPH", "TID-YOUNG"}
        cdp_on = Mock()
        cdp_on.connected.return_value = True

        def send_on(method, params=None, **kw):
            if method == "Target.getTargets":
                return {"targetInfos": [{"targetId": tid} for tid in sorted(live_browser_targets)]}
            if method == "Target.closeTarget":
                tid = params["targetId"]
                live_browser_targets.discard(tid)
                return {"success": True}
            raise AssertionError(method)

        cdp_on.send.side_effect = send_on
        mgr._cdp = cdp_on
        rep_on = mgr.reconcile_orphaned_targets({"active\x1ft1"}, min_age_s=60.0)
        self.assertEqual(rep_on["evicted_absent"], 1)
        self.assertEqual(rep_on["closed"], 1)
        self.assertEqual(rep_on["retained"], 0)
        self.assertEqual(set(mgr._targets.keys()), {"hsec-active", "hsec-orphan-young"})

        # Direct close_target works by Chrome target_id (fixes AttributeError in Hub.maintain)
        res_ct = mgr.close_target("TID-YOUNG")
        self.assertTrue(res_ct["target_closed_in_browser"])
        self.assertEqual(set(mgr._targets.keys()), {"hsec-active"})

    def test_hub_maintain_reconciles_sqlite_and_memory_orphans_and_preserves_live_safety(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td)
            now = [1_700_000_000.0]
            store = HubStore(state_dir / "hub.db", clock=lambda: now[0])
            hub = ff_hub.Hub(state_dir, store=store)
            try:
                mgr = hub.owner_chrome_secondary
                self.assertTrue(callable(getattr(mgr, "close_target", None)))
                self.assertTrue(callable(getattr(mgr, "reconcile_orphaned_targets", None)))

                # Open 2 sessions: s_active stays active, s_dead expires with retained hidden target
                s_active = hub.store.open_session("agent-active", "task-active")
                s_dead = hub.store.open_session("agent-dead", "task-dead")

                hub.store.claim(
                    s_active, "owner_chrome_hidden_target", "hsec-act-1",
                    meta={"target_id": "TID-ACT-1", "url": "https://127.0.0.1/a"},
                )
                hub.store.claim(
                    s_dead, "owner_chrome_hidden_target", "hsec-dead-sql",
                    meta={"target_id": "TID-DEAD-SQL", "url": "https://127.0.0.1/b"},
                )

                old_wall = time.time() - 300.0
                mgr._targets["hsec-act-1"] = {
                    "tab_id": "hsec-act-1", "target_id": "TID-ACT-1",
                    "owner": hub._owner(s_active), "created_at": old_wall,
                }
                mgr._targets["hsec-dead-sql"] = {
                    "tab_id": "hsec-dead-sql", "target_id": "TID-DEAD-SQL",
                    "owner": hub._owner(s_dead), "created_at": old_wall,
                }
                # Memory-only phantom target whose SQLite row was already released earlier (exact prod failure mode)
                mgr._targets["hsec-mem-phantom"] = {
                    "tab_id": "hsec-mem-phantom", "target_id": "TID-PHANTOM",
                    "owner": "ghost-agent\x1fghost-task", "created_at": old_wall,
                }

                # Close s_dead in store retaining resources (simulating failed close during transient disconnect)
                hub.store.close_session(s_dead["session_id"], state="expired", retain_kinds=ff_hub_store.RESOURCE_KINDS)
                now[0] += 120.0

                # 1. While CDP is disconnected: maintain() fails closed (drops neither SQLite nor _targets)
                cdp_disc = Mock()
                cdp_disc.connected.return_value = False
                cdp_disc.keepalive_status.return_value = {}
                cdp_disc.send.side_effect = owner_sec.OwnerChromeSecondaryError("OWNER_CHROME_CDP_DISCONNECTED", "down")
                mgr._cdp = cdp_disc
                rep1 = hub.maintain()
                self.assertNotIn("orphaned_hidden_targets_released", rep1)
                self.assertEqual(len(hub.store.resources(kind="owner_chrome_hidden_target")), 2)
                self.assertEqual(mgr.status()["active_targets"], 3)

                # 2. CDP reconnects: TID-ACT-1 and TID-DEAD-SQL are in Chrome, TID-PHANTOM is already absent
                live_ids = {"TID-ACT-1", "TID-DEAD-SQL"}
                cdp_live = Mock()
                cdp_live.connected.return_value = True
                cdp_live.keepalive_status.return_value = {}

                def send_live(method, params=None, **kw):
                    if method == "Target.getTargets":
                        return {"targetInfos": [{"targetId": tid} for tid in sorted(live_ids)]}
                    if method == "Target.closeTarget":
                        tid = params["targetId"]
                        if tid in live_ids:
                            live_ids.discard(tid)
                            return {"success": True}
                        raise owner_sec.OwnerChromeSecondaryError("OWNER_CHROME_CDP_REJECTED", "No target with given id found")
                    raise AssertionError(method)

                cdp_live.send.side_effect = send_live
                mgr._cdp = cdp_live

                rep2 = hub.maintain()
                self.assertEqual(rep2.get("orphaned_hidden_targets_released"), 1)
                self.assertEqual(rep2.get("orphaned_hidden_targets_memory_reconciled"), 1)
                # Active target untouched in BOTH SQLite and _targets; both dead targets gone!
                remaining_res = hub.store.resources(kind="owner_chrome_hidden_target")
                self.assertEqual([r["key"] for r in remaining_res], ["hsec-act-1"])
                self.assertEqual(list(mgr._targets.keys()), ["hsec-act-1"])
                self.assertEqual(mgr.status()["active_targets"], 1)
            finally:
                hub.store.close()


if __name__ == "__main__":
    unittest.main()
