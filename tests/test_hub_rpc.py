"""Verify the feature boundary, protected gateway session vault, zero-leak scrubbing, and error propagation."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

RUNTIME = Path(__file__).resolve().parents[1] / "runtime" / "bridge-v3"
sys.path.insert(0, str(RUNTIME))
from ff_hub import Hub
from ff_hub_rpc import HubGateway, HubGatewayError
from ff_hub_store import HubError


def _hub_client_factory(hub: Hub):
    class DirectHubClient:
        def __init__(self, _state):
            pass

        def raw(self, request):
            try:
                return {"ok": True, "result": hub.dispatch(request)}
            except HubError as exc:
                return {"ok": False, "error_code": exc.code, "message": exc.message, "details": exc.details}

    return DirectHubClient


class TestHubGateway(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.started, self.requests = [], []
        self.reply = {"ok": True, "result": {"state": "completed"}}
        outer = self

        class Client:
            def __init__(self, state):
                self.state = state

            def raw(self, request):
                outer.requests.append(request)
                return outer.reply

        self.gateway = HubGateway(Path(self.temp.name), client_factory=Client, starter=self.started.append)

    def enable(self, content=None):
        self.gateway.config_path.parent.mkdir(parents=True, exist_ok=True)
        self.gateway.config_path.write_text(
            json.dumps({"version": 1, "enabled": True} if content is None else content),
            encoding="utf-8",
        )

    def test_default_discovery_and_disabled_calls_have_no_effects(self):
        info = self.gateway.discovery()
        self.assertFalse(info["enabled"])
        self.assertEqual(info["session_auth"], "gateway_managed")
        self.assertNotIn("session_secret", json.dumps(info))
        self.assertNotIn("resume_token", json.dumps(info))
        self.assertFalse(self.gateway.config_path.exists())
        with self.assertRaises(HubGatewayError) as ctx:
            self.gateway.call({"op": "capabilities"})
        self.assertEqual(ctx.exception.code, "HUB_FEATURE_DISABLED")
        self.assertEqual(self.started, [])
        self.assertEqual(self.requests, [])

    def test_malformed_config_fails_closed(self):
        for config in ({"version": True, "enabled": True}, {"version": 1, "enabled": "true"}, []):
            self.enable(config)
            self.assertEqual(self.gateway.discovery()["status"], "invalid_config")
            self.assertFalse(self.gateway.discovery()["enabled"])
        self.gateway.config_path.write_text("{", encoding="utf-8")
        self.assertEqual(self.gateway.discovery()["status"], "invalid_config")
        self.assertEqual(self.started, [])

    def test_forwards_exact_session_and_stable_request_key_without_replay(self):
        self.enable()
        request = {
            "op": "browser", "args": {"command": "act"}, "session_id": "session-a",
            "session_secret": "test-secret-value-123", "request_key": "fixed-key",
        }
        self.assertEqual(self.gateway.call(request), {"state": "completed"})
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(len(self.started), 1)
        self.assertIsNot(self.requests[0], request)
        from ff_hub_client_identity import PROOF_FIELD, PRINCIPAL, KEY_FILENAME, verify_gateway_request
        signed = self.requests[0]
        self.assertEqual({k: v for k, v in signed.items() if k != PROOF_FIELD}, request)
        self.assertEqual(verify_gateway_request(signed, self.gateway.state_dir), PRINCIPAL)
        self.assertTrue((self.gateway.state_dir / KEY_FILENAME).is_file())

    def test_rejects_endpoint_injection_and_malformed_requests_before_start(self):
        self.enable()
        for request in ({"op": "capabilities", "state_dir": "foreign"}, {"op": "x", "args": []}, {"op": ""}, []):
            with self.assertRaises(HubGatewayError) as ctx:
                self.gateway.call(request)
            self.assertEqual(ctx.exception.code, "HUB_REQUEST_INVALID")
        self.assertEqual(self.started, [])

    def test_local_only_ops_including_hub_shutdown_idle_are_blocked(self):
        self.enable()
        for op in ("hub_shutdown_idle", "hub_cdp_handover_export", "hub_standby_activate"):
            with self.assertRaises(HubGatewayError) as ctx:
                self.gateway.call({"op": op, "args": {}})
            self.assertEqual(ctx.exception.code, "HUB_OP_LOCAL_ONLY")
            self.assertIn(op, ctx.exception.message)
        self.assertEqual(self.started, [])

    def test_unknown_outcome_and_error_message_and_code_key_collision_safe(self):
        self.enable()
        self.reply = {
            "ok": False,
            "error_code": "REQUEST_OUTCOME_UNKNOWN",
            "message": "check request_status; leaked-secret-xyz should be scrubbed",
            "details": {
                "retry_safe": False,
                "execution_started": True,
                "code": "INNER_CODE_DOES_NOT_CRASH",
                "session_secret": "leaked-secret-xyz",
                "resume_token": "leaked-resume-xyz",
                "echo": "contains leaked-secret-xyz here",
            },
        }
        with self.assertRaises(HubGatewayError) as ctx:
            self.gateway.call({
                "op": "browser",
                "args": {},
                "session_id": "ses-legacy",
                "session_secret": "leaked-secret-xyz",
                "request_key": "same-key",
            })
        self.assertEqual(ctx.exception.code, "REQUEST_OUTCOME_UNKNOWN")
        self.assertEqual(ctx.exception.details["code"], "INNER_CODE_DOES_NOT_CRASH")
        self.assertFalse(ctx.exception.details["retry_safe"])
        self.assertNotIn("leaked-secret-xyz", ctx.exception.message)
        self.assertIn("<redacted>", ctx.exception.message)
        dumped = json.dumps(ctx.exception.details)
        self.assertNotIn("session_secret", dumped)
        self.assertNotIn("resume_token", dumped)
        self.assertNotIn("leaked-secret-xyz", dumped)
        self.assertEqual(len(self.requests), 1)

    def test_bad_upstream_reply_does_not_report_success(self):
        self.enable()
        for reply in ({"result": "unconfirmed"}, {"ok": True}, {"ok": True, "result": "unconfirmed"},
                      {"ok": False, "details": ["invalid"]}):
            self.reply = reply
            with self.assertRaises(HubGatewayError) as ctx:
                self.gateway.call({"op": "capabilities"})
            self.assertEqual(ctx.exception.code, "HUB_REPLY_INVALID")


class TestHubGatewayManagedSessions(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "state").mkdir(parents=True, exist_ok=True)
        (self.root / "state" / "universal-agent-runtime.json").write_text(
            json.dumps({"version": 1, "enabled": True}), encoding="utf-8"
        )
        self.hub = Hub(self.root / "state" / "hub")
        self.addCleanup(self._close_hub)
        self.gateway = HubGateway(
            self.root,
            client_factory=_hub_client_factory(self.hub),
            starter=lambda _s: None,
        )

    def _close_hub(self):
        self.hub.shutdown()
        self.hub.store.close()

    def test_capabilities_rewritten_with_zero_secret_or_resume_token_mentions(self):
        caps = self.gateway.call({"op": "capabilities", "args": {}})
        dumped = json.dumps(caps)
        self.assertNotIn("session_secret", dumped)
        self.assertNotIn("resume_token", dumped)
        self.assertNotIn("hub_shutdown_idle", caps["operations"])
        self.assertIn("session_resume", caps["operations"])
        self.assertEqual(caps["gateway"]["session_auth"], "gateway_managed")
        self.assertFalse(caps["gateway"]["credentials_exposed"])
        self.assertTrue(caps["gateway"]["pass_session_id_only"])

    def test_full_gateway_managed_lifecycle_resume_and_cleanup(self):
        opened = self.gateway.call({"op": "session_open", "args": {"agent_id": "gemini-chat", "task_id": "task-01"}})
        self.assertEqual(opened["session_auth"], "gateway_managed")
        self.assertNotIn("session_secret", opened)
        self.assertNotIn("resume_token", opened)
        self.assertNotIn("_verified_gateway_principal", opened)
        sid = opened["session_id"]

        # Subsequent calls work with session_id ONLY (zero session_secret)
        st = self.gateway.call({"op": "session_status", "session_id": sid, "args": {}})
        self.assertEqual(st["session_id"], sid)
        self.assertNotIn("_verified_gateway_principal", st)
        self.assertNotIn("session_secret", json.dumps(st))

        hb = self.gateway.call({"op": "session_heartbeat", "session_id": sid, "args": {}})
        self.assertTrue(hb["ok"])
        self.assertNotIn("_verified_gateway_principal", hb)

        plan = self.gateway.call({"op": "route_plan", "session_id": sid, "args": {"surface": "browser"}})
        self.assertIsInstance(plan, dict)

        claim = self.gateway.call({
            "op": "resource_claim",
            "session_id": sid,
            "request_key": "claim-key-0001",
            "args": {"kind": "custom", "key": "vault-item"},
        })
        self.assertEqual(claim["key"], "vault-item")

        # session_open MUST NOT silently resume; error must not mention resume_token or session_secret
        with self.assertRaises(HubGatewayError) as dup:
            self.gateway.call({"op": "session_open", "args": {"agent_id": "gemini-chat", "task_id": "task-01"}})
        self.assertEqual(dup.exception.code, "SESSION_ACTIVE_ELSEWHERE")
        self.assertNotIn("resume_token", dup.exception.message)
        self.assertNotIn("session_secret", dup.exception.message)
        self.assertNotIn("resume_token", json.dumps(dup.exception.details))
        self.assertTrue(dup.exception.details.get("session_resume_required"))

        # Explicit gateway-managed session_resume rotates credentials without exposing secrets
        resumed = self.gateway.call({"op": "session_resume", "session_id": sid, "args": {}})
        self.assertEqual(resumed["session_auth"], "gateway_managed")
        self.assertTrue(resumed["resumed"])
        self.assertEqual(resumed["adopted_resources"], 1)
        self.assertNotIn("session_secret", json.dumps(resumed))
        self.assertNotIn("resume_token", json.dumps(resumed))
        new_sid = resumed["session_id"]
        self.assertNotEqual(new_sid, sid)

        # Old session_id was deleted from gateway store
        with self.assertRaises(HubGatewayError) as old_err:
            self.gateway.call({"op": "session_status", "session_id": sid, "args": {}})
        self.assertEqual(old_err.exception.code, "SESSION_NOT_FOUND")

        # New session_id owns adopted resource and closes cleanly
        listed = self.gateway.call({"op": "resource_list", "session_id": new_sid, "args": {}})
        self.assertEqual(len(listed["resources"]), 1)

        closed = self.gateway.call({
            "op": "session_close",
            "session_id": new_sid,
            "request_key": "close-key-0001",
            "args": {},
        })
        self.assertTrue(closed["closed"])
        self.assertTrue(closed["cleanup_verified"])
        self.assertEqual(closed["resources_retained"], 0)
        self.assertIsNone(self.gateway._session_store().get(new_sid))

        # Calling after close returns clean SESSION_NOT_FOUND without crashing
        with self.assertRaises(HubGatewayError) as after_close:
            self.gateway.call({"op": "session_status", "session_id": new_sid, "args": {}})
        self.assertEqual(after_close.exception.code, "SESSION_NOT_FOUND")

    def test_backward_compatibility_explicit_session_secret_and_wrong_secret_does_not_evict(self):
        opened = self.gateway.call({"op": "session_open", "args": {"agent_id": "legacy-agent", "task_id": "legacy-task"}})
        sid = opened["session_id"]
        stored = self.gateway._session_store().get(sid)
        self.assertIsNotNone(stored)

        # Legacy caller passing correct explicit session_secret works
        ok_reply = self.gateway.call({
            "op": "session_status",
            "session_id": sid,
            "session_secret": stored["session_secret"],
            "args": {},
        })
        self.assertEqual(ok_reply["session_id"], sid)
        self.assertNotIn(stored["session_secret"], json.dumps(ok_reply))

        # Legacy caller passing wrong session_secret gets SESSION_INVALID AND does NOT evict valid stored credential
        with self.assertRaises(HubGatewayError) as bad:
            self.gateway.call({
                "op": "session_status",
                "session_id": sid,
                "session_secret": "wrong-legacy-secret-999",
                "args": {},
            })
        self.assertEqual(bad.exception.code, "SESSION_INVALID")
        self.assertNotIn("wrong-legacy-secret-999", bad.exception.message)
        self.assertIsNotNone(self.gateway._session_store().get(sid))

        # Gateway-managed call still succeeds afterward
        still_ok = self.gateway.call({"op": "session_status", "session_id": sid, "args": {}})
        self.assertEqual(still_ok["session_id"], sid)

    def test_cross_process_persistence_two_separate_python_processes(self):
        # Process A opens a session and persists credentials to state_dir on disk
        opened = self.gateway.call({"op": "session_open", "args": {"agent_id": "proc-a", "task_id": "shared-disk"}})
        sid = opened["session_id"]

        # Process B (separate OS process, simulating port 39076 / standby handover) reads the stored credential
        script = (
            "import json, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {str(RUNTIME)!r})\n"
            "from ff_hub_rpc import HubGateway\n"
            "observed = []\n"
            "class Client:\n"
            "  def __init__(self, _s): pass\n"
            "  def raw(self, req):\n"
            "    observed.append(req)\n"
            "    return {'ok': True, 'result': {'session_id': req['session_id'], 'seen_secret': bool(req.get('session_secret'))}}\n"
            f"gw = HubGateway(Path({str(self.root)!r}), client_factory=Client, starter=lambda _s: None)\n"
            f"res = gw.call({{'op': 'session_status', 'session_id': {sid!r}, 'args': {{}}}})\n"
            "print(json.dumps({'res': res, 'injected': bool(observed[0].get('session_secret'))}))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True, text=True, encoding="utf-8", timeout=20, check=True,
        )
        data = json.loads(completed.stdout.strip())
        self.assertTrue(data["injected"])
        self.assertTrue(data["res"]["seen_secret"])
        self.assertNotIn("session_secret", json.dumps(data["res"]))

    def test_concurrent_multi_thread_sessions_no_corruption_or_lock_errors(self):
        def worker(idx: int) -> bool:
            s = self.gateway.call({
                "op": "session_open",
                "args": {"agent_id": f"worker-{idx}", "task_id": f"task-{idx}"},
            })
            self.assertNotIn("session_secret", s)
            sid = s["session_id"]
            st = self.gateway.call({"op": "session_status", "session_id": sid, "args": {}})
            self.assertEqual(st["session_id"], sid)
            cl = self.gateway.call({
                "op": "session_close",
                "session_id": sid,
                "request_key": f"close-concurrent-{idx:02d}",
                "args": {},
            })
            return bool(cl["closed"] and cl["cleanup_verified"] and cl["resources_retained"] == 0)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(12)))
        self.assertTrue(all(results))
        remaining = list((self.root / "state" / "hub" / "gateway-sessions").glob("*.json"))
        self.assertEqual(remaining, [])

    @unittest.skipUnless(os.name == "nt", "Windows DACL verification")
    def test_session_store_dir_and_files_have_protected_windows_acl(self):
        opened = self.gateway.call({"op": "session_open", "args": {"agent_id": "acl-agent", "task_id": "acl-task"}})
        sid = opened["session_id"]
        store_dir = self.root / "state" / "hub" / "gateway-sessions"
        lock_file = store_dir / "store.lock"
        files = list(store_dir.glob("*.json"))
        self.assertEqual(len(files), 1)
        self.assertTrue(lock_file.is_file())
        clean_env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
        for target in (store_dir, lock_file, files[0]):
            escaped = str(target).replace("'", "''")
            ps = (
                "$ErrorActionPreference='Stop';"
                f"$a=Get-Acl -LiteralPath '{escaped}';"
                "$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value;"
                "$d=@{Protected=[bool]$a.AreAccessRulesProtected;CurrentUserSid=$me;"
                "Entries=@($a.Access|ForEach-Object {"
                "@{Sid=$_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value;"
                "Inherited=[bool]$_.IsInherited;Rights=$_.FileSystemRights.ToString();Type=$_.AccessControlType.ToString()}})};"
                "$d|ConvertTo-Json -Compress -Depth 5"
            )
            proc = subprocess.run(
                ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, env=clean_env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            acl = json.loads(proc.stdout)
            self.assertIs(acl["Protected"], True, (target, acl))
            expected_sids = {"S-1-5-18", "S-1-5-32-544", acl["CurrentUserSid"]}
            self.assertEqual({e["Sid"] for e in acl["Entries"]}, expected_sids, (target, acl))
            self.assertTrue(all(e["Inherited"] is False for e in acl["Entries"]), (target, acl))
            self.assertTrue(all("FullControl" in e["Rights"] for e in acl["Entries"]), (target, acl))
            self.assertTrue(all(e["Type"] == "Allow" for e in acl["Entries"]), (target, acl))
        self.gateway.call({"op": "session_close", "session_id": sid, "request_key": "close-acl-0001", "args": {}})


if __name__ == "__main__":
    unittest.main()
