"""Security, DLP scrubbing, redaction, journal, config guard, and Hub safety regression tests."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

RUNTIME = Path(__file__).resolve().parents[1] / "runtime" / "bridge-v3"
sys.path.insert(0, str(RUNTIME))


class TestTrackAAndTrackBHardening(unittest.TestCase):
    def test_security_scrub_text_catches_underscored_secrets_and_preserves_booleans(self):
        from ff_win_v3_security import scrub_text
        raw = (
            'session_secret="sec_abc123456" resume_token=res_xyz98765 '
            'access_token: tok_12345678 client_secret=cls_99999 '
            'resume_token_required: true has_secret=false '
            'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig'
        )
        cleaned = scrub_text(raw, bridge_secret="bridge-super-secret-value")
        self.assertNotIn("sec_abc123456", cleaned)
        self.assertNotIn("res_xyz98765", cleaned)
        self.assertNotIn("tok_12345678", cleaned)
        self.assertNotIn("cls_99999", cleaned)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", cleaned)
        self.assertIn("resume_token_required: true", cleaned)
        self.assertIn("has_secret=false", cleaned)
        self.assertNotIn("bridge-super-secret-value", scrub_text("prefix bridge-super-secret-value suffix", "bridge-super-secret-value"))

    def test_evidence_redact_preserves_boolean_and_numeric_flags_and_scrubs_secrets(self):
        from ff_win_evidence import redact
        payload = {
            "resume_token_required": True,
            "secret_count": 0,
            "session_secret": "real-secret-value-123",
            "nested": {
                "hmac": "deadbeef123456",
                "note": "session_secret=embedded_secret_999",
            },
        }
        cleaned = redact(payload, bridge_secret="live-bridge-secret-xyz")
        self.assertIs(cleaned["resume_token_required"], True)
        self.assertEqual(cleaned["secret_count"], 0)
        self.assertEqual(cleaned["session_secret"], "<redacted>")
        self.assertEqual(cleaned["nested"]["hmac"], "<redacted>")
        self.assertNotIn("embedded_secret_999", cleaned["nested"]["note"])

    def test_request_journal_does_not_permanently_cache_retry_safe_failures(self):
        from ff_win_request_journal import RequestJournal
        with tempfile.TemporaryDirectory() as td:
            journal = RequestJournal(Path(td))
            calls = []

            def flaky():
                calls.append(1)
                if len(calls) == 1:
                    return {
                        "ok": False,
                        "error_code": "OWNER_ACTIVE",
                        "details": {"retry_safe": True, "attempted": False},
                    }
                return {"ok": True, "result": {"done": True}}

            first = journal.execute("retry-key-01", {"op": "write_file"}, flaky)
            self.assertEqual(first["state"], "failed")
            self.assertTrue(first["retry_safe"])
            self.assertEqual(journal.status("retry-key-01")["state"], "not_found")

            second = journal.execute("retry-key-01", {"op": "write_file"}, flaky)
            self.assertEqual(second["state"], "completed")
            self.assertFalse(second["cached"])
            self.assertEqual(len(calls), 2)

    def test_chat_permission_rejects_refusal_quotes_and_accepts_affirmatives(self):
        from cua_chat_permission import ChatPermissionPolicy, ChatPermissionError
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "chat-permission.json"
            cfg.write_text(json.dumps({"schema": "ff-chat-permission-v1", "enabled": True}), encoding="utf-8")
            policy = ChatPermissionPolicy(cfg, root / "logs")
            for refusal in ("нет отмени", "Нет", "отмени", "стоп", "no, cancel", "don't do this", "Cancel it", "не надо"):
                with self.assertRaisesRegex(ChatPermissionError, "CHAT_PERMISSION_REFUSAL_REJECTED", msg=refusal):
                    policy.authorize({
                        "agent_id": "agent-1", "task_id": "task-1",
                        "owner_chat_permission": {"quote": refusal},
                    })
                with self.assertRaisesRegex(ChatPermissionError, "CHAT_PERMISSION_REFUSAL_REJECTED", msg=refusal):
                    policy.authorize_effect(
                        {
                            "agent_id": "agent-1", "task_id": "task-1",
                            "consequences": {"kind": "destructive", "purpose": "test", "targets": ["x"], "risk": "low"},
                            "owner_chat_permission": {"quote": refusal, "operation": "kill_process", "request_digest": "abc"},
                        },
                        operation="kill_process",
                        request_digest="abc",
                    )
            for affirmative in ("да, можно", "yes, open Notepad", "synthetic fixture cannot rearm Stop"):
                exp = policy.authorize({
                    "agent_id": "agent-1", "task_id": "task-1",
                    "owner_chat_permission": {"quote": affirmative},
                })
                self.assertGreater(exp, 0)

    def test_hub_store_scrubs_secrets_in_journal_and_reports_session_state(self):
        from ff_hub_store import HubStore, HubError
        with tempfile.TemporaryDirectory() as td:
            store = HubStore(Path(td) / "hub.db")
            try:
                sess = store.open_session("agent-j", "task-j")
                out = store.journal_execute(
                    sess,
                    "journal-key-0001",
                    "owner_chrome_hidden",
                    {"command": "read"},
                    lambda: {
                        "text": "leaked session_secret=super_secret_12345 Bearer abcdefghij123456",
                        "resume_token_required": True,
                    },
                )
                self.assertFalse(out["deduplicated"])
                st = store.journal_status(sess, "journal-key-0001")
                raw_stored = json.dumps(st["response"])
                self.assertNotIn("super_secret_12345", raw_stored)
                self.assertNotIn("abcdefghij123456", raw_stored)
                self.assertIs(st["response"]["resume_token_required"], True)

                store.close_session(sess["session_id"])
                with self.assertRaises(HubError) as ctx:
                    store.open_session("agent-j", "task-j")
                self.assertEqual(ctx.exception.code, "SESSION_ACTIVE_ELSEWHERE")
                self.assertEqual(ctx.exception.details.get("session_state"), "closed")
                self.assertIn("closed", ctx.exception.message)
            finally:
                store.close()

    def test_bridge_isolated_secret_path_denylist_config_guard_and_hub_dedupe_bypass(self):
        with tempfile.TemporaryDirectory(prefix="ff-sec-hardening-") as td:
            root = Path(td)
            (root / "state" / "hub" / "gateway-sessions").mkdir(parents=True)
            (root / "state" / "cf-flight-controller").mkdir(parents=True)
            (root / "state" / "hub" / "hub.key").write_text("hub-secret-key-value-123456", encoding="ascii")
            (root / "state" / "hub" / "gateway-sessions" / "abc.json").write_text('{"session_secret":"s1"}', encoding="utf-8")
            (root / "state" / "cf-flight-controller" / "flights-journal.json").write_text('{"secret":"s2"}', encoding="utf-8")
            (root / "normal.txt").write_text("hello safe file\n", encoding="utf-8")

            script = (
                "import json, os, sys\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(RUNTIME)!r})\n"
                "import ff_win_v3_main as main\n"
                "import ff_win_v3_agent as core\n"
                "results = {}\n"
                f"root = Path({str(root)!r})\n"
                "for label, target in [\n"
                "  ('bridge_secret', root / 'bridge-v3' / 'secret'),\n"
                "  ('hub_key', root / 'state' / 'hub' / 'hub.key'),\n"
                "  ('gw_session', root / 'state' / 'hub' / 'gateway-sessions' / 'abc.json'),\n"
                "  ('flights', root / 'state' / 'cf-flight-controller' / 'flights-journal.json'),\n"
                "]:\n"
                "  r = core.dispatch({'op': 'read_file', 'args': {'path': str(target)}})\n"
                "  results[label] = r.get('error_code')\n"
                "results['normal_ok'] = core.dispatch({'op': 'read_file', 'args': {'path': str(root / 'normal.txt')}}).get('ok')\n"
                "results['stream_denied'] = core.dispatch({'op': 'open_file_read_stream', 'args': {'path': str(root / 'state' / 'hub' / 'hub.key')}}).get('error_code')\n"
                "results['search_denied'] = core.dispatch({'op': 'search_code', 'args': {'path': str(root / 'state' / 'hub' / 'hub.key'), 'query': 'hub-secret'}}).get('error_code')\n"
                "search_parent = core.dispatch({'op': 'search_code', 'args': {'path': str(root), 'query': 'key-value-123456'}})\n"
                "results['search_parent_matches'] = len((search_parent.get('result') or {}).get('matches') or [])\n"
                "results['cfg_blocked_guard'] = core.dispatch({'op': 'set_config_value', 'args': {'key': 'blockedCommands', 'value': []}}).get('error_code')\n"
                "results['cfg_values_guard'] = core.dispatch({'op': 'set_config_values', 'args': {'values': {'auditEnabled': False}}}).get('error_code')\n"
                "results['cfg_harmless_ok'] = core.dispatch({'op': 'set_config_value', 'args': {'key': 'fileReadLineLimit', 'value': 1500}}).get('ok')\n"
                "core.OPS['_boom_test'] = lambda _a: (_ for _ in ()).throw(RuntimeError('secret_leak=top_secret_999'))\n"
                "boom = core.dispatch({'op': '_boom_test', 'args': {}})\n"
                "results['boom_code'] = boom.get('error_code')\n"
                "results['boom_msg'] = boom.get('message')\n"
                "rc_env = core.dispatch({'op': 'run_code', 'args': {'language': 'python', 'code': 'import os; print(os.environ.get(\"OPENAI_API_KEY\", \"STRIPPED\"))'}})\n"
                "results['rc_env'] = ((rc_env.get('result') or {}).get('stdout') or '').strip()\n"
                "rc_sec = core.dispatch({'op': 'run_code', 'args': {'language': 'python', 'code': f'print({core.STATE.secret!r})'}})\n"
                "results['rc_sec_leaked'] = core.STATE.secret in ((rc_sec.get('result') or {}).get('stdout') or '')\n"
                "hub_dedupe = core.dispatch({'op': 'hub', 'args': {'op': 'capabilities'}, 'dedupe_key': 'hub-should-bypass-journal'})\n"
                "results['hub_dedupe_code'] = hub_dedupe.get('error_code')\n"
                "rs = core.dispatch({'op': 'request_status', 'args': {'op': 'hub', 'dedupe_key': 'hub-should-bypass-journal'}})\n"
                "results['hub_dedupe_journal_state'] = (rs.get('result') or {}).get('state')\n"
                "print(json.dumps(results))\n"
            )
            env = {**os.environ, "FF_BRIDGE_ROOT": str(root), "OPENAI_API_KEY": "dummy-openai-key-must-be-stripped"}
            proc = subprocess.run(
                [sys.executable, "-c", script],
                capture_output=True, text=True, encoding="utf-8", timeout=30, env=env,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            res = json.loads(proc.stdout.strip().splitlines()[-1])
            for key in ("bridge_secret", "hub_key", "gw_session", "flights", "stream_denied", "search_denied"):
                self.assertEqual(res[key], "PATH_PROTECTED_SECRET_DENIED", (key, res))
            self.assertTrue(res["normal_ok"])
            self.assertEqual(res["search_parent_matches"], 0)
            self.assertEqual(res["cfg_blocked_guard"], "EFFECT_SCOPE_REQUIRED")
            self.assertEqual(res["cfg_values_guard"], "EFFECT_SCOPE_REQUIRED")
            self.assertTrue(res["cfg_harmless_ok"])
            self.assertEqual(res["boom_code"], "INTERNAL_ERROR")
            self.assertEqual(res["boom_msg"], "RuntimeError")
            self.assertEqual(res["rc_env"], "STRIPPED")
            self.assertFalse(res["rc_sec_leaked"])
            self.assertEqual(res["hub_dedupe_code"], "HUB_FEATURE_DISABLED")
            self.assertEqual(res["hub_dedupe_journal_state"], "not_found")

    def test_prelogin_runtime_39076_denies_primary_bridge_and_hub_secrets(self):
        with tempfile.TemporaryDirectory(prefix="ff-prelogin-sec-") as td:
            primary_root = Path(td)
            prelogin_root = primary_root / "prelogin-runtime"
            (primary_root / "bridge-v3").mkdir(parents=True)
            (primary_root / "bridge-v3" / "secret").write_text("primary-secret-value-123456", encoding="ascii")
            (primary_root / "state" / "hub" / "gateway-sessions").mkdir(parents=True)
            (primary_root / "state" / "hub" / "hub.key").write_text("hub-secret-key-value-123456", encoding="ascii")
            (primary_root / "state" / "hub" / "gateway-sessions" / "store.lock").write_text("", encoding="ascii")
            (primary_root / "state" / "hub" / "gateway-sessions" / "abc.json").write_text('{"session_secret":"s1"}', encoding="utf-8")
            (primary_root / "state" / "cf-flight-controller").mkdir(parents=True)
            (primary_root / "state" / "cf-flight-controller" / "flights-journal.json").write_text('{"secret":"s2"}', encoding="utf-8")
            (primary_root / "safe.txt").write_text("allowed-normal-file\n", encoding="utf-8")

            script = (
                "import json, sys\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(RUNTIME)!r})\n"
                "import ff_win_v3_main as main\n"
                "import ff_win_v3_agent as core\n"
                f"p = Path({str(primary_root)!r})\n"
                "out = {}\n"
                "for k, target in [\n"
                "  ('primary_secret', p / 'bridge-v3' / 'secret'),\n"
                "  ('prelogin_secret', p / 'prelogin-runtime' / 'bridge-v3' / 'secret'),\n"
                "  ('hub_key', p / 'state' / 'hub' / 'hub.key'),\n"
                "  ('gw_lock', p / 'state' / 'hub' / 'gateway-sessions' / 'store.lock'),\n"
                "  ('gw_sess', p / 'state' / 'hub' / 'gateway-sessions' / 'abc.json'),\n"
                "  ('flights', p / 'state' / 'cf-flight-controller' / 'flights-journal.json'),\n"
                "]:\n"
                "  out[k] = core.dispatch({'op': 'read_file', 'args': {'path': str(target)}}).get('error_code')\n"
                "out['safe_ok'] = core.dispatch({'op': 'read_file', 'args': {'path': str(p / 'safe.txt')}}).get('ok')\n"
                "print(json.dumps(out))\n"
            )
            env = {**os.environ, "FF_BRIDGE_ROOT": str(prelogin_root)}
            proc = subprocess.run(
                [sys.executable, "-c", script],
                capture_output=True, text=True, encoding="utf-8", timeout=30, env=env,
            )
            self.assertEqual(proc.returncode, 0, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            res = json.loads(proc.stdout.strip().splitlines()[-1])
            for k in ("primary_secret", "prelogin_secret", "hub_key", "gw_lock", "gw_sess", "flights"):
                self.assertEqual(res[k], "PATH_PROTECTED_SECRET_DENIED", (k, res))
            self.assertTrue(res["safe_ok"])

    def test_password_masking_logic_in_browser_readers_and_surrogate_json(self):
        # Verify surrogate-safe JSON encoding never raises UnicodeEncodeError
        payload = {"text": "emoji half \ud83d end"}
        encoded = json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8", errors="replace")
        self.assertIn(b"emoji half", encoded)

        # Verify password & autocomplete masking expressions exist in both browser readers
        sec_src = (RUNTIME / "cua_owner_chrome_secondary.py").read_text(encoding="utf-8")
        hub_mjs = (RUNTIME / "ff_browser_hub.mjs").read_text(encoding="utf-8")
        self.assertIn("[REDACTED_PASSWORD]", sec_src)
        self.assertIn("one-time-code", sec_src)
        self.assertIn("[REDACTED_PASSWORD]", hub_mjs)
        self.assertIn("one-time-code", hub_mjs)

        node = shutil.which("node")
        if node:
            js = (
                "const isSensitive = e => {"
                "  const t = String(e.type || '').toLowerCase();"
                "  if (t === 'password') return true;"
                "  const ac = String(e.getAttribute && e.getAttribute('autocomplete') || '').toLowerCase().trim();"
                "  return !!ac && ac.split(/\\s+/).some(k => k === 'current-password' || k === 'new-password' || k === 'one-time-code' || k.startsWith('cc-'));"
                "};"
                "const mk = (type, ac) => ({ type, getAttribute: k => k === 'autocomplete' ? ac : '' });"
                "console.log(JSON.stringify(["
                "  isSensitive(mk('password', '')),"
                "  isSensitive(mk('text', 'current-password')),"
                "  isSensitive(mk('text', 'section-auth one-time-code')),"
                "  isSensitive(mk('text', 'cc-number')),"
                "  isSensitive(mk('text', 'username'))"
                "]));"
            )
            out = subprocess.run([node, "-e", js], capture_output=True, text=True, check=True, timeout=10)
            self.assertEqual(json.loads(out.stdout.strip()), [True, True, True, True, False])


if __name__ == "__main__":
    unittest.main()
