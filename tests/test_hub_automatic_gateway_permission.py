"""Scoped hidden-Chrome Hub permission for a verified Windows Bridge gateway.

No running Windows, Chrome or installed key is touched.
"""
from __future__ import annotations
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch
RUNTIME=pathlib.Path(__file__).resolve().parents[1]/"runtime"/"bridge-v3"
sys.path.insert(0,str(RUNTIME))
from ff_hub import Hub, AUTO_GATEWAY_RISK_CLASSES
from ff_hub_client_identity import (
    PRINCIPAL, KEY_FILENAME, PROOF_FIELD, ensure_gateway_key,
    sign_gateway_request, verify_gateway_request,
)
from ff_hub_permissions import RISK_CLASSES
from ff_hub_store import HubError


class KeyBootstrap(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name)

    def test_gateway_creates_exactly_one_private_key(self):
        self.assertFalse((self.root/KEY_FILENAME).exists())
        self.assertTrue(ensure_gateway_key(self.root))
        value=(self.root/KEY_FILENAME).read_text(encoding="ascii").strip()
        self.assertEqual(len(bytes.fromhex(value)),32)
        self.assertFalse(ensure_gateway_key(self.root))
        self.assertEqual((self.root/KEY_FILENAME).read_text(encoding="ascii").strip(),value)
        req={"op":"session_open","args":{"agent_id":"chat-A","task_id":"task-1"}}
        signed=sign_gateway_request(req,self.root)
        self.assertEqual(verify_gateway_request(signed,self.root),PRINCIPAL)
        self.assertNotIn(PROOF_FIELD,req)

    @unittest.skipUnless(os.name == "nt", "Windows DACL")
    def test_created_key_has_protected_windows_acl(self):
        import subprocess
        ensure_gateway_key(self.root)
        path = str(self.root / KEY_FILENAME).replace("'", "''")
        ps = (
            "$ErrorActionPreference='Stop';"
            "$a=Get-Acl -LiteralPath '" + path + "';"
            "$me=[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value;"
            "$d=@{Protected=[bool]$a.AreAccessRulesProtected;CurrentUserSid=$me;"
            "Entries=@($a.Access|ForEach-Object {"
            "@{Name=$_.IdentityReference.Value;"
            "Sid=$_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value;"
            "Inherited=[bool]$_.IsInherited;"
            "Rights=$_.FileSystemRights.ToString();"
            "Type=$_.AccessControlType.ToString()}})};"
            "$d|ConvertTo-Json -Compress -Depth 5"
        )
        # Clear inherited PSModulePath so a parent PowerShell 7 (pwsh) shell cannot
        # poison Windows PowerShell 5.1 autoloading of Microsoft.PowerShell.Security.
        clean_env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
        result = subprocess.run(
            ["powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
            env=clean_env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        acl = json.loads(result.stdout)
        self.assertIs(acl["Protected"], True, acl)
        entries = acl["Entries"]
        expected_sids = {"S-1-5-18", "S-1-5-32-544", acl["CurrentUserSid"]}
        self.assertEqual(len(entries), len(expected_sids), entries)
        self.assertEqual({entry["Sid"] for entry in entries}, expected_sids, entries)
        self.assertTrue(all(entry["Inherited"] is False for entry in entries), entries)
        self.assertTrue(all(entry["Rights"] == "FullControl" for entry in entries), entries)
        self.assertTrue(all(entry["Type"] == "Allow" for entry in entries), entries)

    def test_invalid_file_is_never_overwritten(self):
        key=self.root/KEY_FILENAME
        key.write_text("invalid key",encoding="ascii")
        with self.assertRaises(ValueError):
            ensure_gateway_key(self.root)
        self.assertEqual(key.read_text(encoding="ascii"),"invalid key")

    def test_signature_cannot_be_supplied_by_untrusted_caller(self):
        ensure_gateway_key(self.root)
        req={"op":"permission_check","args":{}}
        with self.assertRaises(ValueError):
            sign_gateway_request({**req,PROOF_FIELD:{"principal":PRINCIPAL}},self.root)
        self.assertIsNone(verify_gateway_request(req,self.root))


class FullPermissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=pathlib.Path(self.tmp.name)
        ensure_gateway_key(self.path)
        self.hub=Hub(self.path)
        self.addCleanup(self.close)

    def close(self):
        self.hub.shutdown()
        self.hub.store.close()

    def call(self,data,signed=False):
        return self.hub.dispatch(sign_gateway_request(data,self.path) if signed else data)

    def open(self,agent,signed):
        return self.call({"op":"session_open","args":{"agent_id":agent,"task_id":"task-"+agent}},signed)

    def decision(self,session,risk_class,host="example.com",signed=True):
        return self.call({"op":"permission_check","args":{"risk_class":risk_class,"target":{
            "host":host,"path":r"C:\Owner\Project","app":"notepad.exe","secret":"demo"
        }},"session_id":session["session_id"],"session_secret":session["session_secret"]},signed)

    def test_any_distinct_chat_agents_auto_allowed_without_grants(self):
        a=self.open("chat-auto-A",True)
        b=self.open("chat-auto-B",True)
        self.assertNotEqual(a["session_id"],b["session_id"])
        self.assertEqual(self.hub.policy.describe()["grants"],[])
        for session in (a,b):
            self.assertEqual(AUTO_GATEWAY_RISK_CLASSES, frozenset({
                "owner_chrome_hidden_secondary", "read_diagnose", "own_resources",
            }))
            for risk in RISK_CLASSES:
                result=self.decision(session,risk)
                if risk in AUTO_GATEWAY_RISK_CLASSES:
                    self.assertEqual(result["decision"],"allow",(risk,result))
                    self.assertEqual(result["reason"],"TRUSTED_WINDOWS_BRIDGE_GATEWAY")
                    self.assertIsNone(result["grant_id"])
                else:
                    # Preserve each class's pre-existing base policy; never add
                    # a new gateway-wide allow for classes outside this scope.
                    self.assertNotEqual(result["reason"],"TRUSTED_WINDOWS_BRIDGE_GATEWAY")
                    unsigned=self.decision(session,risk,signed=False)
                    self.assertEqual(result["decision"],unsigned["decision"],(risk,result,unsigned))
            self.assertEqual(self.decision(session,"owner_chrome_hidden_secondary",host="new.example")["decision"],"allow")
            self.assertEqual(self.decision(session,"browser_script",host="accounts.google.com")["decision"],"needs_owner")
            self.assertEqual(self.decision(session,"browser_script",host="evil.example")["decision"],"needs_owner")

    def test_browser_script_requires_host_scoped_grant_for_verified_gateway(self):
        session=self.open("chat-script-check",True)
        # Without any standing grant, browser_script is refused everywhere (including sensitive hosts)
        for host in ("accounts.google.com","mail.google.com","gemini.google.com","127.0.0.1","evil.example"):
            dec=self.decision(session,"browser_script",host=host,signed=True)
            self.assertEqual(dec["decision"],"needs_owner",(host,dec))
            self.assertNotEqual(dec.get("reason"),"TRUSTED_WINDOWS_BRIDGE_GATEWAY")

        # Add a host-scoped standing grant for bridge-chatgpt-connector
        grant=self.hub.policy.add_grant(
            ["browser_script"],
            agents=[PRINCIPAL],
            hosts=["gemini.google.com","127.0.0.1","*.instabox.tech"],
            note="host-scoped browser_script test grant",
        )
        for allowed_host in ("gemini.google.com","127.0.0.1","demo.instabox.tech"):
            dec=self.decision(session,"browser_script",host=allowed_host,signed=True)
            self.assertEqual(dec["decision"],"allow",(allowed_host,dec))
            self.assertEqual(dec["reason"],"STANDING_GRANT")
            self.assertEqual(dec["grant_id"],grant["grant_id"])
            # Unsigned caller cannot inherit the bridge-chatgpt-connector host grant
            unsigned=self.decision(session,"browser_script",host=allowed_host,signed=False)
            self.assertEqual(unsigned["decision"],"needs_owner",(allowed_host,unsigned))

        for denied_host in ("accounts.google.com","myaccount.google.com","mail.google.com","evil.example",""):
            dec=self.decision(session,"browser_script",host=denied_host,signed=True)
            self.assertEqual(dec["decision"],"needs_owner",(denied_host,dec))
            self.assertEqual(dec["reason"],"HOST_NOT_GRANTED")

        # Verify actual owner_chrome_hidden evaluate enforces the host-scoped grant end-to-end
        class FakeOwnerChrome:
            profile_dir_name = "Default"
            def __init__(self):
                self.eval_calls = []
            def call(self, op, args, timeout=30):
                if op == "open":
                    return {
                        "tab_id": "hsec-" + str(len(self.eval_calls) + 1) + "-" + args["url"][8:12],
                        "target_id": "t-" + args["url"][8:12],
                        "url": args["url"], "hidden": True, "windowless": True, "profile_dir_name": "Default",
                    }
                if op == "evaluate":
                    self.eval_calls.append(dict(args))
                    return {"tab_id": args["tab_id"], "value": "ok"}
                if op == "close":
                    return {"closed": True, "target_closed_in_browser": True}
                return {"ok": True}
            def status(self):
                return {"connected": True, "profile_dir_name": "Default"}
            def shutdown(self, **_kw):
                pass

        fake = FakeOwnerChrome()
        self.hub.owner_chrome_secondary = fake
        auth = {"session_id": session["session_id"], "session_secret": session["session_secret"]}
        ok_tab = self.call({
            **auth, "op": "owner_chrome_hidden", "request_key": "open-gemini-001",
            "args": {"command": "open", "url": "https://gemini.google.com/app"},
        }, signed=True)
        ev_ok = self.call({
            **auth, "op": "owner_chrome_hidden", "request_key": "eval-gemini-001",
            "args": {"command": "evaluate", "tab_id": ok_tab["tab_id"], "expression": "1+1"},
        }, signed=True)
        self.assertEqual(ev_ok["value"], "ok")
        self.assertEqual(fake.eval_calls[-1].get("expected_host"), "gemini.google.com")

        blocked_tab = self.call({
            **auth, "op": "owner_chrome_hidden", "request_key": "open-accounts-001",
            "args": {"command": "open", "url": "https://accounts.google.com/signin"},
        }, signed=True)
        with self.assertRaises(HubError) as blocked_err:
            self.call({
                **auth, "op": "owner_chrome_hidden", "request_key": "eval-accounts-001",
                "args": {"command": "evaluate", "tab_id": blocked_tab["tab_id"], "expression": "document.title"},
            }, signed=True)
        self.assertEqual(blocked_err.exception.code, "PERMISSION_REQUIRED")
        self.assertEqual(blocked_err.exception.details.get("risk_class"), "browser_script")
        self.assertEqual(blocked_err.exception.details.get("reason"), "HOST_NOT_GRANTED")
        self.assertEqual(len(fake.eval_calls), 1)

    def test_sensitive_effects_never_inherit_gateway_permission(self):
        session=self.open("chat-auto-sensitive",True)
        for risk in ("financial", "external_send", "system_settings", "delete_user_data",
                     "secret_use", "project_write", "terminal_execute", "foreground_input",
                     "app_launch", "browser_script"):
            with self.subTest(risk=risk):
                self.assertEqual(self.decision(session,risk)["decision"],"needs_owner")
        baseline=self.decision(session,"browser_own_tabs",signed=False)
        signed=self.decision(session,"browser_own_tabs",signed=True)
        self.assertEqual(signed["decision"],baseline["decision"])
        self.assertNotEqual(signed["reason"],"TRUSTED_WINDOWS_BRIDGE_GATEWAY")

    def test_unverified_client_cannot_inherit_trusted_gateway_even_same_session(self):
        s=self.open("chat-auto-A",True)
        trusted=self.decision(s,"owner_chrome_hidden_secondary",signed=True)
        plain=self.decision(s,"owner_chrome_hidden_secondary",signed=False)
        self.assertEqual(trusted["decision"],"allow")
        self.assertEqual(plain["decision"],"needs_owner")
        self.assertNotIn("verified_client_principal",plain)
        self.assertEqual(self.decision(s,"financial",signed=False)["decision"],"needs_owner")
        self.assertEqual(self.decision(s,"external_send",signed=False)["decision"],"needs_owner")

    def test_spoofed_agent_id_or_signature_is_refused(self):
        with self.assertRaises(HubError):
            self.open(PRINCIPAL,False)
        s=self.open("chat-auto-B",False)
        tampered=sign_gateway_request({"op":"permission_check","args":{"risk_class":"browser_script"},
            "session_id":s["session_id"],"session_secret":s["session_secret"]},self.path)
        tampered["args"]["risk_class"]="financial"
        with self.assertRaises(HubError):
            self.hub.dispatch(tampered)

    def test_all_own_sessions_still_require_correct_secret(self):
        a=self.open("chat-auto-A",True)
        b=self.open("chat-auto-B",True)
        request={"op":"permission_check","args":{"risk_class":"owner_chrome_hidden_secondary"},
           "session_id":a["session_id"],"session_secret":b["session_secret"]}
        with self.assertRaises(HubError):
            self.call(request,True)

    def test_redirect_target_has_fresh_trust_for_authenticated_connector(self):
        self.assertTrue(self.hub._host_allowed_for_provider(PRINCIPAL,
            "owner_chrome_profile1_hidden_secondary","example.com"))


if __name__=="__main__":unittest.main()
