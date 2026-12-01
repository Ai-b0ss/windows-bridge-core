"""Unit tests for same-origin iframe and cross-origin OOPIF support in owner_chrome_hidden."""
from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

RUNTIME = pathlib.Path(__file__).resolve().parents[1] / "runtime" / "bridge-v3"
sys.path.insert(0, str(RUNTIME))

from cua_owner_chrome_secondary import OwnerChromeHiddenSecondaryManager, OwnerChromeSecondaryError
from ff_hub import Hub
from ff_hub_client_identity import PRINCIPAL, ensure_gateway_key, sign_gateway_request
from ff_hub_store import HubError


MAIN_URL = "https://gemini.google.com/app"
CHILD_SAME_URL = "https://gemini.google.com/embed/helper"
CHILD_OOPIF_URL = "https://myaccount.google.com/u/2/accountlinking/usage/notice?origin=https%3A%2F%2Fgemini.google.com"
FOREIGN_OOPIF_URL = "https://foreign.example/should-never-be-touched"
OWNER = "agent-a\x1ftask-1"
TAB = "hsec-iframe-test"


class _FakeIframeCDP:
    """In-memory CDP stub with main target, same-origin subframe, owned OOPIF, and foreign OOPIF."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, str | None]] = []
        self.attached_sessions: dict[str, str] = {}
        self.detached_sessions: list[str] = []
        self.released_objects: list[str] = []
        self.parent_postmessage_received = False
        self.oopif_clicked = False
        self.same_origin_clicked = False
        self.oopif_snapshot_token: str | None = None
        self.same_snapshot_token: str | None = None
        self.main_snapshot_token: str | None = None
        self._sid_seq = 0

    def connected(self) -> bool:
        return True

    def send(self, method: str, params: dict | None = None, *, session_id: str | None = None, timeout: float = 10.0, **_kw):
        params = dict(params or {})
        self.calls.append((method, params, session_id))

        if method == "Page.getFrameTree" and session_id == "S-MAIN":
            return {
                "frameTree": {
                    "frame": {"id": "T-MAIN", "url": MAIN_URL},
                    "childFrames": [
                        {
                            "frame": {
                                "id": "F-SAME",
                                "parentId": "T-MAIN",
                                "name": "helper_frame",
                                "url": CHILD_SAME_URL,
                            }
                        }
                    ],
                }
            }

        if method == "Target.getTargets":
            return {
                "targetInfos": [
                    {"targetId": "T-MAIN", "type": "other", "url": MAIN_URL, "attached": True},
                    {
                        "targetId": "T-OOPIF",
                        "type": "iframe",
                        "title": "Account Linking",
                        "url": CHILD_OOPIF_URL,
                        "parentId": "T-MAIN",
                        "parentFrameId": "T-MAIN",
                    },
                    {
                        "targetId": "T-FOREIGN-TAB",
                        "type": "page",
                        "url": "https://owner-visible-tab.example/",
                    },
                    {
                        "targetId": "T-FOREIGN-OOPIF",
                        "type": "iframe",
                        "url": FOREIGN_OOPIF_URL,
                        "parentId": "T-FOREIGN-TAB",
                        "parentFrameId": "T-FOREIGN-TAB",
                    },
                ]
            }

        if method == "Target.attachToTarget":
            tid = params["targetId"]
            self._sid_seq += 1
            sid = f"S-{tid}-{self._sid_seq}"
            self.attached_sessions[sid] = tid
            return {"sessionId": sid}

        if method == "Target.detachFromTarget":
            sid = params["sessionId"]
            self.detached_sessions.append(sid)
            return {}

        if method == "DOM.getFrameOwner" and session_id == "S-MAIN" and params.get("frameId") == "F-SAME":
            return {"backendNodeId": 101}

        if method == "DOM.describeNode" and session_id == "S-MAIN" and params.get("backendNodeId") == 101:
            return {"node": {"contentDocument": {"backendNodeId": 202}}}

        if method == "DOM.resolveNode" and session_id == "S-MAIN" and params.get("backendNodeId") == 202:
            return {"object": {"objectId": "OBJ-SAME-DOC"}}

        if method == "Runtime.releaseObject":
            self.released_objects.append(params["objectId"])
            return {}

        if method == "Runtime.callFunctionOn" and params.get("objectId") == "OBJ-SAME-DOC":
            fn = params["functionDeclaration"]
            return {"result": {"value": self._eval_same_origin(fn)}}

        if method == "Runtime.evaluate":
            expr = params["expression"]
            if session_id == "S-MAIN":
                return {"result": {"value": self._eval_main(expr)}}
            if session_id in self.attached_sessions and self.attached_sessions[session_id] == "T-OOPIF":
                return {"result": {"value": self._eval_oopif(expr)}}

        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_REJECTED", f"unexpected CDP {method} sid={session_id}")

    def _eval_main(self, expr: str):
        if "__ff_hidden_target_liveness_v1__" in expr:
            return None
        if expr == "({url:location.href})":
            return {"url": MAIN_URL}
        if expr == "({url:location.href,title:document.title})":
            return {"url": MAIN_URL, "title": "Gemini"}
        if "window.__ffhsec=" in expr:
            # observe
            import re
            m = re.search(r'token:"([^"]+)"', expr)
            self.main_snapshot_token = m.group(1) if m else None
            return {
                "url": MAIN_URL,
                "title": "Gemini",
                "text": "Gemini main shell" + (" LINKED_DONE" if self.parent_postmessage_received else ""),
                "controls": [
                    {"ref": "0", "tag": "button", "type": "button", "id": "main-btn", "name": "Main Action", "value": None, "checked": None, "selected_text": None, "readonly": False, "disabled": False}
                ],
            }
        if "document.querySelector(" in expr:
            if "#only-in-oopif" in expr:
                return {"url": MAIN_URL, "title": "Gemini", "text": "", "found": False, "text_source": "none"}
            return {"url": MAIN_URL, "title": "Gemini", "text": "Main Element", "found": True, "text_source": "innerText"}
        if ".includes(" in expr:
            return "LINKED_DONE" in expr and self.parent_postmessage_received
        if "const e=document.body;" in expr:
            return {
                "url": MAIN_URL,
                "title": "Gemini",
                "text": "Gemini main body" + (" LINKED_DONE" if self.parent_postmessage_received else ""),
                "found": True,
                "tag_name": "BODY",
                "text_source": "innerText",
            }
        if "#only-in-oopif" in expr or "Принять и продолжить" in expr:
            return {"error": "TARGET_NOT_FOUND"}
        if "return {acted:true" in expr:
            return {"acted": True, "url": MAIN_URL, "title": "Gemini", "detail": {"mode": "dom-click"}}
        return "main-eval-ok"

    def _eval_same_origin(self, fn: str):
        if "window.__ffhsec=" in fn:
            import re
            m = re.search(r'token:"([^"]+)"', fn)
            self.same_snapshot_token = m.group(1) if m else None
            return {
                "url": CHILD_SAME_URL,
                "title": "Same Helper",
                "text": "Same origin iframe body",
                "controls": [
                    {"ref": "0", "tag": "button", "type": "button", "id": "same-btn", "name": "Same Frame Button", "value": None, "checked": None, "selected_text": None, "readonly": False, "disabled": False}
                ],
            }
        if "const e=document.body;" in fn:
            return {"url": CHILD_SAME_URL, "title": "Same Helper", "text": "Same origin iframe body", "found": True, "tag_name": "BODY", "text_source": "innerText"}
        if "document.querySelector(" in fn:
            return {"url": CHILD_SAME_URL, "title": "Same Helper", "text": "", "found": False, "text_source": "none"}
        if "Same Frame Button" in fn or "s.nodes[0]" in fn:
            if "return {found:true}" in fn:
                return {"found": True}
            self.same_origin_clicked = True
            return {"acted": True, "url": CHILD_SAME_URL, "title": "Same Helper", "detail": {"mode": "dom-click"}}
        if "return {found:true}" in fn:
            return {"error": "TARGET_NOT_FOUND"}
        if "location.href" in fn and "return (" in fn:
            return CHILD_SAME_URL
        return {"error": "TARGET_NOT_FOUND"}

    def _eval_oopif(self, expr: str):
        import json
        if "__ff_hidden_target_liveness_v1__" in expr:
            return None
        if expr == "({url:location.href})":
            return {"url": CHILD_OOPIF_URL}
        if "window.__ffhsec=" in expr:
            import re
            m = re.search(r'token:"([^"]+)"', expr)
            self.oopif_snapshot_token = m.group(1) if m else None
            return {
                "url": CHILD_OOPIF_URL,
                "title": "Account Linking",
                "text": "Свяжите аккаунт Google",
                "controls": [
                    {"ref": "0", "tag": "button", "type": "button", "id": "accept-btn", "name": "Принять и продолжить", "value": None, "checked": None, "selected_text": None, "readonly": False, "disabled": False}
                ],
            }
        if ".includes(" in expr:
            import json
            return ("Свяжите аккаунт" in expr) or (json.dumps("Свяжите аккаунт") in expr)
        if "document.querySelector(" in expr and "#only-in-oopif" in expr:
            return {"url": CHILD_OOPIF_URL, "title": "Account Linking", "text": "Accept Notice", "found": True, "text_source": "innerText"}
        if "const e=document.body;" in expr:
            return {"url": CHILD_OOPIF_URL, "title": "Account Linking", "text": "Свяжите аккаунт Google", "found": True, "tag_name": "BODY", "text_source": "innerText"}
        if "#only-in-oopif" in expr or "Принять и продолжить" in expr or json.dumps("Принять и продолжить") in expr or "s.nodes[0]" in expr:
            if "return {found:true}" in expr:
                return {"found": True}
            self.oopif_clicked = True
            self.parent_postmessage_received = True
            return {"acted": True, "url": CHILD_OOPIF_URL, "title": "Account Linking", "detail": {"mode": "dom-click"}}
        if "return {found:true}" in expr:
            return {"error": "TARGET_NOT_FOUND"}
        if expr == "location.hostname":
            return "myaccount.google.com"
        return "oopif-eval-ok"


class HiddenChromeIframeTests(unittest.TestCase):
    def setUp(self):
        self.mgr = OwnerChromeHiddenSecondaryManager(profile_dir_name="Default")
        self.cdp = _FakeIframeCDP()
        self.mgr._cdp = self.cdp  # type: ignore[assignment]
        self.rec = {
            "tab_id": TAB,
            "target_id": "T-MAIN",
            "session_id": "S-MAIN",
            "owner": OWNER,
            "profile_dir_name": "Default",
            "url": MAIN_URL,
            "title": "Gemini",
            "snapshot": None,
            "snapshot_refs": {},
        }
        self.mgr._targets[TAB] = self.rec

    def test_discover_frames_excludes_foreign_tabs_and_oopifs(self):
        frames = self.mgr._discover_frames(self.rec)
        ids = [f["frame_id"] for f in frames]
        self.assertEqual(ids, ["T-MAIN", "F-SAME", "T-OOPIF"])
        self.assertNotIn("T-FOREIGN-OOPIF", ids)
        self.assertFalse(frames[1]["cross_origin"])
        self.assertTrue(frames[2]["cross_origin"])

    def test_observe_merges_same_origin_and_oopif_controls_and_act_by_ref_and_locator(self):
        obs = self.mgr.call("observe", {"owner": OWNER, "tab_id": TAB})
        self.assertEqual(obs["url"], MAIN_URL)
        self.assertEqual(len(obs["controls"]), 3)
        self.assertEqual(len(obs["frames"]), 2)
        self.assertIn("Свяжите аккаунт Google", obs["text"])
        self.assertIn("Same origin iframe body", obs["text"])

        oopif_ctrl = next(c for c in obs["controls"] if c["name"] == "Принять и продолжить")
        self.assertEqual(oopif_ctrl["frame_id"], "T-OOPIF")
        self.assertTrue(oopif_ctrl["cross_origin"])
        self.assertEqual(oopif_ctrl["locator"]["frame_id"], "T-OOPIF")
        self.assertEqual(oopif_ctrl["locator"]["document_url"], CHILD_OOPIF_URL)

        # Click via ref+snapshot (routes into OOPIF with local ref 0, detaches session, keeps top-level rec["url"])
        res = self.mgr.call("act", {
            "owner": OWNER,
            "tab_id": TAB,
            "operation": "click",
            "expected_host": "gemini.google.com",
            "target": {"ref": oopif_ctrl["ref"], "snapshot": obs["snapshot"]},
            "postcondition": {"text_present": "LINKED_DONE"},
        })
        self.assertTrue(res["acted"])
        self.assertTrue(res["verified"])
        self.assertTrue(self.cdp.oopif_clicked)
        self.assertEqual(res["url"], MAIN_URL)
        self.assertEqual(self.rec["url"], MAIN_URL)
        self.assertEqual(res["frame_id"], "T-OOPIF")
        self.assertEqual(res["frame_url"], CHILD_OOPIF_URL)
        self.assertTrue(res["cross_origin"])
        # Every attached OOPIF session must be cleanly detached.
        self.assertEqual(set(self.cdp.detached_sessions), set(self.cdp.attached_sessions.keys()))

        # Click via semantic locator (works without snapshot after snapshot invalidation)
        self.cdp.oopif_clicked = False
        res2 = self.mgr.call("act", {
            "owner": OWNER,
            "tab_id": TAB,
            "operation": "click",
            "expected_host": "gemini.google.com",
            "target": oopif_ctrl["locator"],
        })
        self.assertTrue(res2["acted"])
        self.assertTrue(self.cdp.oopif_clicked)
        self.assertEqual(res2["frame_id"], "T-OOPIF")

    def test_act_selector_auto_falls_back_to_unique_oopif_and_same_origin(self):
        res = self.mgr.call("act", {
            "owner": OWNER,
            "tab_id": TAB,
            "operation": "click",
            "expected_host": "gemini.google.com",
            "target": {"selector": "#only-in-oopif"},
        })
        self.assertTrue(res["acted"])
        self.assertTrue(self.cdp.oopif_clicked)
        self.assertEqual(res["frame_id"], "T-OOPIF")
        self.assertEqual(self.rec["url"], MAIN_URL)

        # Same-origin iframe click via explicit frame_id + main-world Runtime.callFunctionOn
        res_same = self.mgr.call("act", {
            "owner": OWNER,
            "tab_id": TAB,
            "operation": "click",
            "frame_id": "F-SAME",
            "target": {"accessible_name": "Same Frame Button", "tag": "button", "type": "button", "document_url": CHILD_SAME_URL},
        })
        self.assertTrue(res_same["acted"])
        self.assertTrue(self.cdp.same_origin_clicked)
        self.assertEqual(res_same["frame_id"], "F-SAME")
        self.assertFalse(res_same["cross_origin"])
        self.assertIn("OBJ-SAME-DOC", self.cdp.released_objects)

    def test_read_and_evaluate_and_wait_for_in_oopif(self):
        # Full read includes child iframe text
        full = self.mgr.call("read", {"owner": OWNER, "tab_id": TAB})
        self.assertIn("Gemini main body", full["text"])
        self.assertIn("Свяжите аккаунт Google", full["text"])
        self.assertEqual(len(full["frames"]), 2)

        # Selector read falls back to OOPIF
        sel_read = self.mgr.call("read", {"owner": OWNER, "tab_id": TAB, "selector": "#only-in-oopif"})
        self.assertTrue(sel_read["found"])
        self.assertEqual(sel_read["text"], "Accept Notice")
        self.assertEqual(sel_read["frame_id"], "T-OOPIF")

        # Evaluate inside OOPIF by frame_url substring
        ev = self.mgr.call("evaluate", {
            "owner": OWNER,
            "tab_id": TAB,
            "expected_host": "gemini.google.com",
            "frame_url": "myaccount.google.com",
            "expression": "location.hostname",
        })
        self.assertEqual(ev["value"], "myaccount.google.com")
        self.assertEqual(ev["frame_id"], "T-OOPIF")
        self.assertTrue(ev["cross_origin"])

        # wait_for finds text inside OOPIF
        wf = self.mgr.call("wait_for", {
            "owner": OWNER,
            "tab_id": TAB,
            "condition": {"text_present": "Свяжите аккаунт"},
            "timeout_ms": 500,
        })
        self.assertTrue(wf["satisfied"])

    def test_hub_evaluate_on_cross_origin_frame_checks_frame_host_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ensure_gateway_key(root)
            hub = Hub(root)
            try:
                # Host-scoped grant allows gemini.google.com only, NOT myaccount.google.com
                hub.policy.add_grant(["browser_script"], agents=[PRINCIPAL], hosts=["gemini.google.com"])
                ses = hub.dispatch(sign_gateway_request({
                    "op": "session_open",
                    "args": {"agent_id": "chat-frame-policy", "task_id": "task-fp"},
                }, root))
                auth = {"session_id": ses["session_id"], "session_secret": ses["session_secret"]}

                class FakeSec:
                    profile_dir_name = "Default"
                    def resolve_frame_url(self, owner, tab_id, *, frame_id=None, frame_url=None):
                        return CHILD_OOPIF_URL
                    def call(self, op, args, timeout=30):
                        if op == "open":
                            return {"tab_id": "hsec-fp1", "target_id": "T-MAIN", "url": MAIN_URL, "profile_dir_name": "Default"}
                        if op == "evaluate":
                            return {"tab_id": "hsec-fp1", "target_id": "T-MAIN", "frame_id": "T-OOPIF", "value": "ok"}
                        if op == "close":
                            return {"closed": True, "target_closed_in_browser": True}
                        return {"ok": True}
                    def shutdown(self, **_kw):
                        pass

                hub.owner_chrome_secondary = FakeSec()
                hub.dispatch(sign_gateway_request({
                    **auth, "op": "owner_chrome_hidden", "request_key": "open-fp-1",
                    "args": {"command": "open", "url": MAIN_URL},
                }, root))

                # Evaluate on cross-origin frame_id must be blocked when only gemini.google.com is granted
                with self.assertRaises(HubError) as ctx:
                    hub.dispatch(sign_gateway_request({
                        **auth, "op": "owner_chrome_hidden", "request_key": "eval-fp-denied",
                        "args": {"command": "evaluate", "tab_id": "hsec-fp1", "frame_id": "T-OOPIF", "expression": "1+1"},
                    }, root))
                self.assertEqual(ctx.exception.code, "PERMISSION_REQUIRED")
                self.assertEqual(ctx.exception.details.get("reason"), "HOST_NOT_GRANTED")
                self.assertEqual((ctx.exception.details.get("target") or {}).get("host"), "myaccount.google.com")

                # Once an all-sites browser_script grant is added, cross-origin frame evaluate succeeds
                hub.policy.add_grant(["browser_script"], agents=["*"])
                ok = hub.dispatch(sign_gateway_request({
                    **auth, "op": "owner_chrome_hidden", "request_key": "eval-fp-allowed",
                    "args": {"command": "evaluate", "tab_id": "hsec-fp1", "frame_id": "T-OOPIF", "expression": "1+1"},
                }, root))
                self.assertEqual(ok["value"], "ok")
            finally:
                hub.shutdown()
                hub.store.close()


if __name__ == "__main__":
    unittest.main()
