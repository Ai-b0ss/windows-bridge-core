"""Regression tests for hidden Chrome submit-button dom-click and wait_for postcondition support."""
from __future__ import annotations

import http.server
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest.mock import patch

RUNTIME = pathlib.Path(__file__).resolve().parents[1] / "runtime" / "bridge-v3"
sys.path.insert(0, str(RUNTIME))

import cua_hidden_chrome as hidden_chrome
import cua_owner_chrome_secondary as owner_secondary
from cua_owner_chrome_secondary import OwnerChromeHiddenSecondaryManager, OwnerChromeSecondaryError
from ff_hub import Hub
from ff_hub_client_identity import PRINCIPAL, ensure_gateway_key, sign_gateway_request
from ff_hub_mcp import TOOL as MCP_TOOL
from ff_hub_store import HubError


MAIN_URL = "https://example.test/consent"
OOPIF_URL = "https://auth.example.test/linking"
OWNER = "agent-submit\x1ftask-1"
TAB = "hsec-submit-test"


class _StubWaitForCDP:
    def __init__(self) -> None:
        self.main_text = "Waiting..."
        self.oopif_text = "Подключить приложение"
        self.attached: dict[str, str] = {}
        self.detached: list[str] = []
        self._seq = 0

    def connected(self) -> bool:
        return True

    def reset(self) -> None:
        pass

    def send(self, method: str, params: dict | None = None, *, session_id: str | None = None, timeout: float = 10.0, **_kw):
        params = dict(params or {})
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "T-MAIN", "url": MAIN_URL}, "childFrames": []}}
        if method == "Target.getTargets":
            return {
                "targetInfos": [
                    {"targetId": "T-MAIN", "type": "other", "url": MAIN_URL, "attached": True},
                    {
                        "targetId": "T-OOPIF",
                        "type": "iframe",
                        "title": "Linking",
                        "url": OOPIF_URL,
                        "parentId": "T-MAIN",
                        "parentFrameId": "T-MAIN",
                    },
                ]
            }
        if method == "Target.attachToTarget":
            self._seq += 1
            sid = f"S-{self._seq}"
            self.attached[sid] = params["targetId"]
            return {"sessionId": sid}
        if method == "Target.detachFromTarget":
            self.detached.append(params["sessionId"])
            return {}
        if method == "Runtime.evaluate":
            expr = params["expression"]
            if "__ff_hidden_target_liveness_v1__" in expr:
                return {"result": {"value": None}}
            if expr == "({url:location.href})":
                return {"result": {"value": {"url": MAIN_URL if session_id == "S-MAIN" else OOPIF_URL}}}
            if ".includes(" in expr:
                haystack = self.main_text if session_id == "S-MAIN" else self.oopif_text
                for needle in ("Подключить", "Готово", "MissingText"):
                    if json.dumps(needle) in expr or needle in expr:
                        return {"result": {"value": needle in haystack}}
                return {"result": {"value": False}}
        raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_REJECTED", f"unexpected {method}")


class HiddenChromeWaitForPostconditionTests(unittest.TestCase):
    def setUp(self):
        self.mgr = OwnerChromeHiddenSecondaryManager(profile_dir_name="Default")
        self.cdp = _StubWaitForCDP()
        self.mgr._cdp = self.cdp  # type: ignore[assignment]
        self.rec = {
            "tab_id": TAB,
            "target_id": "T-MAIN",
            "session_id": "S-MAIN",
            "owner": OWNER,
            "profile_dir_name": "Default",
            "url": MAIN_URL,
            "title": "Consent",
            "snapshot": None,
            "snapshot_refs": {},
        }
        self.mgr._targets[TAB] = self.rec

    def test_wait_for_accepts_postcondition_dict_in_main_and_oopif(self):
        self.cdp.main_text = "Страница: Подключить сервис"
        res = self.mgr.call("wait_for", {
            "owner": OWNER,
            "tab_id": TAB,
            "postcondition": {"text_present": "Подключить"},
            "timeout_ms": 2000,
        })
        self.assertTrue(res["satisfied"])

        # Also works when text is only inside a cross-origin OOPIF
        self.cdp.main_text = "Main shell only"
        res_oopif = self.mgr.call("wait_for", {
            "owner": OWNER,
            "tab_id": TAB,
            "postcondition": {"text_present": "Подключить"},
            "timeout_ms": 2000,
        })
        self.assertTrue(res_oopif["satisfied"])
        self.assertEqual(set(self.cdp.detached), set(self.cdp.attached.keys()))

    def test_wait_for_condition_alias_conflict_and_missing_rules(self):
        self.cdp.main_text = "Готово"
        # Existing `condition` field continues to work
        ok_cond = self.mgr.call("wait_for", {
            "owner": OWNER,
            "tab_id": TAB,
            "condition": {"text_present": "Готово"},
            "timeout_ms": None,
        })
        self.assertTrue(ok_cond["satisfied"])

        # Identical `condition` and `postcondition` accepted
        ok_same = self.mgr.call("wait_for", {
            "owner": OWNER,
            "tab_id": TAB,
            "condition": {"text_present": "Готово"},
            "postcondition": {"text_present": "Готово"},
            "timeout_ms": 500,
        })
        self.assertTrue(ok_same["satisfied"])

        # Explicit condition=None falls through to postcondition
        ok_none = self.mgr.call("wait_for", {
            "owner": OWNER,
            "tab_id": TAB,
            "condition": None,
            "postcondition": {"text_present": "Готово"},
            "timeout_ms": 500,
        })
        self.assertTrue(ok_none["satisfied"])

        # Conflicting condition and postcondition fails closed
        with self.assertRaises(OwnerChromeSecondaryError) as ctx_conflict:
            self.mgr.call("wait_for", {
                "owner": OWNER,
                "tab_id": TAB,
                "condition": {"text_present": "Готово"},
                "postcondition": {"text_present": "Подключить"},
            })
        self.assertEqual(ctx_conflict.exception.code, "POSTCONDITION_INVALID")

        # Missing both condition and postcondition fails closed with POSTCONDITION_REQUIRED
        with self.assertRaises(OwnerChromeSecondaryError) as ctx_missing:
            self.mgr.call("wait_for", {"owner": OWNER, "tab_id": TAB})
        self.assertEqual(ctx_missing.exception.code, "POSTCONDITION_REQUIRED")

    def test_hub_dispatch_forwards_postcondition_for_owner_chrome_hidden_and_browser_wait_for(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            ensure_gateway_key(root)
            seen_browser: list[tuple[str, dict]] = []

            class FakeBrowser:
                def call(self, op, args, timeout=30):
                    seen_browser.append((op, dict(args)))
                    if op == "tab_open":
                        return {"tab_id": "btab-1", "url": MAIN_URL}
                    if op == "wait_for":
                        return {"tab_id": "btab-1", "satisfied": True, "url": MAIN_URL}
                    if op in {"tab_close", "tab_close_owner"}:
                        return {"closed": True}
                    return {"ok": True}

                def shutdown(self, **_kw):
                    pass

            hub = Hub(root, browser=FakeBrowser(), owner_chrome_secondary=self.mgr)
            try:
                hub.policy.add_grant(["read_diagnose", "browser_own_tabs"], agents=[PRINCIPAL], hosts=["example.test"])
                ses = hub.dispatch(sign_gateway_request({
                    "op": "session_open",
                    "args": {"agent_id": "wait-post-agent", "task_id": "task-wp"},
                }, root))
                auth = {"session_id": ses["session_id"], "session_secret": ses["session_secret"]}
                owner_key = f"{ses['agent_id']}\x1f{ses['task_id']}"
                self.rec["owner"] = owner_key
                self.cdp.main_text = "Подключить"
                hub.store.claim(ses, "owner_chrome_hidden_target", TAB, meta={"url": MAIN_URL, "target_id": "T-MAIN"})

                wf_res = hub.dispatch(sign_gateway_request({
                    **auth,
                    "op": "owner_chrome_hidden",
                    "args": {
                        "command": "wait_for",
                        "tab_id": TAB,
                        "postcondition": {"text_present": "Подключить"},
                        "timeout_ms": 20000,
                    },
                }, root))
                self.assertTrue(wf_res["satisfied"])

                # Browser route also accepts postcondition alias and rejects conflicts
                hub.dispatch(sign_gateway_request({
                    **auth, "op": "browser", "request_key": "open-btab-wp-1",
                    "args": {"command": "open", "url": MAIN_URL},
                }, root))
                bwf = hub.dispatch(sign_gateway_request({
                    **auth, "op": "browser",
                    "args": {"command": "wait_for", "tab_id": "btab-1", "postcondition": {"text_present": "Подключить"}, "timeout_ms": 2000},
                }, root))
                self.assertTrue(bwf["satisfied"])
                last_op, last_args = seen_browser[-1]
                self.assertEqual(last_op, "wait_for")
                self.assertEqual(last_args["condition"], {"text_present": "Подключить"})

                with self.assertRaises(HubError) as conflict_err:
                    hub.dispatch(sign_gateway_request({
                        **auth, "op": "browser",
                        "args": {
                            "command": "wait_for", "tab_id": "btab-1",
                            "condition": {"text_present": "A"},
                            "postcondition": {"text_present": "B"},
                        },
                    }, root))
                self.assertEqual(conflict_err.exception.code, "POSTCONDITION_INVALID")

                caps = hub.dispatch({"op": "capabilities"})
                self.assertIn("postcondition", caps["operations"]["owner_chrome_hidden"]["wait_for"]["aliases"])
                arg_props = MCP_TOOL["inputSchema"]["properties"]["args"]["properties"]
                self.assertIn("postcondition", arg_props["condition"]["description"])
                self.assertIn("wait_for", arg_props["postcondition"]["description"])
            finally:
                try:
                    hub.shutdown()
                finally:
                    hub.store.close()


class HiddenChromeDomClickSubmitExpressionTests(unittest.TestCase):
    def test_dom_click_and_press_use_form_prototype_request_submit_and_safe_fallback(self):
        mgr = OwnerChromeHiddenSecondaryManager(profile_dir_name="Default")
        rec = {
            "tab_id": TAB,
            "target_id": "T-MAIN",
            "session_id": "S-MAIN",
            "owner": OWNER,
            "profile_dir_name": "Default",
            "url": MAIN_URL,
            "title": "Consent",
            "snapshot": None,
            "snapshot_refs": {},
        }
        mgr._targets[TAB] = rec

        captured: list[str] = []

        def fake_eval(_rec, expr, timeout_s=10.0):
            captured.append(expr)
            if "const ks=" in expr:
                return {"acted": True, "url": MAIN_URL, "title": "Consent", "detail": "form_submitted"}
            return {"acted": True, "url": MAIN_URL, "title": "Consent", "detail": {"mode": "dom-click", "form_submit": "requestSubmit"}}

        with patch.object(mgr, "_eval", side_effect=fake_eval):
            click_res = mgr.call("act", {
                "owner": OWNER,
                "tab_id": TAB,
                "operation": "click",
                "target": {"selector": "button.btn-approve"},
            })
            press_res = mgr.call("act", {
                "owner": OWNER,
                "tab_id": TAB,
                "operation": "press",
                "key": "Enter",
                "target": {"selector": "button.btn-approve"},
            })

        self.assertEqual(click_res["detail"]["mode"], "dom-click")
        self.assertEqual(press_res["detail"], "form_submitted")
        click_expr, press_expr = captured[0], captured[1]
        self.assertIn("HTMLFormElement", click_expr)
        self.assertIn("requestSubmit", click_expr)
        self.assertIn("EventTarget", click_expr)
        self.assertIn("protoSubmit", click_expr)
        self.assertIn("HTMLFormElement", press_expr)
        self.assertIn("requestSubmit", press_expr)


def _find_chrome_158() -> pathlib.Path | None:
    exe = hidden_chrome.chrome_path()
    if exe is None:
        return None
    ver = hidden_chrome.chrome_binary_version(exe)
    if ver is None or not owner_secondary._version_at_least(ver, owner_secondary.MIN_HIDDEN_TARGET_CHROME):
        return None
    return exe


class HiddenChromeLiveFormSubmitAndWaitForTests(unittest.TestCase):
    """Real Chrome 158 hidden-target regression tests against a local FastMCP-style /consent server."""

    @unittest.skipUnless(os.name == "nt", "Windows Chrome 158 live hidden target test")
    def test_real_chrome158_post_form_submit_button_name_value_and_wait_for_postcondition(self):
        chrome_exe = _find_chrome_158()
        if chrome_exe is None:
            if os.environ.get("FF_REQUIRE_CHROME_158") == "1":
                self.fail("FF_REQUIRE_CHROME_158=1 requires Chrome >= 158.0.8127.2")
            self.skipTest("Chrome >= 158.0.8127.2 not installed on this host")

        received: list[dict] = []
        consent_html = """<!doctype html><html><head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; base-uri 'none'">
</head><body>
<h1>Application Access Request</h1>
<p>Подключить</p>
<form id="consentForm" method="POST" action="">
  <input type="hidden" name="txn_id" value="txn-001" />
  <input type="hidden" name="csrf_token" value="csrf-001" />
  <input type="hidden" name="submit" value="true" />
  <input type="hidden" name="requestSubmit" value="shadowed" />
  <div class="button-group">
    <button type="submit" name="action" value="approve" class="btn-approve">Allow Access</button>
    <button type="submit" name="action" value="deny" class="btn-deny">Deny</button>
  </div>
</form>
</body></html>"""

        pages = {
            "/consent": consent_html,
            "/variants": """<!doctype html><html><body>
<form id="vform" method="POST" action="/submit">
  <input type="hidden" name="submit" value="true" />
  <button type="submit" name="action" value="span-ok" id="b-span"><span id="s-in">Span Submit</span></button>
  <button name="action" value="implicit-ok" id="b-imp">Implicit</button>
  <input type="submit" name="action" value="input-ok" id="i-sub" />
</form>
<button type="submit" form="vform" name="action" value="ext-ok" id="b-ext">External</button>
</body></html>""",
            "/same-iframe": """<!doctype html><html><body>
<iframe src="/consent" style="width:600px;height:400px"></iframe>
</body></html>""",
            "/js-guards": """<!doctype html><html><body>
<form id="f-prev" method="POST" action="/never">
  <button type="submit" name="action" value="bad" id="b-prev">Prev</button>
</form>
<form id="f-stop" method="POST" action="/stop-ok">
  <input type="hidden" name="submit" value="true" />
  <button type="submit" name="action" value="stop-ok" id="b-stop">Stop</button>
</form>
<form id="f-sub" method="POST" action="/never">
  <input type="hidden" name="k" value="1" />
  <button type="submit" name="action" value="js-ok" id="b-sub">Js</button>
</form>
<form id="f-req" method="POST" action="/never">
  <input name="email" required />
  <button type="submit" name="action" value="req" id="b-req">Req</button>
</form>
<dialog id="dlg" open>
  <form method="dialog">
    <button type="submit" name="action" value="dlg-ok" id="b-dlg">Dlg</button>
  </form>
</dialog>
<script>
window.__log = [];
document.getElementById('b-prev').addEventListener('click', (ev) => { window.__log.push('click-prev'); ev.preventDefault(); });
document.getElementById('f-prev').addEventListener('submit', () => window.__log.push('submit-prev-bad'));
document.getElementById('b-stop').addEventListener('click', (ev) => { window.__log.push('click-stop'); ev.stopPropagation(); });
document.getElementById('f-sub').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const fd = new FormData(ev.target, ev.submitter);
  window.__log.push('submit:' + (ev.submitter ? ev.submitter.value : 'none') + ':' + fd.get('action'));
});
document.getElementById('f-req').addEventListener('invalid', () => window.__log.push('invalid'), true);
</script>
</body></html>""",
            "/fallback": """<!doctype html><html><body>
<form id="fbForm" method="POST" action="/submit">
  <input type="hidden" name="txn_id" value="t2" />
  <input type="hidden" name="submit" value="true" />
  <button type="submit" name="action" value="approve" id="b-fb">Fallback</button>
</form>
<script>delete HTMLFormElement.prototype.requestSubmit;</script>
</body></html>""",
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = pages.get(self.path, "<html><body>404</body></html>").encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n).decode("utf-8")
                received.append({"path": self.path, "body": raw, "qs": urllib.parse.parse_qs(raw)})
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(f"<html><body>POST_OK:{raw}</body></html>".encode("utf-8"))

            def log_message(self, *_args):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        http_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            cdp_port = sock.getsockname()[1]

        with tempfile.TemporaryDirectory(prefix="ff-submit-c158-") as udd:
            proc = subprocess.Popen(
                [
                    str(chrome_exe),
                    f"--user-data-dir={udd}",
                    "--profile-directory=Default",
                    f"--remote-debugging-port={cdp_port}",
                    "--headless=new",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "about:blank",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            mgr = None
            try:
                for _ in range(80):
                    try:
                        with socket.create_connection(("127.0.0.1", cdp_port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.1)

                mgr = OwnerChromeHiddenSecondaryManager(
                    profile_dir_name="Default",
                    cdp_endpoint=f"http://127.0.0.1:{cdp_port}",
                    user_data_dir=udd,
                    chrome_pid=proc.pid,
                    profile_verifier=lambda **_kw: {"matched": True, "verified_by": "test"},
                    allow_chromium=True,
                )
                base = f"http://127.0.0.1:{http_port}"
                tab = mgr.call("open", {"owner": OWNER, "url": f"{base}/consent"})["tab_id"]

                # Bug 2 live: wait_for accepts postcondition dict directly
                wf = mgr.call("wait_for", {
                    "owner": OWNER,
                    "tab_id": tab,
                    "postcondition": {"text_present": "Подключить"},
                    "timeout_ms": 5000,
                })
                self.assertTrue(wf["satisfied"])

                # Bug 1 live: FastMCP /consent POST form with shadowed form.submit & form.requestSubmit
                obs = mgr.call("observe", {"owner": OWNER, "tab_id": tab})
                approve = next(c for c in obs["controls"] if c["name"] == "Allow Access")
                act_res = mgr.call("act", {
                    "owner": OWNER,
                    "tab_id": tab,
                    "operation": "click",
                    "target": approve["locator"],
                    "postcondition": {"text_present": "POST_OK:"},
                })
                self.assertTrue(act_res["acted"])
                self.assertTrue(act_res["verified"])
                self.assertEqual(act_res["detail"]["mode"], "dom-click")
                self.assertEqual(act_res["detail"]["form_submit"], "requestSubmit")
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["qs"]["action"], ["approve"])
                self.assertEqual(received[0]["qs"]["txn_id"], ["txn-001"])
                self.assertEqual(received[0]["qs"]["csrf_token"], ["csrf-001"])
                self.assertEqual(received[0]["qs"]["submit"], ["true"])

                # Deny button sends action=deny
                received.clear()
                mgr.call("navigate", {"owner": OWNER, "tab_id": tab, "url": f"{base}/consent"})
                mgr.call("act", {
                    "owner": OWNER,
                    "tab_id": tab,
                    "operation": "click",
                    "target": {"selector": ".btn-deny"},
                    "postcondition": {"text_present": "POST_OK:"},
                })
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["qs"]["action"], ["deny"])

                # Variants: child <span>, implicit <button>, <input type="submit">, external form="..."
                for sel, want in (
                    ("#s-in", "span-ok"),
                    ("#b-imp", "implicit-ok"),
                    ("#i-sub", "input-ok"),
                    ("#b-ext", "ext-ok"),
                ):
                    received.clear()
                    mgr.call("navigate", {"owner": OWNER, "tab_id": tab, "url": f"{base}/variants"})
                    mgr.call("act", {
                        "owner": OWNER,
                        "tab_id": tab,
                        "operation": "click",
                        "target": {"selector": sel},
                        "postcondition": {"text_present": "POST_OK:"},
                    })
                    self.assertEqual(len(received), 1, sel)
                    self.assertEqual(received[0]["qs"]["action"], [want], sel)

                # Same-origin iframe submit
                received.clear()
                mgr.call("navigate", {"owner": OWNER, "tab_id": tab, "url": f"{base}/same-iframe"})
                mgr.call("wait_for", {"owner": OWNER, "tab_id": tab, "postcondition": {"text_present": "Подключить"}, "timeout_ms": 3000})
                obs_if = mgr.call("observe", {"owner": OWNER, "tab_id": tab})
                if_btn = next(c for c in obs_if["controls"] if c["name"] == "Allow Access")
                mgr.call("act", {"owner": OWNER, "tab_id": tab, "operation": "click", "target": if_btn["locator"]})
                deadline = time.monotonic() + 3.0
                while not received and time.monotonic() < deadline:
                    time.sleep(0.05)
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["qs"]["action"], ["approve"])

                # JS guards: preventDefault, onsubmit with submitter, required constraint, <form method="dialog">, stopPropagation
                received.clear()
                mgr.call("navigate", {"owner": OWNER, "tab_id": tab, "url": f"{base}/js-guards"})
                mgr.call("act", {"owner": OWNER, "tab_id": tab, "operation": "click", "target": {"selector": "#b-prev"}})
                mgr.call("act", {"owner": OWNER, "tab_id": tab, "operation": "click", "target": {"selector": "#b-sub"}})
                mgr.call("act", {"owner": OWNER, "tab_id": tab, "operation": "click", "target": {"selector": "#b-req"}})
                mgr.call("act", {"owner": OWNER, "tab_id": tab, "operation": "click", "target": {"selector": "#b-dlg"}})
                ev_state = mgr.call("evaluate", {
                    "owner": OWNER,
                    "tab_id": tab,
                    "expression": "({log:window.__log, open:document.getElementById('dlg').open, ret:document.getElementById('dlg').returnValue})",
                })["value"]
                self.assertEqual(ev_state["log"], ["click-prev", "submit:js-ok:js-ok", "invalid"])
                self.assertFalse(ev_state["open"])
                self.assertEqual(ev_state["ret"], "dlg-ok")
                self.assertEqual(received, [])

                mgr.call("act", {
                    "owner": OWNER,
                    "tab_id": tab,
                    "operation": "click",
                    "target": {"selector": "#b-stop"},
                    "postcondition": {"text_present": "POST_OK:"},
                })
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["qs"]["action"], ["stop-ok"])

                # Fallback when HTMLFormElement.prototype.requestSubmit is absent & form.submit shadowed
                received.clear()
                mgr.call("navigate", {"owner": OWNER, "tab_id": tab, "url": f"{base}/fallback"})
                fb_res = mgr.call("act", {
                    "owner": OWNER,
                    "tab_id": tab,
                    "operation": "click",
                    "target": {"selector": "#b-fb"},
                    "postcondition": {"text_present": "POST_OK:"},
                })
                self.assertEqual(fb_res["detail"]["form_submit"], "protoSubmit")
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["qs"]["action"], ["approve"])

                # Press Enter submits even when <input name="requestSubmit"> shadows form.requestSubmit
                received.clear()
                mgr.call("navigate", {"owner": OWNER, "tab_id": tab, "url": f"{base}/consent"})
                p_res = mgr.call("act", {
                    "owner": OWNER,
                    "tab_id": tab,
                    "operation": "press",
                    "key": "Enter",
                    "target": {"selector": ".btn-approve"},
                    "postcondition": {"text_present": "POST_OK:"},
                })
                self.assertEqual(p_res["detail"], "form_submitted")
                self.assertEqual(len(received), 1)
                self.assertEqual(received[0]["qs"]["action"], ["approve"])
            finally:
                if mgr is not None:
                    mgr.shutdown()
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
