from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime" / "bridge-v3"))

import cua_chrome_flash as flash
from cua_desktop_identity import DesktopIdentityError
from cua_owner_chrome_secondary import OwnerChromeHiddenSecondaryManager, OwnerChromeSecondaryError
from cua_physical_runtime import PhysicalRuntimeError
from ff_hub import Hub, HubError
from ff_hub_rpc import HubGateway, HubGatewayError


TAB = "A" * 32
OTHER_TAB = "B" * 32
ARGS = {
    "agent_id": "agent", "task_id": "task", "mode_generation": 1,
    "target_hwnd": 10, "host": "login.example.test", "click": [20, 30],
}


class FlashTests(unittest.TestCase):
    def setUp(self):
        self.args = dict(ARGS)
        self.now, self.front, self.state, self.epoch = 0.0, 20, "minimized", 7
        self.position = (1, 2)
        self.events = []
        self.win = Mock()
        self.win.foreground.side_effect = lambda: self.front
        self.win.identity.side_effect = lambda hwnd: (hwnd, hwnd + 100, 1)
        self.win.state.side_effect = lambda hwnd: self.state
        self.win.window_class.return_value = "Chrome_WidgetWin_1"
        self.win.cursor.side_effect = lambda: self.position
        self.win.point_matches.return_value = True
        self.win.expose.side_effect = self.expose
        self.win.caption_activation_point.side_effect = PhysicalRuntimeError("ACTIVATION_CAPTION_UNAVAILABLE")
        self.win.restore_window.side_effect = self.restore_window
        self.win.restore_foreground.side_effect = self.restore_focus
        self.probe = Mock(side_effect=self.probe_target)
        self.toast = Mock(side_effect=lambda host: self.events.append(("toast", self.now)))
        self.notify = Mock(return_value=True)
        self.desktop = Mock()
        self.guard = Mock()
        self.owner = Mock()
        self.sender = Mock(side_effect=self.send)

    def expose(self, hwnd, state):
        self.events.append(("expose", self.now))
        self.front, self.state = hwnd, "visible"

    def restore_window(self, hwnd, state):
        self.events.append(("window", state))
        self.state = state

    def restore_focus(self, hwnd):
        self.events.append(("foreground", hwnd))
        self.front = hwnd

    def send(self, kind, x, y):
        self.events.append((kind, (x, y)))
        self.position = (x, y)

    @staticmethod
    def probe_target(pid, tab, *, active):
        return {"password_autofilled": True} if active else {"target_id": tab or TAB}

    def sleep(self, seconds):
        self.now += seconds

    def execute(self):
        return flash.flash(self.args, flash.parse_request(self.args), win=self.win, probe=self.probe,
                           check=self.guard, owner_check=self.owner, input_epoch=lambda: self.epoch,
                           send=self.sender, toast=self.toast, notify=self.notify, desktop=self.desktop,
                           clock=lambda: self.now, sleep=self.sleep)

    def test_toast_then_flash_click_and_restore(self):
        self.args.update(submit_click=[60, 70])
        result = self.execute()
        self.assertEqual(self.events, [
            ("toast", 0), ("expose", 2.5), ("mouse_click_at", (20, 30)),
            ("mouse_click_at", (60, 70)),
            ("foreground", 20), ("window", "minimized"), ("mouse_move_at", (1, 2)),
        ])
        self.win.point_matches.assert_any_call(10, [60, 70])
        self.assertTrue(result["context_restored"])
        self.assertTrue(result["submit_click_sent"])
        self.assertLessEqual(result["visible_ms"], 500)

    def test_locked_desktop_and_unavailable_toast_abort_before_exposure(self):
        self.desktop.side_effect = flash.FlashError("CHROME_FLASH_DESKTOP_UNAVAILABLE")
        with self.assertRaisesRegex(flash.FlashError, "CHROME_FLASH_DESKTOP_UNAVAILABLE"):
            self.execute()
        self.toast.assert_not_called()
        self.probe.assert_not_called()
        self.desktop.side_effect = None
        self.toast.side_effect = flash.FlashError("CHROME_FLASH_TOAST_UNAVAILABLE")
        with self.assertRaisesRegex(flash.FlashError, "CHROME_FLASH_TOAST_UNAVAILABLE"):
            self.execute()
        self.win.expose.assert_not_called()

    def test_owner_stop_during_warning_aborts(self):
        def stop():
            if self.now >= 1:
                raise flash.FlashError("OWNER_STOPPED")
        self.guard.side_effect = stop
        with self.assertRaisesRegex(flash.FlashError, "OWNER_STOPPED"):
            self.execute()
        self.win.expose.assert_not_called()
        self.sender.assert_not_called()

    def test_wrong_active_tab_rolls_back_without_click(self):
        self.state = "hidden"
        self.probe.side_effect = [{"target_id": TAB}, flash.FlashError("CHROME_FLASH_TAB_NOT_ACTIVE")]
        with self.assertRaisesRegex(flash.FlashError, "CHROME_FLASH_TAB_NOT_ACTIVE"):
            self.execute()
        self.assertEqual((self.front, self.state), (20, "hidden"))
        self.sender.assert_not_called()

    def test_uncertain_send_restores_context_and_is_not_retryable(self):
        def broken_send(kind, x, y):
            self.send(kind, x, y)
            if kind == "mouse_click_at":
                raise flash.FlashError("SENDINPUT_OUTCOME_UNKNOWN", retry_safe=False)
        self.sender.side_effect = broken_send
        with self.assertRaisesRegex(flash.FlashError, "SENDINPUT_OUTCOME_UNKNOWN") as raised:
            self.execute()
        self.assertTrue(raised.exception.details["input_attempted"])
        self.assertFalse(raised.exception.details["retry_safe"])
        self.assertEqual((self.front, self.state, self.position), (20, "minimized", (1, 2)))

    def test_submit_refused_without_autofill_signal(self):
        self.args["submit_click"] = [60, 70]
        self.probe.side_effect = lambda pid, tab, active: (
            {"password_autofilled": False} if active else {"target_id": TAB})
        with self.assertRaisesRegex(flash.FlashError, "CHROME_FLASH_AUTOFILL_UNCONFIRMED") as raised:
            self.execute()
        self.assertEqual(raised.exception.details["clicks_sent"], ["click"])
        self.assertEqual((self.front, self.state), (20, "minimized"))

    def test_owner_takeover_never_rewinds_cursor_or_focus(self):
        def owner_move(kind, x, y):
            self.epoch += 1
            self.position, self.front = (50, 50), 30
        self.sender.side_effect = owner_move
        self.args["submit_click"] = [60, 70]
        with self.assertRaisesRegex(flash.FlashError, "OWNER_ACTIVE"):
            self.execute()
        self.assertEqual((self.front, self.state, self.position), (30, "minimized", (50, 50)))
        self.sender.assert_called_once_with("mouse_click_at", 20, 30)

    def test_lock_during_flash_still_hides_the_exact_window(self):
        def lock(kind, x, y):
            self.send(kind, x, y)
            self.desktop.side_effect = flash.FlashError("CHROME_FLASH_DESKTOP_UNAVAILABLE")
        self.sender.side_effect = lock
        with self.assertRaisesRegex(flash.FlashError, "CHROME_FLASH_RESTORE_INCOMPLETE") as raised:
            self.execute()
        self.assertNotIn("window", raised.exception.details["cleanup_errors"])
        self.assertEqual(self.state, "minimized")
        self.sender.assert_called_once_with("mouse_click_at", 20, 30)

    def test_focus_refusal_is_bounded_and_restores_window(self):
        self.win.expose.side_effect = lambda hwnd, before: setattr(self, "state", "visible")
        with self.assertRaisesRegex(flash.FlashError, "CHROME_FLASH_FOCUS_NOT_GRANTED") as raised:
            self.execute()
        self.assertLess(raised.exception.details["visible_ms"], 500)
        self.assertEqual(self.state, "minimized")
        self.sender.assert_not_called()

    def test_native_caption_is_only_used_when_direct_focus_fails(self):
        self.win.expose.side_effect = lambda hwnd, before: setattr(self, "state", "visible")
        self.win.caption_activation_point.side_effect = None
        self.win.caption_activation_point.return_value = (7, 8)

        def send(kind, x, y):
            self.send(kind, x, y)
            if (x, y) == (7, 8):
                self.front = 10

        self.sender.side_effect = send
        self.assertEqual(self.execute()["clicks_sent"], ["activate", "click"])
        self.assertEqual((self.front, self.state, self.position), (20, "minimized", (1, 2)))

    def test_invalid_args_and_inputs_do_not_reach_desktop(self):
        for update in ({"host": "https://login.example.test"}, {"warn_ms": 0}, {"click": [True, 1]},
                       {"password": "forbidden"}, {"target_id": ""}):
            with self.subTest(update=update), self.assertRaises(flash.FlashError):
                flash.parse_request({**self.args, **update})

    def test_input_desktop_mismatch_is_structured(self):
        with patch.object(flash, "require_input_desktop", side_effect=DesktopIdentityError(
                "PHYSICAL_INPUT_DESKTOP_MISMATCH")):
            with self.assertRaisesRegex(flash.FlashError, "CHROME_FLASH_DESKTOP_UNAVAILABLE"):
                flash.require_interactive()

    def test_native_hit_test_accepts_transparent_renderer_only_in_exact_window(self):
        win = object.__new__(flash.ChromeFlashWindows)
        win.user32 = Mock()
        win.window_class = Mock(side_effect=lambda hwnd: {
            10: "Chrome_WidgetWin_1", 11: "Chrome_RenderWidgetHostHWND",
        }[hwnd])
        win.user32.WindowFromPoint.return_value = 10
        win.user32.GetAncestor.return_value = 10
        win.user32.ScreenToClient.return_value = True
        win.user32.ChildWindowFromPointEx.return_value = 11
        self.assertTrue(win.point_matches(10, (20, 30)))
        win.user32.GetAncestor.return_value = 12
        self.assertFalse(win.point_matches(10, (20, 30)))

    def test_toast_child_is_no_window_with_timeout(self):
        with (
            patch.object(flash.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True),
            patch.object(flash.subprocess, "run") as run,
        ):
            flash.show_toast(ARGS["host"])
        argv = run.call_args.args[0]
        options = run.call_args.kwargs
        self.assertIn("Hidden", argv)
        self.assertEqual(options["creationflags"], 0x08000000)
        self.assertEqual(options["stdout"], subprocess.DEVNULL)
        self.assertEqual(options["timeout"], 4)
        self.assertIn(ARGS["host"], options["env"]["FF_CHROME_FLASH_TOAST_TEXT"])


class ChromeProbeTests(unittest.TestCase):
    def setUp(self):
        self.manager = OwnerChromeHiddenSecondaryManager()
        self.manager._verified_info = {"default_browser_context_id": "ctx", "pid": 110, "cdp_generation": 1}
        self.cdp = Mock(_lock=threading.RLock(), generation=1)
        self.cdp.connected.return_value = True
        self.cdp.send.side_effect = self.send
        self.manager._cdp = self.cdp
        self.focused = True
        self.windowless = False
        self.host = ARGS["host"]
        self.context = "ctx"

    def info(self, target_id):
        target_type = "other" if self.windowless or target_id == OTHER_TAB else "page"
        return {"type": target_type, "browserContextId": self.context, "url": "https://" + self.host,
                "targetId": target_id}

    def send(self, method, params, **kwargs):
        if method == "Target.getTargetInfo":
            return {"targetInfo": self.info(params["targetId"])}
        if method == "Target.getTargets":
            return {"targetInfos": [self.info(TAB), self.info(OTHER_TAB)]}
        if method == "Browser.getWindowForTarget":
            if self.windowless or params["targetId"] == OTHER_TAB:
                raise OwnerChromeSecondaryError("OWNER_CHROME_CDP_REJECTED", "no window")
            return {"windowId": 2}
        if method == "Target.attachToTarget":
            return {"sessionId": "session"}
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "frame"}}}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": 3}
        if method == "Runtime.evaluate":
            self.assertNotIn(".value", params["expression"])
            self.assertNotIn("outerHTML", params["expression"])
            return {"result": {"value": {
                "expectedOrigin": True, "active": self.focused, "passwordAutofilled": True,
            }}}
        if method == "Target.detachFromTarget":
            return {}
        self.fail(f"unexpected CDP call {method}")

    def probe(self, target_id=TAB, active=False, pid=110):
        return self.manager.flash_probe(target_id=target_id, host=ARGS["host"], pid=pid, active=active)

    def test_unique_visible_candidate_ignores_windowless_tab(self):
        self.assertEqual(self.probe(target_id=None), {"target_id": TAB})
        self.assertEqual(self.probe(active=True), {"password_autofilled": True})

    def test_windowless_never_attaches_or_triggers_input(self):
        self.windowless = True
        with self.assertRaisesRegex(OwnerChromeSecondaryError, "CHROME_FLASH_TARGET_WINDOWLESS"):
            self.probe(active=True)
        self.assertEqual([call.args[0] for call in self.cdp.send.call_args_list],
                         ["Target.getTargetInfo", "Browser.getWindowForTarget"])

    def test_unfocused_target_rejected_and_detached(self):
        self.focused = False
        with self.assertRaisesRegex(OwnerChromeSecondaryError, "CHROME_FLASH_TAB_NOT_ACTIVE"):
            self.probe(active=True)
        self.assertEqual(self.cdp.send.call_args.args[0], "Target.detachFromTarget")

    def test_pid_profile_and_host_are_pinned(self):
        with self.assertRaisesRegex(OwnerChromeSecondaryError, "CHROME_FLASH_CDP_NOT_VERIFIED"):
            self.probe(pid=999)
        self.cdp.send.assert_not_called()
        self.cdp.generation = 2
        with self.assertRaisesRegex(OwnerChromeSecondaryError, "CHROME_FLASH_CDP_NOT_VERIFIED"):
            self.probe()
        self.cdp.generation = 1
        self.context = "other-profile"
        with self.assertRaisesRegex(OwnerChromeSecondaryError, "CHROME_FLASH_TARGET_NOT_IN_VERIFIED_PROFILE"):
            self.probe()
        self.context, self.host = "ctx", "different.example.test"
        with self.assertRaisesRegex(OwnerChromeSecondaryError, "CHROME_FLASH_TARGET_HOST_CHANGED"):
            self.probe()


class ExposureTests(unittest.TestCase):
    def test_hub_gateway_rejects_local_probe(self):
        gateway = HubGateway(Path("unused"))
        with patch.object(gateway, "discovery", return_value={"enabled": True}):
            with self.assertRaisesRegex(HubGatewayError, "HUB_OP_LOCAL_ONLY"):
                gateway.call({"op": "owner_chrome_flash_probe", "args": {}})

    def test_scoped_entry_or_stable_principal_cannot_probe(self):
        hub = Mock(state_dir=Path("unused"))
        request = {"op": "owner_chrome_flash_probe", "args": {}}
        with patch("ff_hub.verify_gateway_request", return_value=None):
            with self.assertRaisesRegex(HubError, "ENTRY_SCOPE_DENIED"):
                Hub.dispatch(hub, request, check_access=Mock())
        with patch("ff_hub.verify_gateway_request", return_value="bridge-chatgpt-connector"):
            with self.assertRaisesRegex(HubError, "ENTRY_SCOPE_DENIED"):
                Hub.dispatch(hub, request)
        hub.owner_chrome_secondary.flash_probe.assert_not_called()


if __name__ == "__main__":
    unittest.main()
