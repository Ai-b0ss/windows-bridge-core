"""Fail-closed Desktop / Window / Hidden App wrapper (`ff.gui`)."""
from __future__ import annotations

from typing import Any

from .core import FFBridgeCore, FFBridgeError


class GuiClient:
    """Inspects windows & desktop mode; fails closed before foreground input unless dedicated."""

    def __init__(self, core: FFBridgeCore) -> None:
        self.core = core

    def desktop_mode(self) -> dict[str, Any]:
        """Return live desktop_mode_status (`coexist` vs `dedicated`)."""
        return self.core.desktop_mode()

    def is_dedicated(self) -> bool:
        st = self.desktop_mode()
        return str(st.get("mode", "")).lower() == "dedicated"

    def require_dedicated(self) -> dict[str, Any]:
        """Fail-closed guard: raises FFBridgeError if desktop mode is not `dedicated`."""
        st = self.desktop_mode()
        if str(st.get("mode", "")).lower() != "dedicated":
            raise FFBridgeError(
                "DESKTOP_MODE_NOT_DEDICATED",
                f"Foreground GUI input is blocked in desktop_mode={st.get('mode')!r}; "
                "use hidden Universal Hub / owner_chrome_hidden or request a dedicated Desktop Grant.",
                st,
            )
        return st

    def windows(self) -> Any:
        """List visible top-level desktop windows (read-only)."""
        return self.core.rpc("gui_list_windows")

    def screenshot(self, **kwargs: Any) -> Any:
        """Take a desktop/window screenshot via Bridge v3."""
        return self.core.rpc("gui_screenshot", kwargs)
