"""Ergonomic FreeHand hidden-Chrome, site_read & ARIA distillation client over Universal Hub."""
from __future__ import annotations

import uuid
from typing import Any

from .hub import HubClient, HubSession


def distill_observe_payload(raw: dict[str, Any], *, max_items: int = 60, max_text_chars: int = 2000) -> dict[str, Any]:
    """Compress verbose Chrome observe/read output into a compact ARIA/actionable digest (~80-90% smaller)."""
    items_src = (
        raw.get("controls")
        or raw.get("elements")
        or raw.get("items")
        or raw.get("interactive")
        or raw.get("nodes")
        or []
    )
    compact_lines: list[str] = []
    for idx, el in enumerate(items_src[:max_items], 1):
        if not isinstance(el, dict):
            continue
        role = el.get("role") or el.get("tag") or "el"
        name = (el.get("name") or el.get("text") or el.get("label") or el.get("ariaLabel") or "").strip()
        if len(name) > 80:
            name = name[:77] + "..."
        ref = el.get("ref") or el.get("id") or el.get("selector") or ""
        ref_part = f" ({ref})" if ref else ""
        compact_lines.append(f"[{idx}] {role} \"{name}\"{ref_part}")

    raw_text = str(raw.get("text") or raw.get("markdown") or raw.get("body_text") or "").strip()
    if len(raw_text) > max_text_chars:
        raw_text = raw_text[:max_text_chars] + "...[truncated]"

    return {
        "url": raw.get("url"),
        "title": raw.get("title"),
        "snapshot": raw.get("snapshot"),
        "generation": raw.get("generation"),
        "total_elements": len(items_src),
        "shown_elements": len(compact_lines),
        "aria_map": "\n".join(compact_lines),
        "text_excerpt": raw_text,
    }


class ChromeSession:
    """Context-managed hidden owner-Chrome session (zero visible window interference)."""

    def __init__(
        self,
        hub: HubClient,
        *,
        agent_id: str = "ff-sdk-chrome",
        task_id: str | None = None,
    ) -> None:
        self._hub_session = HubSession(hub, agent_id=agent_id, task_id=task_id)

    @property
    def session_id(self) -> str | None:
        return self._hub_session.session_id

    def __enter__(self) -> ChromeSession:
        self._hub_session.open()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._hub_session.__exit__(exc_type, exc, tb)

    def _cmd(
        self,
        command: str,
        *,
        mutating: bool = False,
        request_key: str | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        rk = request_key or (f"chr-{command}-{uuid.uuid4().hex[:10]}" if mutating else None)
        return self._hub_session.call(
            "owner_chrome_hidden",
            {"command": command, **kwargs},
            request_key=rk,
            timeout=timeout,
        )

    def preflight(self) -> dict[str, Any]:
        return self._cmd("preflight")

    def status(self) -> dict[str, Any]:
        return self._cmd("status")

    def list_tabs(self) -> dict[str, Any]:
        return self._cmd("list")

    def route_plan(self, capability: str = "owner_profile_hidden", **extra: Any) -> dict[str, Any]:
        return self._hub_session.route_plan(surface="browser", capability=capability, **extra)

    @staticmethod
    def _resolve_tid(target_id: str | dict[str, Any]) -> str:
        if isinstance(target_id, dict):
            tid = target_id.get("tab_id") or target_id.get("target_id")
            if isinstance(tid, str) and tid:
                return tid
        return str(target_id)

    def read(self, target_id: str | dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self._cmd("read", target_id=self._resolve_tid(target_id), **kwargs)

    def observe(self, target_id: str | dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self._cmd("observe", target_id=self._resolve_tid(target_id), **kwargs)

    def observe_compact(self, target_id: str | dict[str, Any], *, max_items: int = 60, max_text_chars: int = 2000, **kwargs: Any) -> dict[str, Any]:
        """Observe a hidden tab and distill its DOM/ARIA tree locally before returning to the LLM."""
        raw = self.observe(target_id, **kwargs)
        return distill_observe_payload(raw, max_items=max_items, max_text_chars=max_text_chars)

    def wait_for(self, target_id: str | dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self._cmd("wait_for", target_id=self._resolve_tid(target_id), **kwargs)

    def screenshot(self, target_id: str | dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        return self._cmd("screenshot", target_id=self._resolve_tid(target_id), **kwargs)

    def open(self, url: str, *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return self._cmd("open", mutating=True, request_key=request_key, url=url, **kwargs)

    def navigate(self, target_id: str | dict[str, Any], url: str, *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return self._cmd("navigate", mutating=True, request_key=request_key, target_id=self._resolve_tid(target_id), url=url, **kwargs)

    def reload(self, target_id: str | dict[str, Any], *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return self._cmd("reload", mutating=True, request_key=request_key, target_id=self._resolve_tid(target_id), **kwargs)

    def act(self, target_id: str | dict[str, Any], *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return self._cmd("act", mutating=True, request_key=request_key, target_id=self._resolve_tid(target_id), **kwargs)

    def copy(self, target_id: str | dict[str, Any], *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        """Copy selection (or active editor content) into hidden-Chrome virtual clipboard and return it."""
        return self.act(target_id, action="copy", request_key=request_key, **kwargs)

    def paste(self, target_id: str | dict[str, Any], text: str | None = None, *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        """Paste text (or hidden-Chrome virtual clipboard contents) into the focused/target element."""
        extra = dict(kwargs)
        if text is not None:
            extra["value"] = text
        return self.act(target_id, action="paste", request_key=request_key, **extra)

    def clipboard_read(self, target_id: str | dict[str, Any], *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        """Read the isolated hidden-Chrome virtual clipboard."""
        return self.act(target_id, action="clipboard_read", request_key=request_key, **kwargs)

    def clipboard_write(self, target_id: str | dict[str, Any], text: str, *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        """Write text into the isolated hidden-Chrome virtual clipboard."""
        return self.act(target_id, action="clipboard_write", value=text, request_key=request_key, **kwargs)

    def close_tab(self, target_id: str | dict[str, Any], *, request_key: str | None = None) -> dict[str, Any]:
        return self._cmd("close", mutating=True, request_key=request_key, target_id=self._resolve_tid(target_id))

    def site_read(self, url: str, *, command: str = "read", **kwargs: Any) -> dict[str, Any]:
        return self._hub_session.call("site_read", {"command": command, "url": url, **kwargs})


class ChromeClient:
    """Entry point for hidden owner Chrome (`ff.chrome`)."""

    def __init__(self, hub: HubClient) -> None:
        self.hub = hub

    def session(self, agent_id: str = "ff-sdk-chrome", task_id: str | None = None) -> ChromeSession:
        return ChromeSession(self.hub, agent_id=agent_id, task_id=task_id)

    def status(self) -> dict[str, Any]:
        with self.session(agent_id="ff-sdk-status") as c:
            return c.status()

    def preflight(self) -> dict[str, Any]:
        with self.session(agent_id="ff-sdk-preflight") as c:
            return c.preflight()

    def site_read(self, url: str, **kwargs: Any) -> dict[str, Any]:
        with self.session(agent_id="ff-sdk-siteread") as c:
            return c.site_read(url, **kwargs)


def session(agent_id: str = "ff-sdk-chrome", task_id: str | None = None) -> ChromeSession:
    """Module-level shortcut so both `from ff_sdk import ff` and `import ff_sdk as ff` work."""
    from . import ff
    return ff.chrome.session(agent_id=agent_id, task_id=task_id)
