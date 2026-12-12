"""Universal Hub client over local FF Windows Bridge (:39073/rpc -> op='hub')."""
from __future__ import annotations

import uuid
from typing import Any

from .core import FFBridgeCore, FFBridgeError


class HubSession:
    """Context-managed Universal Hub session with automatic cleanup on exit.

    Usage:
        with ff.hub.session(agent_id="my-agent", task_id="task-1") as s:
            plan = s.route_plan(surface="browser", capability="owner_profile_hidden")
            status = s.call("owner_chrome_hidden", {"command": "status"})
    """

    def __init__(
        self,
        hub: HubClient,
        *,
        agent_id: str = "ff-sdk",
        task_id: str | None = None,
    ) -> None:
        self.hub = hub
        self.agent_id = agent_id
        self.task_id = task_id or f"ffsdk-{uuid.uuid4().hex[:10]}"
        self.session_id: str | None = None
        self.open_result: dict[str, Any] | None = None
        self.close_result: dict[str, Any] | None = None

    def open(self) -> HubSession:
        res = self.hub.call_raw(
            "session_open",
            {"agent_id": self.agent_id, "task_id": self.task_id},
        )
        self.open_result = res
        self.session_id = res.get("session_id")
        if not self.session_id:
            raise FFBridgeError("HUB_SESSION_OPEN_FAILED", "session_open did not return session_id", res)
        return self

    def close(self, request_key: str | None = None) -> dict[str, Any]:
        if not self.session_id:
            return {"closed": True, "already_closed": True}
        sid = self.session_id
        rk = request_key or f"close-{sid}-{uuid.uuid4().hex[:8]}"
        res = self.hub.call_raw("session_close", {}, session_id=sid, request_key=rk)
        self.close_result = res
        self.session_id = None
        return res

    def __enter__(self) -> HubSession:
        return self.open()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self.session_id:
            try:
                self.close()
            except Exception:
                pass

    def _require_session(self) -> str:
        if not self.session_id:
            raise FFBridgeError("HUB_SESSION_NOT_OPEN", "HubSession is not open; use `with ff.hub.session(...) as s:`")
        return self.session_id

    def call(
        self,
        op: str,
        args: dict[str, Any] | None = None,
        *,
        request_key: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        sid = self._require_session()
        return self.hub.call_raw(op, args or {}, session_id=sid, request_key=request_key, timeout=timeout)

    def status(self) -> dict[str, Any]:
        return self.call("session_status")

    def heartbeat(self) -> dict[str, Any]:
        return self.call("session_heartbeat")

    def route_plan(
        self,
        surface: str = "browser",
        capability: str = "owner_profile_hidden",
        **extra: Any,
    ) -> dict[str, Any]:
        payload = {"surface": surface, "capability": capability, **extra}
        return self.call("route_plan", payload)

    def app_discover(self, app: str) -> dict[str, Any]:
        return self.call("app_discover", {"app": app})

    def app_open(self, app: str, *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        rk = request_key or f"app-open-{uuid.uuid4().hex[:10]}"
        return self.call("app_open", {"app": app, **kwargs}, request_key=rk)

    def app_windows(self, app_id: str | None = None) -> dict[str, Any]:
        args = {"app_id": app_id} if app_id else {}
        return self.call("app_windows", args)

    def app_observe(self, app_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.call("app_observe", {"app_id": app_id, **kwargs})

    def app_find(self, app_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.call("app_find", {"app_id": app_id, **kwargs})

    def app_act(self, app_id: str, *, request_key: str | None = None, **kwargs: Any) -> dict[str, Any]:
        rk = request_key or f"app-act-{uuid.uuid4().hex[:10]}"
        return self.call("app_act", {"app_id": app_id, **kwargs}, request_key=rk)

    def app_close(self, app_id: str, *, request_key: str | None = None) -> dict[str, Any]:
        rk = request_key or f"app-close-{uuid.uuid4().hex[:10]}"
        return self.call("app_close", {"app_id": app_id}, request_key=rk)


class HubClient:
    """Client for FF Universal Hub via local Bridge loopback."""

    def __init__(self, core: FFBridgeCore) -> None:
        self.core = core

    def call_raw(
        self,
        op: str,
        args: dict[str, Any] | None = None,
        *,
        session_id: str | None = None,
        request_key: str | None = None,
        timeout: float | None = None,
    ) -> Any:
        hub_payload: dict[str, Any] = {"op": op, "args": args if args is not None else {}}
        if session_id:
            hub_payload["session_id"] = session_id
        if request_key:
            hub_payload["request_key"] = request_key
        return self.core.rpc("hub", hub_payload, timeout=timeout)

    def capabilities(self) -> dict[str, Any]:
        return self.call_raw("capabilities", {})

    def session(self, agent_id: str = "ff-sdk", task_id: str | None = None) -> HubSession:
        return HubSession(self, agent_id=agent_id, task_id=task_id)
