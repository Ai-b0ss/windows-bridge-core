"""Unified local event aggregator (`ff.events`) combining Telegram feed + workstation health."""
from __future__ import annotations

import time
from typing import Any


class EventsClient:
    """Non-blocking event-driven aggregator across local workstation bridges."""

    def __init__(self, sdk: Any) -> None:
        self._sdk = sdk

    def poll(
        self,
        *,
        after_tg_seq: int = 0,
        tg_limit: int = 30,
        include_health: bool = True,
    ) -> dict[str, Any]:
        """Collect new Telegram events + optional workstation health snapshot in 1 call."""
        payload: dict[str, Any] = {"ts": round(time.time(), 2)}
        try:
            tg_ev = self._sdk.tg.events(after_seq=after_tg_seq, limit=tg_limit, timeout=0.0)
            payload["tg"] = {
                "ok": True,
                "count": len(tg_ev.get("events", [])),
                "last_seq": tg_ev.get("last_seq", after_tg_seq),
                "events": tg_ev.get("events", []),
            }
        except Exception as exc:
            payload["tg"] = {"ok": False, "error": str(exc)}

        if include_health:
            health: dict[str, Any] = {}
            try:
                health["bridge_ok"] = bool(self._sdk.core.ping())
            except Exception as exc:
                health["bridge_ok"] = False
                health["bridge_error"] = str(exc)
            try:
                health["repl_running"] = self._sdk.repl.is_running()
            except Exception:
                health["repl_running"] = False
            try:
                health["k_free_gb"] = self._sdk.drive.disk_free_gb()
            except Exception:
                health["k_free_gb"] = None
            payload["health"] = health
        return payload
