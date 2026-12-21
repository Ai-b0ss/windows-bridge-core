"""FF SDK Skydive Client — 1-call multi-step hidden GUI macro runner (:39097)."""
from __future__ import annotations

import json
import urllib.request
from typing import Any


class SkydiveClient:
    def __init__(self, base_url: str = "http://127.0.0.1:39097", worker_url: str = "http://127.0.0.1:39096") -> None:
        self.base_url = base_url.rstrip("/")
        self.worker_url = worker_url.rstrip("/")

    def _req(self, url: str, payload: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
        if payload is None:
            req = urllib.request.Request(url, method="GET")
        else:
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                method="POST",
                headers={"Content-Type": "application/json"},
            )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))

    def health(self) -> dict[str, Any]:
        return self._req(f"{self.base_url}/health", timeout=3.0)

    def uia(self, hwnd: int | None = None) -> dict[str, Any]:
        q = f"?hwnd={int(hwnd)}" if hwnd else ""
        return self._req(f"{self.worker_url}/uia_elements{q}", timeout=5.0)

    def run(
        self,
        steps: list[dict[str, Any]],
        *,
        stop_on_error: bool = True,
        include_final_image: bool = False,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        return self._req(
            f"{self.base_url}/skydive/run",
            {
                "steps": steps,
                "stop_on_error": stop_on_error,
                "include_final_image": include_final_image,
            },
            timeout=timeout,
        )

    def cancel(self, reason: str = "ff_sdk_cancel") -> dict[str, Any]:
        return self._req(f"{self.base_url}/broker/cancel", {"reason": reason}, timeout=3.0)
