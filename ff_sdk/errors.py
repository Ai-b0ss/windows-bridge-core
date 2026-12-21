"""Zero-dependency error type shared across lazy-loaded ff_sdk modules."""
from __future__ import annotations

from typing import Any


class FFBridgeError(RuntimeError):
    """Structured error raised by ff_sdk operations."""

    def __init__(
        self,
        code: str,
        message: str,
        payload: dict[str, Any] | None = None,
        status: int | None = None,
    ) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.payload = payload or {}
        self.status = status
