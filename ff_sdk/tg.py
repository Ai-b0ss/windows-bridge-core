"""Telegram Bridge v2 proxy (`ff.tg`) wrapping K:\\AgentInfra\\TelegramBridge\\tg_sdk.py."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
from typing import Any

from .core import FFBridgeError

DEFAULT_TG_BRIDGE_DIR = Path(r"K:\AgentInfra\TelegramBridge")


class TgProxy:
    """Lazy-loaded proxy to the live TelegramBridgeClient in K:\\AgentInfra\\TelegramBridge\\tg_sdk.py.

    Exposes full FreeHand Telegram API:
        ff.tg.status(), ff.tg.dialogs(), ff.tg.messages(), ff.tg.search(),
        ff.tg.sql(...), ff.tg.batch([...]), ff.tg.transcribe(...),
        ff.tg.events(...), ff.tg.mtproto(...), ff.tg.send(...), etc.
    """

    def __init__(self, base_dir: str | Path | None = None, client: Any | None = None) -> None:
        self._base_dir = Path(base_dir) if base_dir else Path(os.environ.get("TG_BRIDGE_DIR", str(DEFAULT_TG_BRIDGE_DIR)))
        self._client = client

    def _load(self) -> Any:
        if self._client is not None:
            return self._client
        sdk_path = self._base_dir / "tg_sdk.py"
        if not sdk_path.is_file():
            raise FFBridgeError(
                "TG_SDK_NOT_FOUND",
                f"Telegram Bridge SDK not found at {sdk_path}",
            )
        spec = importlib.util.spec_from_file_location("_ff_tg_sdk", str(sdk_path))
        if spec is None or spec.loader is None:
            raise FFBridgeError("TG_SDK_LOAD_ERROR", f"Cannot load spec from {sdk_path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        client_cls = getattr(mod, "TelegramBridgeClient")
        self._client = client_cls(base_dir=self._base_dir)
        return self._client

    def __getattr__(self, name: str) -> Any:
        return getattr(self._load(), name)

    def __repr__(self) -> str:
        return f"TgProxy(base_dir={str(self._base_dir)!r}, loaded={self._client is not None})"
