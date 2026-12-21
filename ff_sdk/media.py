"""Zero-limit Media Bridge for Gemini App multimodal inspection via DriveFS (`_MediaBridge`).

Stages any local image, audio, video, or PDF from <YOUR_WINDOWS_HOSTNAME> into the synced
Google Drive folder `_MediaBridge` (ID: 1kwYaIhrKkI4l4PT82NRFaPnE2g-kQLA6) so
Gemini App can fetch it via `drive:download_file_content` and open it natively with
`view_file` (zero base64 token bloat, supports image/audio/video/PDF up to 100 MB).
"""
from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

MEDIA_BRIDGE_DIR = Path(r"G:\Мой диск\Politikom_Audio\_MediaBridge")
MEDIA_BRIDGE_FOLDER_ID = "1kwYaIhrKkI4l4PT82NRFaPnE2g-kQLA6"

_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_STAGED_PREFIX_RE = re.compile(r"^\d{10,}_[0-9a-f]{8}_")


def _safe_name(name: str) -> str:
    stem = Path(name).stem
    ext = Path(name).suffix.lower()
    cleaned = _SAFE_RE.sub("_", stem).strip("._") or "media"
    return f"{cleaned[:64]}{ext}"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class MediaClient:
    """Stage local or Telegram media into DriveFS `_MediaBridge` for native Gemini viewing."""

    def __init__(self, tg: Any | None = None, stage_dir: Path | None = None) -> None:
        self._tg = tg
        self.stage_dir = stage_dir or MEDIA_BRIDGE_DIR
        self.drive_folder_id = MEDIA_BRIDGE_FOLDER_ID

    def _ensure_dir(self) -> Path:
        self.stage_dir.mkdir(parents=True, exist_ok=True)
        return self.stage_dir

    def cleanup(self, max_age_hours: float = 24.0) -> dict[str, Any]:
        if not self.stage_dir.exists():
            return {"removed": 0, "freed_bytes": 0}
        cutoff = time.time() - max(0.0, float(max_age_hours)) * 3600.0
        removed = 0
        freed = 0
        for p in self.stage_dir.iterdir():
            if not p.is_file() or not _STAGED_PREFIX_RE.match(p.name):
                continue
            try:
                st = p.stat()
                if st.st_mtime < cutoff:
                    size = st.st_size
                    p.unlink()
                    removed += 1
                    freed += size
            except OSError:
                pass
        return {"removed": removed, "freed_bytes": freed}

    def list(self) -> list[dict[str, Any]]:
        if not self.stage_dir.exists():
            return []
        items = []
        for p in sorted(self.stage_dir.iterdir(), key=lambda x: x.stat().st_mtime if x.is_file() else 0, reverse=True):
            if p.is_file():
                st = p.stat()
                items.append({
                    "name": p.name,
                    "path": str(p),
                    "size_bytes": st.st_size,
                    "mtime": int(st.st_mtime),
                })
        return items

    def stage(
        self,
        path: str | os.PathLike[str],
        *,
        ttl_hours: float = 24.0,
        prune: bool = True,
    ) -> dict[str, Any]:
        src = Path(path)
        if not src.is_file():
            raise FileNotFoundError(f"MEDIA_NOT_FOUND: {src}")
        target_dir = self._ensure_dir()
        if prune and ttl_hours > 0:
            self.cleanup(max_age_hours=ttl_hours)

        sha = _sha256_file(src)
        ts = int(time.time())
        staged_name = f"{ts}_{sha[:8]}_{_safe_name(src.name)}"
        dst = target_dir / staged_name
        tmp = target_dir / f".{staged_name}.tmp.{os.getpid()}_{time.time_ns()}"
        try:
            shutil.copy2(src, tmp)
            os.replace(tmp, dst)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        size = dst.stat().st_size
        mime = mimetypes.guess_type(src.name)[0] or "application/octet-stream"
        return {
            "ok": True,
            "staged_name": staged_name,
            "staged_path": str(dst),
            "drive_folder_id": self.drive_folder_id,
            "size_bytes": size,
            "mime": mime,
            "sha256": sha,
            "source_path": str(src),
        }

    def stage_tg(
        self,
        chat: int | str,
        msg_id: int,
        *,
        max_mb: float = 2048.0,
        ttl_hours: float = 24.0,
    ) -> dict[str, Any]:
        if self._tg is None:
            raise RuntimeError("TgProxy not attached to MediaClient")
        dl = self._tg.call("download_media", chat=chat, msg_id=int(msg_id), max_mb=max_mb)
        local_path = dl.get("local_path") if isinstance(dl, dict) else None
        if not local_path:
            raise RuntimeError(f"TG_DOWNLOAD_NO_PATH: {dl}")
        staged = self.stage(local_path, ttl_hours=ttl_hours)
        staged["tg"] = {"chat_id": dl.get("chat_id"), "msg_id": dl.get("msg_id"), "source": dl.get("source")}
        return staged
