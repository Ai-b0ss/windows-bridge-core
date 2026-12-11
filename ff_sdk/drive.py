"""Direct Google Drive streaming client (`ff.drive`) over K:\\AgentInfra\\GoogleDriveDirect."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .core import FFBridgeError
from .shell import ShellClient

DEFAULT_DRIVE_DIR = Path(r"K:\AgentInfra\GoogleDriveDirect")
VERIFIED_RE = re.compile(r"^VERIFIED\s+(\S+)\s+([0-9a-fA-F]{32})\s*$", re.MULTILINE)
PROJECT_RE = re.compile(r"^[\w.-]{1,40}$")
SUFFIX_RE = re.compile(r"^\.[\w.]{1,20}$")


@dataclass(frozen=True)
class DriveUploadReceipt:
    remote_path: str
    md5: str
    raw_output: str

    def to_dict(self) -> dict[str, Any]:
        return {"verified": True, "remote_path": self.remote_path, "md5": self.md5}


class DriveClient:
    """Zero-cache streaming Google Drive client (5 TB Google One via rclone direct API).

    Never reads, prints, or copies `%APPDATA%\\rclone\\agent-drive.conf`.
    Enforces `exit_code == 0` + `VERIFIED <remote_path> <md5>` on every upload.
    """

    def __init__(
        self,
        base_dir: str | Path | None = None,
        shell: ShellClient | None = None,
    ) -> None:
        self.base_dir = Path(base_dir) if base_dir else Path(os.environ.get("FF_DRIVE_DIR", str(DEFAULT_DRIVE_DIR)))
        self.shell = shell or ShellClient(default_timeout=120.0)

    @property
    def upload_cmd(self) -> Path:
        return self.base_dir / "upload.cmd"

    @property
    def rclone_exe(self) -> Path:
        return self.base_dir / "rclone.exe"

    @staticmethod
    def _parse_verified(stdout: str, stderr: str, returncode: int) -> DriveUploadReceipt:
        combined = f"{stdout}\n{stderr}"
        if "403" in combined and ("RATE_LIMIT" in combined.upper() or "rateLimitExceeded" in combined):
            raise FFBridgeError("CLOUD_RATE_LIMIT", "Google Drive API returned 403 rate limit", {"stderr": stderr[:500]})
        if returncode != 0:
            raise FFBridgeError(
                "DRIVE_UPLOAD_FAILED",
                f"upload.cmd exited with code {returncode}: {(stderr or stdout).strip()[:500]}",
                {"returncode": returncode},
            )
        m = VERIFIED_RE.search(stdout)
        if not m:
            raise FFBridgeError(
                "DRIVE_UNVERIFIED",
                f"upload.cmd exited 0 without VERIFIED receipt: {stdout.strip()[:300]}",
            )
        return DriveUploadReceipt(remote_path=m.group(1), md5=m.group(2).lower(), raw_output=stdout.strip())

    def disk_free_gb(self, path: str = r"K:\\") -> float:
        """Return free disk space in GiB (respect >= 12 GiB policy on K:)."""
        usage = shutil.disk_usage(path)
        return round(usage.free / (1024 ** 3), 2)

    def about(self, timeout: float = 30.0) -> dict[str, Any]:
        """Query Google Drive quota via `upload.cmd about` (zero visible console)."""
        res = self.shell.run([str(self.upload_cmd), "about"], timeout=timeout)
        if not res.ok:
            raise FFBridgeError("DRIVE_ABOUT_FAILED", res.stderr.strip() or res.stdout.strip())
        parsed: dict[str, str] = {}
        for line in res.stdout.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                parsed[k.strip().lower()] = v.strip()
        return {"ok": True, "quota": parsed, "raw": res.stdout.strip()}

    def status(self, timeout: float = 30.0) -> dict[str, Any]:
        return self.about(timeout=timeout)

    def upload(self, local_path: str | Path, remote_rel_path: str, *, timeout: float = 600.0) -> DriveUploadReceipt:
        """Upload an existing local file and verify its cloud MD5."""
        p = Path(local_path)
        if not p.is_file():
            raise FFBridgeError("DRIVE_LOCAL_MISSING", f"Local file not found: {p}")
        res = self.shell.run([str(self.upload_cmd), "upload", str(p), remote_rel_path], timeout=timeout)
        return self._parse_verified(res.stdout, res.stderr, res.returncode)

    def stream_chunks(
        self,
        chunks: Iterable[bytes],
        project: str,
        suffix: str,
        *,
        timeout: float = 600.0,
    ) -> DriveUploadReceipt:
        """Stream binary chunks directly to Google Drive API without creating any local temp file."""
        if not PROJECT_RE.fullmatch(project) or project in {".", ".."}:
            raise FFBridgeError("DRIVE_INVALID_PROJECT", f"Invalid project name: {project!r}")
        if not SUFFIX_RE.fullmatch(suffix):
            raise FFBridgeError("DRIVE_INVALID_SUFFIX", f"Invalid suffix: {suffix!r}")

        proc = subprocess.Popen(
            [str(self.upload_cmd), "stream", project, suffix],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **self.shell._win_kwargs(),
        )
        assert proc.stdin is not None
        try:
            for chunk in chunks:
                if chunk:
                    proc.stdin.write(chunk)
        finally:
            proc.stdin.close()
        out_b, err_b = proc.communicate(timeout=timeout)
        return self._parse_verified(
            out_b.decode("utf-8", errors="replace"),
            err_b.decode("utf-8", errors="replace"),
            proc.returncode,
        )

    def stream_bytes(self, data: bytes, project: str, suffix: str, *, timeout: float = 600.0) -> DriveUploadReceipt:
        """Stream an in-memory bytes payload directly to Google Drive."""
        return self.stream_chunks([data], project, suffix, timeout=timeout)

    def lsjson(self, remote_subpath: str = "", *, timeout: float = 60.0) -> list[dict[str, Any]]:
        """List files in `agentdrive:Agent-Direct-Uploads/<remote_subpath>` as parsed JSON."""
        appdata = os.environ.get("APPDATA", "")
        conf_path = Path(appdata) / "rclone" / "agent-drive.conf"
        target = "agentdrive:Agent-Direct-Uploads"
        if remote_subpath:
            target = f"{target}/{remote_subpath.lstrip('/')}"
        res = self.shell.run(
            [str(self.rclone_exe), "--config", str(conf_path), "lsjson", target],
            timeout=timeout,
        )
        if not res.ok:
            raise FFBridgeError("DRIVE_LSJSON_FAILED", res.stderr.strip() or res.stdout.strip())
        return json.loads(res.stdout or "[]")
