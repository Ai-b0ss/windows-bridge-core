"""FreeHand local file & code-search primitives (`ff.files`) with atomic writes and SHA-256 guards."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
from pathlib import Path
from typing import Any

from .core import FFBridgeError
from .shell import ShellClient


class FilesClient:
    """Fast local file I/O and ripgrep code search without MCP round-trips."""

    def __init__(self, shell: ShellClient | None = None) -> None:
        self.shell = shell or ShellClient(default_timeout=20.0)

    @staticmethod
    def sha256(path: str | Path) -> str:
        p = Path(path)
        if not p.is_file():
            raise FFBridgeError("FILE_NOT_FOUND", f"File not found: {p}")
        h = hashlib.sha256()
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def read(
        self,
        path: str | Path,
        *,
        offset: int = 0,
        length: int | None = None,
        encoding: str = "utf-8-sig",
    ) -> dict[str, Any]:
        """Read a UTF-8 text file (optionally sliced by 0-based line offset/length) with SHA-256."""
        p = Path(path)
        if not p.is_file():
            raise FFBridgeError("FILE_NOT_FOUND", f"File not found: {p}")
        raw = p.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        text = raw.decode(encoding, errors="replace")
        lines = text.splitlines(keepends=True)
        total_lines = len(lines)
        start = max(0, int(offset))
        sliced = lines[start:] if length is None else lines[start : start + max(0, int(length))]
        return {
            "path": str(p),
            "bytes": len(raw),
            "sha256": digest,
            "total_lines": total_lines,
            "offset": start,
            "returned_lines": len(sliced),
            "content": "".join(sliced),
        }

    def write(
        self,
        path: str | Path,
        content: str,
        *,
        encoding: str = "utf-8",
        create_parents: bool = True,
    ) -> dict[str, Any]:
        """Atomically write UTF-8 text via temp file + os.replace."""
        p = Path(path)
        if create_parents:
            p.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode(encoding)
        tmp = p.parent / f".{p.name}.tmp.{secrets.token_hex(6)}"
        try:
            with tmp.open("wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, p)
        finally:
            tmp.unlink(missing_ok=True)
        return {
            "path": str(p),
            "bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }

    def patch(
        self,
        path: str | Path,
        old: str,
        new: str,
        *,
        expected_sha256: str | None = None,
        count: int = 1,
        encoding: str = "utf-8",
    ) -> dict[str, Any]:
        """Fail-closed surgical text replacement with optional SHA-256 precondition."""
        p = Path(path)
        if not p.is_file():
            raise FFBridgeError("FILE_NOT_FOUND", f"File not found: {p}")
        raw = p.read_bytes()
        before_sha = hashlib.sha256(raw).hexdigest()
        if expected_sha256 and before_sha.lower() != expected_sha256.lower():
            raise FFBridgeError(
                "PATCH_SHA_MISMATCH",
                f"Expected sha256 {expected_sha256}, actual {before_sha}",
                {"expected": expected_sha256, "actual": before_sha},
            )
        has_bom = raw.startswith(b"\xef\xbb\xbf")
        text = raw.decode("utf-8-sig" if has_bom else encoding)
        occurrences = text.count(old)
        if occurrences == 0:
            raise FFBridgeError("PATCH_NOT_FOUND", f"Target block not found in {p}")
        if count == 1 and occurrences > 1:
            raise FFBridgeError(
                "PATCH_AMBIGUOUS",
                f"Target block matched {occurrences} times in {p}; pass count={occurrences} or narrow match",
                {"occurrences": occurrences},
            )
        updated = text.replace(old, new, count if count > 0 else -1)
        write_encoding = "utf-8-sig" if has_bom else encoding
        res = self.write(p, updated, encoding=write_encoding, create_parents=False)
        res["before_sha256"] = before_sha
        res["replacements"] = occurrences if count <= 0 else min(count, occurrences)
        return res

    def ls(
        self,
        path: str | Path = ".",
        *,
        pattern: str = "*",
        recursive: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """List directory entries with compact metadata."""
        root = Path(path)
        if not root.is_dir():
            raise FFBridgeError("DIR_NOT_FOUND", f"Directory not found: {root}")
        it = root.rglob(pattern) if recursive else root.glob(pattern)
        items: list[dict[str, Any]] = []
        for entry in sorted(it, key=lambda x: (not x.is_dir(), x.name.lower())):
            if "__pycache__" in entry.parts or ".git" in entry.parts:
                continue
            try:
                st = entry.stat()
                size = st.st_size
            except OSError:
                size = 0
            items.append(
                {
                    "name": entry.relative_to(root).as_posix() if recursive else entry.name,
                    "is_dir": entry.is_dir(),
                    "bytes": 0 if entry.is_dir() else size,
                }
            )
            if len(items) >= limit:
                break
        return items

    def search(
        self,
        query: str,
        path: str | Path = ".",
        *,
        glob: str | None = None,
        regex: bool = False,
        max_results: int = 100,
    ) -> list[dict[str, Any]]:
        """Search code/text using ripgrep (`rg`) with automatic pure-Python fallback."""
        root = Path(path)
        if not root.exists():
            raise FFBridgeError("PATH_NOT_FOUND", f"Search path not found: {root}")

        cmd = ["rg", "--line-number", "--no-heading", "--color", "never", "-m", str(max_results)]
        if not regex:
            cmd.append("--fixed-strings")
        if glob:
            cmd.extend(["--glob", glob])
        cmd.extend([query, str(root)])
        try:
            res = self.shell.run(cmd, timeout=15.0)
            if res.returncode in (0, 1):
                matches: list[dict[str, Any]] = []
                for line in res.stdout.splitlines():
                    parts = line.split(":", 2)
                    if len(parts) == 3:
                        f_path, ln_str, text = parts
                        if len(f_path) == 1 and ":" in text:  # Windows drive letter C:\...
                            rest = f"{f_path}:{ln_str}:{text}"
                            m = re.match(r"^([A-Za-z]:[^:]+):(\d+):(.*)$", rest)
                            if m:
                                matches.append({"file": m.group(1), "line": int(m.group(2)), "text": m.group(3)})
                                continue
                        try:
                            matches.append({"file": f_path, "line": int(ln_str), "text": text})
                        except ValueError:
                            pass
                    if len(matches) >= max_results:
                        break
                return matches
        except FileNotFoundError:
            pass

        # Pure-Python fallback
        compiled = re.compile(query if regex else re.escape(query))
        matches = []
        files = [root] if root.is_file() else sorted(root.rglob(glob or "*"))
        for fp in files:
            if not fp.is_file() or ".git" in fp.parts or "__pycache__" in fp.parts:
                continue
            try:
                text = fp.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for idx, ln in enumerate(text.splitlines(), 1):
                if compiled.search(ln):
                    matches.append({"file": str(fp), "line": idx, "text": ln})
                    if len(matches) >= max_results:
                        return matches
        return matches
