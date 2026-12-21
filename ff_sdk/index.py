"""Local SQLite FTS5 code & knowledge index (`ff.index`) for <10ms full-text search."""
from __future__ import annotations

import os
import sqlite3
import time
from pathlib import Path
from typing import Any, Sequence

from .errors import FFBridgeError

INDEXABLE_EXTS = frozenset({
    ".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".md", ".txt",
    ".json", ".yaml", ".yml", ".toml", ".ps1", ".cmd", ".bat", ".sh", ".sql",
})
SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache",
    "runtime-releases", "dist", "build", ".wrangler", "backups",
})
MAX_FILE_BYTES = 262_144  # 256 KiB per file

DEFAULT_INDEX_ROOTS: tuple[str, ...] = (
    r"K:\AgentInfra\ff_sdk",
    r"K:\AgentInfra\NativeBridge",
    r"K:\AgentInfra\TelegramBridge",
    r"K:\AgentInfra\GoogleDriveDirect",
    r"K:\FF-Windows-Bridge\workspaces\ff-mcp-v0",
    r"C:\Users\user\Bridge-Plan-20261214\main-app-access\runtime\bridge-v3",
    r"K:\FF-Windows-Bridge\staging-core-20261030\runtime\bridge-v3",
)


def _norm_root(path: str | Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


class CodeIndexClient:
    """Incremental SQLite FTS5 code index stored in `ff_sdk/state/code_index.sqlite3`."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        if db_path:
            self.db_path = Path(db_path)
        else:
            self.db_path = Path(__file__).resolve().parent / "state" / "code_index.sqlite3"

    def _connect(self, *, readonly: bool = False) -> sqlite3.Connection:
        if readonly:
            if not self.db_path.is_file():
                raise FFBridgeError("INDEX_NOT_BUILT", f"Code index not built yet at {self.db_path}; call ff.index.build([...])")
            conn = sqlite3.connect(f"file:{self.db_path.as_posix()}?mode=ro", uri=True, timeout=5.0)
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self.db_path, timeout=10.0)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        conn.row_factory = sqlite3.Row
        return conn

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """CREATE TABLE IF NOT EXISTS files (
                path TEXT PRIMARY KEY,
                root TEXT NOT NULL,
                mtime REAL NOT NULL,
                size INTEGER NOT NULL,
                indexed_at REAL NOT NULL
            )"""
        )
        conn.execute(
            """CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
                path, content, tokenize='unicode61'
            )"""
        )

    def build(
        self,
        roots: Sequence[str | Path] | None = None,
        *,
        max_files: int = 5000,
    ) -> dict[str, Any]:
        """Incrementally index text/source files under `roots` (skips unchanged files by mtime/size)."""
        effective_roots = DEFAULT_INDEX_ROOTS if roots is None else roots
        t0 = time.perf_counter()
        conn = self._connect(readonly=False)
        try:
            self._ensure_schema(conn)
            existing = {
                r["path"]: (r["mtime"], r["size"])
                for r in conn.execute("SELECT path, mtime, size FROM files").fetchall()
            }
            seen: set[str] = set()
            completed_roots: set[str] = set()
            truncated = False
            indexed = 0
            skipped = 0
            now = time.time()

            for root_raw in effective_roots:
                root = Path(root_raw)
                if not root.is_dir():
                    continue
                if (indexed + skipped) >= max_files:
                    truncated = True
                    break
                root_str = _norm_root(root)
                stack = [root]
                while stack and (indexed + skipped) < max_files:
                    cur = stack.pop()
                    try:
                        entries = list(cur.iterdir())
                    except OSError:
                        continue
                    for entry in entries:
                        if (indexed + skipped) >= max_files:
                            truncated = True
                            break
                        name = entry.name
                        if entry.is_dir():
                            if name not in SKIP_DIRS and not name.startswith(".stg-"):
                                stack.append(entry)
                            continue
                        if entry.suffix.lower() not in INDEXABLE_EXTS:
                            continue
                        try:
                            st = entry.stat()
                        except OSError:
                            continue
                        if st.st_size > MAX_FILE_BYTES:
                            continue
                        p_str = _norm_root(entry)
                        seen.add(p_str)
                        prev = existing.get(p_str)
                        if prev and abs(prev[0] - st.st_mtime) < 1e-3 and prev[1] == st.st_size:
                            skipped += 1
                            continue
                        try:
                            content = entry.read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            continue
                        conn.execute("DELETE FROM files_fts WHERE path = ?", (p_str,))
                        conn.execute("INSERT INTO files_fts(path, content) VALUES (?, ?)", (p_str, content))
                        conn.execute(
                            "INSERT OR REPLACE INTO files(path, root, mtime, size, indexed_at) VALUES (?, ?, ?, ?, ?)",
                            (p_str, root_str, st.st_mtime, st.st_size, now),
                        )
                        indexed += 1
                if stack or truncated:
                    truncated = True
                else:
                    completed_roots.add(root_str)

            # Prune deleted files only for roots whose traversal completed without truncation
            pruned = 0
            if completed_roots:
                for r in conn.execute("SELECT path, root FROM files").fetchall():
                    if _norm_root(r["root"]) in completed_roots and _norm_root(r["path"]) not in seen:
                        conn.execute("DELETE FROM files WHERE path = ?", (r["path"],))
                        conn.execute("DELETE FROM files_fts WHERE path = ?", (r["path"],))
                        pruned += 1
            conn.commit()
            total = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
        finally:
            conn.close()

        return {
            "ok": True,
            "indexed": indexed,
            "skipped_unchanged": skipped,
            "pruned": pruned,
            "total_files": total,
            "truncated": truncated,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def search(self, query: str, *, limit: int = 20) -> list[dict[str, Any]]:
        """Full-text FTS5 search with BM25 ranking and compact snippets (<10ms)."""
        if not query or not query.strip():
            return []
        conn = self._connect(readonly=True)
        try:
            # Quote bare phrases safely if user passed punctuation like dots/slashes
            q = query.strip()
            sql = (
                "SELECT path, snippet(files_fts, 1, '[', ']', '...', 18) AS snippet, "
                "bm25(files_fts) AS score "
                "FROM files_fts WHERE files_fts MATCH ? ORDER BY score LIMIT ?"
            )
            try:
                rows = conn.execute(sql, (q, int(limit))).fetchall()
            except sqlite3.OperationalError:
                escaped = '"' + q.replace('"', '""') + '"'
                rows = conn.execute(sql, (escaped, int(limit))).fetchall()
            return [
                {"path": r["path"], "snippet": r["snippet"], "score": round(float(r["score"]), 3)}
                for r in rows
            ]
        finally:
            conn.close()

    def stats(self) -> dict[str, Any]:
        if not self.db_path.is_file():
            return {"built": False, "db_path": str(self.db_path), "total_files": 0}
        conn = self._connect(readonly=True)
        try:
            total = conn.execute("SELECT COUNT(*) FROM files").fetchone()[0]
            roots = [r[0] for r in conn.execute("SELECT DISTINCT root FROM files ORDER BY root").fetchall()]
            return {
                "built": True,
                "db_path": str(self.db_path),
                "db_kb": round(self.db_path.stat().st_size / 1024.0, 1),
                "total_files": total,
                "roots": roots,
            }
        finally:
            conn.close()
