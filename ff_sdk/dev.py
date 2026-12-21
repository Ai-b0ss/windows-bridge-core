"""Transactional code editing (`apply_and_verify`) and AST/symbol outlines (`ff.dev`)."""
from __future__ import annotations

import ast
import difflib
import hashlib
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Sequence

from .errors import FFBridgeError

_TS_JS_EXTS = frozenset({".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx"})

_TS_SYMBOL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("function", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)\r\n]*)")),
    ("class", re.compile(r"^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")),
    ("interface", re.compile(r"^\s*(?:export\s+)?interface\s+([A-Za-z_$][\w$]*)")),
    ("type", re.compile(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)\s*=")),
    ("const", re.compile(r"^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\b")),
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.tmp.{secrets.token_hex(6)}"
    try:
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _extract_failure_summary(stdout: str, stderr: str) -> tuple[list[str], list[str]]:
    combined = (stdout or "") + "\n" + (stderr or "")
    failed_tests: list[str] = []
    highlights: list[str] = []
    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("FAILED ", "FAIL:", "ERROR ")):
            if len(failed_tests) < 25:
                failed_tests.append(line[:240])
        elif (
            line.startswith("E   ")
            or "AssertionError" in line
            or "SyntaxError" in line
            or "TypeError" in line
            or "error TS" in line
            or line.startswith("Traceback")
        ):
            if len(highlights) < 25:
                highlights.append(line[:240])
    return failed_tests, highlights


class DevClient:
    """High-leverage coding workflow helpers built atop `ff.files` and `ff.shell`."""

    def __init__(self, *, files: Any = None, shell: Any = None) -> None:
        self._files = files
        self._shell = shell

    @property
    def files(self) -> Any:
        if self._files is None:
            from .files import FilesClient
            self._files = FilesClient(shell=self._shell)
        return self._files

    @property
    def shell(self) -> Any:
        if self._shell is None:
            from .shell import ShellClient
            self._shell = ShellClient()
        return self._shell

    def apply_and_verify(
        self,
        edits: Sequence[dict[str, Any]],
        verify_cmd: Sequence[str] | str | None = None,
        *,
        cwd: str | Path | None = None,
        rollback_on_fail: bool = True,
        timeout: float = 60.0,
        max_memory_mb: int = 1024,
        max_diff_chars: int = 24000,
    ) -> dict[str, Any]:
        """Atomically validate SHA-256 preconditions, apply multi-file edits, run `verify_cmd`,
        and roll back every file to its exact original bytes if verification fails."""
        if not isinstance(edits, (list, tuple)) or not edits:
            raise FFBridgeError("EDITS_INVALID", "edits must be a non-empty sequence of edit dicts")

        t0 = time.perf_counter()
        # Phase 1: pre-flight validation and in-memory staging (ZERO disk mutations yet)
        staged: dict[Path, dict[str, Any]] = {}
        ordered_paths: list[Path] = []

        for idx, spec in enumerate(edits):
            if not isinstance(spec, dict) or not spec.get("path"):
                raise FFBridgeError("EDIT_SPEC_INVALID", f"edits[{idx}] requires 'path'")
            p = Path(spec["path"]).resolve()
            encoding = str(spec.get("encoding") or "utf-8")

            if p not in staged:
                existed = p.is_file()
                if existed:
                    orig_bytes = p.read_bytes()
                    orig_sha = _sha256_bytes(orig_bytes)
                    has_bom = orig_bytes.startswith(b"\xef\xbb\xbf")
                    orig_text = orig_bytes.decode("utf-8-sig" if has_bom else encoding)
                else:
                    if "old" in spec:
                        raise FFBridgeError("FILE_NOT_FOUND", f"File not found for patch: {p}")
                    orig_bytes = None
                    orig_sha = None
                    has_bom = False
                    orig_text = ""

                expected_sha = spec.get("expected_sha256")
                if expected_sha:
                    if not existed or orig_sha is None or orig_sha.lower() != str(expected_sha).lower():
                        raise FFBridgeError(
                            "PATCH_SHA_MISMATCH",
                            f"Expected sha256 {expected_sha} for {p}, actual {orig_sha}",
                            {"path": str(p), "expected": expected_sha, "actual": orig_sha},
                        )

                staged[p] = {
                    "existed": existed,
                    "orig_bytes": orig_bytes,
                    "orig_sha": orig_sha,
                    "has_bom": has_bom,
                    "encoding": encoding,
                    "orig_text": orig_text,
                    "cur_text": orig_text,
                    "replacements": 0,
                }
                ordered_paths.append(p)
            else:
                expected_sha = spec.get("expected_sha256")
                if expected_sha and (staged[p]["orig_sha"] or "").lower() != str(expected_sha).lower():
                    raise FFBridgeError(
                        "PATCH_SHA_MISMATCH",
                        f"Expected sha256 {expected_sha} for {p}, actual {staged[p]['orig_sha']}",
                        {"path": str(p), "expected": expected_sha, "actual": staged[p]["orig_sha"]},
                    )

            entry = staged[p]
            if "old" in spec:
                old = spec["old"]
                new = spec.get("new", "")
                if not isinstance(old, str) or not old or not isinstance(new, str):
                    raise FFBridgeError("EDIT_SPEC_INVALID", f"edits[{idx}] requires non-empty str 'old' and str 'new'")
                count = int(spec.get("count", 1))
                occ = entry["cur_text"].count(old)
                if occ == 0:
                    raise FFBridgeError("PATCH_NOT_FOUND", f"Target block not found in {p} (edits[{idx}])")
                if count == 1 and occ > 1:
                    raise FFBridgeError(
                        "PATCH_AMBIGUOUS",
                        f"Target block matched {occ} times in {p} (edits[{idx}])",
                        {"path": str(p), "occurrences": occ},
                    )
                entry["cur_text"] = entry["cur_text"].replace(old, new, count if count > 0 else -1)
                entry["replacements"] += occ if count <= 0 else min(count, occ)
            elif "content" in spec and isinstance(spec["content"], str):
                entry["cur_text"] = spec["content"]
                entry["replacements"] += 1
            else:
                raise FFBridgeError("EDIT_SPEC_INVALID", f"edits[{idx}] must contain 'old'+'new' or 'content'")

        # Build unified diffs & target bytes
        diff_chunks: list[str] = []
        for p in ordered_paths:
            entry = staged[p]
            write_enc = "utf-8-sig" if entry["has_bom"] else entry["encoding"]
            entry["new_bytes"] = entry["cur_text"].encode(write_enc)
            entry["new_sha"] = _sha256_bytes(entry["new_bytes"])
            d = "".join(
                difflib.unified_diff(
                    entry["orig_text"].splitlines(True),
                    entry["cur_text"].splitlines(True),
                    fromfile=f"a/{p.name}",
                    tofile=f"b/{p.name}",
                    n=3,
                )
            )
            if d:
                diff_chunks.append(d)

        # Phase 2: atomic writes with rollback-on-write-error
        written_paths: list[Path] = []
        try:
            for p in ordered_paths:
                _atomic_write_bytes(p, staged[p]["new_bytes"])
                written_paths.append(p)
        except BaseException:
            self._rollback(written_paths, staged)
            raise

        # Phase 3: optional verification in Win32 Job Object sandbox
        verify_info: dict[str, Any] | None = None
        verify_ok = True
        rolled_back = False
        rollback_verified = False

        if verify_cmd is not None:
            if isinstance(verify_cmd, str):
                cmd_arg: list[str] | str = verify_cmd
                run_res = self.shell.ps(verify_cmd, cwd=cwd, timeout=timeout) if os.name == "nt" else self.shell.run(["sh", "-c", verify_cmd], cwd=cwd, timeout=timeout)
            else:
                cmd_arg = [str(x) for x in verify_cmd]
                run_res = self.shell.run_sandboxed(
                    cmd_arg,
                    cwd=cwd,
                    timeout=timeout,
                    max_memory_mb=max_memory_mb,
                )
            verify_ok = run_res.returncode == 0
            failed_tests, highlights = _extract_failure_summary(run_res.stdout, run_res.stderr)
            verify_info = {
                "ok": verify_ok,
                "returncode": run_res.returncode,
                "duration_ms": run_res.duration_ms,
                "failed_tests": failed_tests,
                "error_highlights": highlights,
                "stdout_tail": (run_res.stdout or "")[-4000:],
                "stderr_tail": (run_res.stderr or "")[-4000:],
            }
            if not verify_ok and rollback_on_fail:
                rollback_verified = self._rollback(written_paths, staged)
                rolled_back = True

        full_diff = "".join(diff_chunks)
        files_report = [
            {
                "path": str(p),
                "before_sha256": staged[p]["orig_sha"],
                "after_sha256": staged[p]["orig_sha"] if rolled_back else staged[p]["new_sha"],
                "replacements": staged[p]["replacements"],
            }
            for p in ordered_paths
        ]

        return {
            "ok": verify_ok,
            "applied": not rolled_back,
            "rolled_back": rolled_back,
            "rollback_verified": rollback_verified if rolled_back else None,
            "files": files_report,
            "diff": full_diff[:max_diff_chars],
            "diff_truncated": len(full_diff) > max_diff_chars,
            "verify": verify_info,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    @staticmethod
    def _rollback(written_paths: Sequence[Path], staged: dict[Path, dict[str, Any]]) -> bool:
        all_verified = True
        for p in reversed(written_paths):
            entry = staged[p]
            try:
                if entry["existed"] and entry["orig_bytes"] is not None:
                    _atomic_write_bytes(p, entry["orig_bytes"])
                    if _sha256_bytes(p.read_bytes()) != entry["orig_sha"]:
                        all_verified = False
                else:
                    p.unlink(missing_ok=True)
                    if p.exists():
                        all_verified = False
            except Exception:
                all_verified = False
        return all_verified

    def inspect_outline(self, path: str | Path) -> dict[str, Any]:
        """Return a compact structural symbol outline (AST for Python, regex exports for TS/JS)."""
        p = Path(path)
        if not p.is_file():
            raise FFBridgeError("FILE_NOT_FOUND", f"File not found: {p}")
        raw = p.read_bytes()
        digest = _sha256_bytes(raw)
        text = raw.decode("utf-8-sig", errors="replace")
        lines = text.splitlines()
        ext = p.suffix.lower()

        if ext == ".py":
            return self._outline_python(p, text, len(lines), digest)
        if ext in _TS_JS_EXTS:
            return self._outline_ts_js(p, lines, digest)
        return {
            "path": str(p),
            "language": ext.lstrip(".") or "text",
            "total_lines": len(lines),
            "sha256": digest,
            "symbols": [],
        }

    @staticmethod
    def _outline_python(p: Path, text: str, total_lines: int, digest: str) -> dict[str, Any]:
        try:
            tree = ast.parse(text, filename=str(p))
        except SyntaxError as exc:
            return {
                "path": str(p),
                "language": "python",
                "total_lines": total_lines,
                "sha256": digest,
                "syntax_error": {"line": exc.lineno, "msg": exc.msg},
                "symbols": [],
            }

        def _fmt_args(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
            a = fn.args
            parts = [arg.arg for arg in a.posonlyargs]
            if a.posonlyargs:
                parts.append("/")
            parts.extend(arg.arg for arg in a.args)
            if a.vararg:
                parts.append("*" + a.vararg.arg)
            elif a.kwonlyargs:
                parts.append("*")
            parts.extend(arg.arg for arg in a.kwonlyargs)
            if a.kwarg:
                parts.append("**" + a.kwarg.arg)
            return ", ".join(parts)

        symbols: list[dict[str, Any]] = []
        imports: list[str] = []
        for node in tree.body:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                mod = "." * node.level + (node.module or "")
                imports.append(mod)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbols.append({
                    "kind": "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function",
                    "name": node.name,
                    "line": node.lineno,
                    "end_line": getattr(node, "end_lineno", node.lineno),
                    "signature": f"({ _fmt_args(node) })",
                })
            elif isinstance(node, ast.ClassDef):
                methods = []
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        methods.append({
                            "name": item.name,
                            "line": item.lineno,
                            "end_line": getattr(item, "end_lineno", item.lineno),
                            "async": isinstance(item, ast.AsyncFunctionDef),
                            "signature": f"({ _fmt_args(item) })",
                        })
                symbols.append({
                    "kind": "class",
                    "name": node.name,
                    "line": node.lineno,
                    "end_line": getattr(node, "end_lineno", node.lineno),
                    "methods": methods,
                })
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id.isupper() and len(tgt.id) >= 2:
                        symbols.append({"kind": "const", "name": tgt.id, "line": node.lineno})

        return {
            "path": str(p),
            "language": "python",
            "total_lines": total_lines,
            "sha256": digest,
            "docstring": (ast.get_docstring(tree) or "").splitlines()[0][:160] if ast.get_docstring(tree) else None,
            "imports": imports[:40],
            "symbols": symbols,
        }

    @staticmethod
    def _outline_ts_js(p: Path, lines: list[str], digest: str) -> dict[str, Any]:
        symbols: list[dict[str, Any]] = []
        for lineno, line in enumerate(lines, 1):
            for kind, rx in _TS_SYMBOL_PATTERNS:
                m = rx.match(line)
                if m:
                    entry: dict[str, Any] = {
                        "kind": kind,
                        "name": m.group(1),
                        "line": lineno,
                        "exported": line.lstrip().startswith("export "),
                    }
                    if kind == "function" and m.lastindex and m.lastindex >= 2:
                        entry["signature"] = f"({m.group(2).strip()[:100]})"
                    symbols.append(entry)
                    break
        return {
            "path": str(p),
            "language": "typescript" if p.suffix.lower() in (".ts", ".tsx") else "javascript",
            "total_lines": len(lines),
            "sha256": digest,
            "symbols": symbols,
        }
