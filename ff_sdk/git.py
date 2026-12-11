"""Unified Git & GitHub CLI facade (`ff.git`) with zero-console execution."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .shell import ShellClient


class GitClient:
    """Fast local Git & `gh` helper built on zero-console `ShellClient`."""

    def __init__(self, shell: ShellClient | None = None) -> None:
        self.shell = shell or ShellClient(default_timeout=20.0)

    def status(self, repo: str | Path) -> dict[str, Any]:
        cwd = str(repo)
        br = self.shell.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd).stdout.strip()
        head = self.shell.run(["git", "rev-parse", "--short", "HEAD"], cwd=cwd).stdout.strip()
        st = self.shell.run(["git", "status", "--short"], cwd=cwd).stdout.strip().splitlines()
        return {"repo": cwd, "branch": br, "head": head, "dirty": bool(st), "changes": st}

    def log(self, repo: str | Path, n: int = 10) -> list[str]:
        res = self.shell.run(["git", "log", f"-n{int(n)}", "--oneline"], cwd=str(repo))
        return res.stdout.strip().splitlines() if res.ok else []

    def diff_stat(self, repo: str | Path, *, cached: bool = False) -> list[str]:
        cmd = ["git", "diff", "--stat"] + (["--cached"] if cached else [])
        res = self.shell.run(cmd, cwd=str(repo))
        return res.stdout.strip().splitlines() if res.ok else []

    def pr_status(self, repo: str | Path, pr_number: int | str) -> dict[str, Any]:
        res = self.shell.run(
            ["gh", "pr", "view", str(pr_number), "--json", "state,mergeable,mergeStateStatus,statusCheckRollup,url"],
            cwd=str(repo),
            timeout=20.0,
        )
        if not res.ok:
            return {"ok": False, "error": res.stderr.strip()[:300]}
        return json.loads(res.stdout)

    def repos(self, root: str | Path = r"K:\\") -> list[dict[str, Any]]:
        """Discover top-level git repositories under `root`."""
        base = Path(root)
        if not base.is_dir():
            return []
        found = []
        for child in sorted(base.iterdir()):
            if child.is_dir() and (child / ".git").exists():
                found.append(self.status(child))
        return found
