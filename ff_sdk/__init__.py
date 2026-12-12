"""FF Windows Bridge v4.2 — Ultra-Low-Latency FreeHand Edition (`ff_sdk`).

Unified, zero-dependency local Python SDK for WIN-2LK6007IEBP agents.
Works out-of-the-box inside `run_code`:

    from ff_sdk import ff
    print(ff.help())
"""
from __future__ import annotations

import time
from typing import Any

from .chrome import ChromeClient, ChromeSession, distill_observe_payload
from .core import FFBridgeCore, FFBridgeError
from .drive import DriveClient, DriveUploadReceipt
from .events import EventsClient
from .files import FilesClient
from .git import GitClient
from .gui import GuiClient
from .hub import HubClient, HubSession
from .index import CodeIndexClient
from .repl import ReplClient
from .shell import ShellClient, ShellResult
from .tg import TgProxy

__version__ = "4.2.0"

_HELP_OVERVIEW = """ff_sdk v4.2.0 — FreeHand Workstation SDK (WIN-2LK6007IEBP, 0 external deps)

Modules on singleton `ff`:
  ff.repl   Warm Persistent Python REPL (:39086, ~1ms eval): .eval(code, session_id='default'), .status(), .sessions(), .reset()
  ff.index  Local SQLite FTS5 code index (<10ms): .build([roots]), .search(q, limit=20), .stats()
  ff.core   Local Bridge RPC (:39073): .ping(), .rpc(op, args), .batch(calls), .capabilities(profile='thin'), .usage_stats()
  ff.hub    Universal Hub loopback: with ff.hub.session() as s: s.route_plan(), s.call(op, args), s.app_*()
  ff.chrome Hidden Owner Chrome + ARIA distillation: with ff.chrome.session() as c: c.open(), c.observe_compact(), c.act(), c.close_tab()
  ff.files  Atomic files & ripgrep: .read(p), .write(p, txt), .patch(p, old, new, expected_sha256=...), .search(q, p), .ls(p)
  ff.git    Git & GitHub CLI: .status(repo), .log(repo), .diff_stat(repo), .pr_status(repo, pr), .repos()
  ff.tg     Telegram Bridge v2 (:39085): .status(), .dialogs(), .messages(), .sql(q), .batch(), .transcribe(), .events(), .mtproto()
  ff.drive  Google Drive Direct (5 TB, 0 cache): .about(), .upload(), .stream_bytes(), .lsjson(), .disk_free_gb()
  ff.shell  Zero-Console & Job Objects: .run(cmd), .run_sandboxed(cmd, max_memory_mb=512), .ps(script), .launch_detached(cmd)
  ff.gui    Fail-closed Desktop guard: .desktop_mode(), .is_dedicated(), .require_dedicated(), .windows()
  ff.events Unified push/event poll: .poll(after_tg_seq=0)

Helpers: ff.bench(), ff.help("<module>")."""

_HELP_MODULES: dict[str, str] = {
    "repl": "ff.repl (Warm Python REPL :39086): ff.repl.eval('x=42', session_id='t1') -> persists vars across turns (~1-3ms)",
    "index": "ff.index (SQLite FTS5): ff.index.build([r'K:\\AgentInfra\\ff_sdk']); ff.index.search('ZERO_CONSOLE_FLAGS')",
    "core": "ff.core (:39073/rpc): ff.core.ping(), ff.core.capabilities('thin'), ff.core.rpc(op, args), ff.core.batch(calls)",
    "hub": "ff.hub: with ff.hub.session('agent') as s: s.route_plan(); s.call('owner_chrome_hidden', {'command': 'status'})",
    "chrome": "ff.chrome: ff.chrome.status(); with ff.chrome.session() as c: tab=c.open(url); c.observe_compact(tab['target_id'])",
    "files": "ff.files: f=ff.files.read(p); ff.files.patch(p, old, new, expected_sha256=f['sha256']); ff.files.search(q, p)",
    "git": "ff.git: ff.git.status(repo), ff.git.log(repo, 5), ff.git.pr_status(repo, 130), ff.git.repos(r'K:\\\\')",
    "tg": "ff.tg (:39085): ff.tg.status(), ff.tg.sql('SELECT ...'), ff.tg.batch([...]), ff.tg.transcribe(chat, msg_id)",
    "drive": "ff.drive (5 TB): ff.drive.about(), ff.drive.upload(local, remote), ff.drive.stream_bytes(b'...', 'proj', '.bin')",
    "shell": "ff.shell: ff.shell.run(cmd), ff.shell.run_sandboxed(cmd, max_memory_mb=512), ff.shell.ps(script)",
    "gui": "ff.gui: ff.gui.desktop_mode(), ff.gui.require_dedicated(), ff.gui.windows()",
    "events": "ff.events: ff.events.poll(after_tg_seq=0, include_health=True)",
}


class FFWorkstationSDK:
    """Unified entry point (`ff`) for all workstation capabilities."""

    def __init__(
        self,
        *,
        core: FFBridgeCore | None = None,
        shell: ShellClient | None = None,
        tg: TgProxy | None = None,
        drive: DriveClient | None = None,
        files: FilesClient | None = None,
        repl: ReplClient | None = None,
        index: CodeIndexClient | None = None,
        git: GitClient | None = None,
    ) -> None:
        self.core = core or FFBridgeCore()
        self.shell = shell or ShellClient()
        self.files = files or FilesClient(shell=self.shell)
        self.hub = HubClient(self.core)
        self.chrome = ChromeClient(self.hub)
        self.gui = GuiClient(self.core)
        self.tg = tg or TgProxy()
        self.drive = drive or DriveClient(shell=self.shell)
        self.repl = repl or ReplClient(shell=self.shell)
        self.index = index or CodeIndexClient()
        self.git = git or GitClient(shell=self.shell)
        self.events = EventsClient(self)

    @property
    def version(self) -> str:
        return __version__

    def rpc(self, op: str, args: dict[str, Any] | None = None, **kwargs: Any) -> Any:
        return self.core.rpc(op, args, **kwargs)

    def batch(self, calls: list[dict[str, Any]], **kwargs: Any) -> list[dict[str, Any]]:
        return self.core.batch(calls, **kwargs)

    def bench(self) -> dict[str, Any]:
        """Quick local latency & health check across core/gui/files/repl/index."""
        timings: dict[str, Any] = {"version": __version__}
        for name, fn in (
            ("core_ping_ms", lambda: self.core.ping()),
            ("gui_mode_ms", lambda: self.gui.desktop_mode()),
            ("files_ls_ms", lambda: self.files.ls(".")),
        ):
            t0 = time.perf_counter()
            try:
                fn()
                timings[name] = round((time.perf_counter() - t0) * 1000.0, 2)
            except Exception as exc:
                timings[name] = f"ERR:{type(exc).__name__}"
        if self.repl.is_running():
            t0 = time.perf_counter()
            self.repl.eval("1+1", session_id="_bench", auto_start=False)
            timings["repl_warm_eval_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        if self.index.db_path.is_file():
            t0 = time.perf_counter()
            self.index.search("ff_sdk", limit=5)
            timings["index_fts_search_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return timings

    def help(self, module: str | None = None) -> str:
        if not module:
            return _HELP_OVERVIEW
        key = module.strip().lower()
        if key not in _HELP_MODULES:
            return f"Unknown module {module!r}. Available: {', '.join(sorted(_HELP_MODULES))}"
        return _HELP_MODULES[key]


ff = FFWorkstationSDK()

__all__ = [
    "__version__",
    "ff",
    "FFWorkstationSDK",
    "FFBridgeCore",
    "FFBridgeError",
    "FilesClient",
    "HubClient",
    "HubSession",
    "ChromeClient",
    "ChromeSession",
    "distill_observe_payload",
    "GuiClient",
    "ShellClient",
    "ShellResult",
    "TgProxy",
    "DriveClient",
    "DriveUploadReceipt",
    "ReplClient",
    "CodeIndexClient",
    "GitClient",
    "EventsClient",
]
