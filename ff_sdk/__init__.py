"""FF Windows Bridge v4.2 — Ultra-Low-Latency FreeHand Edition (`ff_sdk`).

Unified, zero-dependency local Python SDK for WIN-2LK6007IEBP agents.
Uses lazy module loading so `from ff_sdk import ff; ff.files.ls('.')` starts in < 80 ms.

    from ff_sdk import ff
    print(ff.help())
"""
from __future__ import annotations

import importlib
import time
from typing import Any

__version__ = "4.2.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "ChromeClient": ("chrome", "ChromeClient"),
    "ChromeSession": ("chrome", "ChromeSession"),
    "distill_observe_payload": ("chrome", "distill_observe_payload"),
    "FFBridgeCore": ("core", "FFBridgeCore"),
    "FFBridgeError": ("errors", "FFBridgeError"),
    "DevClient": ("dev", "DevClient"),
    "DriveClient": ("drive", "DriveClient"),
    "DriveUploadReceipt": ("drive", "DriveUploadReceipt"),
    "EventsClient": ("events", "EventsClient"),
    "FilesClient": ("files", "FilesClient"),
    "GitClient": ("git", "GitClient"),
    "GuiClient": ("gui", "GuiClient"),
    "HubClient": ("hub", "HubClient"),
    "HubSession": ("hub", "HubSession"),
    "CodeIndexClient": ("index", "CodeIndexClient"),
    "MediaClient": ("media", "MediaClient"),
    "MEDIA_BRIDGE_DIR": ("media", "MEDIA_BRIDGE_DIR"),
    "MEDIA_BRIDGE_FOLDER_ID": ("media", "MEDIA_BRIDGE_FOLDER_ID"),
    "ReplClient": ("repl", "ReplClient"),
    "ShellClient": ("shell", "ShellClient"),
    "ShellResult": ("shell", "ShellResult"),
    "SkydiveClient": ("skydive", "SkydiveClient"),
    "TgProxy": ("tg", "TgProxy"),
}


def __getattr__(name: str) -> Any:
    spec = _LAZY_EXPORTS.get(name)
    if spec is None:
        _ff_obj = globals().get("ff")
        if _ff_obj is not None and hasattr(_ff_obj, name):
            return getattr(_ff_obj, name)
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = spec
    mod = importlib.import_module(f".{mod_name}", __name__)
    val = getattr(mod, attr_name)
    globals()[name] = val
    return val


_HELP_OVERVIEW = """ff_sdk v4.2.0 — FreeHand Workstation SDK (WIN-2LK6007IEBP, 0 external deps)

Modules on singleton `ff` (lazy-loaded):
  ff.repl   Warm Persistent Python REPL (:39086, ~1ms eval): .eval(code, session_id='default'), .status(), .sessions(), .reset()
  ff.index  Local SQLite FTS5 code index (<10ms): .build([roots]), .search(q, limit=20), .stats()
  ff.dev    Transactional code editing & AST outline: .apply_and_verify(edits, verify_cmd, rollback_on_fail=True), .inspect_outline(path)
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
  ff.media  Zero-limit DriveFS media staging (_MediaBridge): .stage(path), .stage_tg(chat, msg_id), .cleanup()

Helpers: ff.bench(), ff.help("<module>")."""

_HELP_MODULES: dict[str, str] = {
    "repl": "ff.repl (Warm Python REPL :39086): ff.repl.eval('x=42', session_id='t1') -> persists vars across turns (~1-3ms)",
    "index": "ff.index (SQLite FTS5): ff.index.build(); ff.index.search('ZERO_CONSOLE_FLAGS')",
    "dev": "ff.dev (Transactional edit+verify & AST): ff.dev.apply_and_verify(edits, verify_cmd, rollback_on_fail=True), ff.dev.inspect_outline(p)",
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
    "media": "ff.media (_MediaBridge DriveFS): ff.media.stage(path), ff.media.stage_tg(chat, msg_id), ff.media.cleanup()",
}


class FFWorkstationSDK:
    """Unified lazy-loading entry point (`ff`) for all workstation capabilities."""

    def __init__(
        self,
        *,
        core: Any = None,
        shell: Any = None,
        tg: Any = None,
        drive: Any = None,
        files: Any = None,
        repl: Any = None,
        index: Any = None,
        git: Any = None,
        dev: Any = None,
    ) -> None:
        self._overrides: dict[str, Any] = {}
        for k, v in (
            ("core", core),
            ("shell", shell),
            ("tg", tg),
            ("drive", drive),
            ("files", files),
            ("repl", repl),
            ("index", index),
            ("git", git),
            ("dev", dev),
        ):
            if v is not None:
                self._overrides[k] = v

    def _get_or_init(self, name: str, factory: Any) -> Any:
        if name in self._overrides:
            return self._overrides[name]
        val = factory()
        self._overrides[name] = val
        return val

    @property
    def core(self) -> Any:
        def _make() -> Any:
            from .core import FFBridgeCore
            return FFBridgeCore()
        return self._get_or_init("core", _make)

    @core.setter
    def core(self, value: Any) -> None:
        self._overrides["core"] = value

    @property
    def shell(self) -> Any:
        def _make() -> Any:
            from .shell import ShellClient
            return ShellClient()
        return self._get_or_init("shell", _make)

    @shell.setter
    def shell(self, value: Any) -> None:
        self._overrides["shell"] = value

    @property
    def files(self) -> Any:
        def _make() -> Any:
            from .files import FilesClient
            return FilesClient(shell=self._overrides.get("shell"))
        return self._get_or_init("files", _make)

    @files.setter
    def files(self, value: Any) -> None:
        self._overrides["files"] = value

    @property
    def hub(self) -> Any:
        def _make() -> Any:
            from .hub import HubClient
            return HubClient(self.core)
        return self._get_or_init("hub", _make)

    @property
    def chrome(self) -> Any:
        def _make() -> Any:
            from .chrome import ChromeClient
            return ChromeClient(self.hub)
        return self._get_or_init("chrome", _make)

    @property
    def skydive(self) -> Any:
        def _make() -> Any:
            from .skydive import SkydiveClient
            return SkydiveClient()
        return self._get_or_init("skydive", _make)

    @property
    def gui(self) -> Any:
        def _make() -> Any:
            from .gui import GuiClient
            return GuiClient(self.core)
        return self._get_or_init("gui", _make)

    @property
    def tg(self) -> Any:
        def _make() -> Any:
            from .tg import TgProxy
            return TgProxy()
        return self._get_or_init("tg", _make)

    @tg.setter
    def tg(self, value: Any) -> None:
        self._overrides["tg"] = value

    @property
    def drive(self) -> Any:
        def _make() -> Any:
            from .drive import DriveClient
            return DriveClient(shell=self.shell)
        return self._get_or_init("drive", _make)

    @property
    def repl(self) -> Any:
        def _make() -> Any:
            from .repl import ReplClient
            return ReplClient(shell=self.shell)
        return self._get_or_init("repl", _make)

    @property
    def index(self) -> Any:
        def _make() -> Any:
            from .index import CodeIndexClient
            return CodeIndexClient()
        return self._get_or_init("index", _make)

    @property
    def git(self) -> Any:
        def _make() -> Any:
            from .git import GitClient
            return GitClient(shell=self.shell)
        return self._get_or_init("git", _make)

    @property
    def events(self) -> Any:
        def _make() -> Any:
            from .events import EventsClient
            return EventsClient(self)
        return self._get_or_init("events", _make)

    @property
    def media(self) -> Any:
        def _make() -> Any:
            from .media import MediaClient
            return MediaClient(tg=self.tg)
        return self._get_or_init("media", _make)

    @property
    def dev(self) -> Any:
        def _make() -> Any:
            from .dev import DevClient
            return DevClient(files=self.files, shell=self.shell)
        return self._get_or_init("dev", _make)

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
    "MediaClient",
    "MEDIA_BRIDGE_DIR",
    "MEDIA_BRIDGE_FOLDER_ID",
    "DevClient",
    "SkydiveClient",
]
