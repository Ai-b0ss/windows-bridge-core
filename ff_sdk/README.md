# FF Windows Bridge SDK (`ff_sdk` v4.2.0 — Ultra-Low-Latency FreeHand Stack)

Zero-dependency local Python SDK pre-wired into embedded Python (`python313._pth`) on `WIN-2LK6007IEBP`.
Every `run_code` call can immediately run:

```python
from ff_sdk import ff
```

## Modules on `ff`

- **`ff.core`**: Direct loopback RPC to `http://127.0.0.1:39073/rpc` (`.ping()`, `.rpc(op, args)`, `.batch(calls)`, `.capabilities(profile="thin"|"full")`, `.desktop_mode()`, `.usage_stats()`).
- **`ff.repl`**: Persistent Warm Python REPL daemon on `http://127.0.0.1:39086` (`pythonw.exe` + `start_repl_silent.vbs` + Task Scheduler `FF-WarmREPL-Autostart`, Bearer token in `state/repl_token.txt`, 0 visible console windows). Preloads `ff` and keeps isolated per-session namespaces (`~0.07 ms` eval inside daemon, `~32 ms` HTTP round-trip).
  - `.ensure_running()`, `.status()`, `.eval(code, session_id="default")`, `.sessions()`, `.reset(session_id)`, `.delete(session_id)`
- **`ff.index`**: Local SQLite FTS5 BM25 code index (`state/code_index.sqlite3`, incremental by `mtime`/`size`, `~2 ms` search vs `~600 ms` ripgrep / `~3,180 ms` MCP).
  - `.build(roots)`, `.search(query, limit=10)`, `.stats()`
- **`ff.chrome`**: Hidden Owner Chrome via Universal Hub (`with ff.chrome.session() as c:` + `c.observe_compact()` / `distill_observe_payload()` for ~93% smaller ARIA/DOM snapshots).
- **`ff.shell`**: Zero-visible-console subprocess & PowerShell runner (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`, UTF-8) + Windows Job Object sandbox `.run_sandboxed(cmd, max_memory_mb=512, timeout=30.0)` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` + `PROCESS_MEMORY` cap via stdlib `ctypes`).
- **`ff.git`**: Unified Git & GitHub CLI facade (`.status()`, `.diff()`, `.log()`, `.pr_list()`, `.pr_status()`).
- **`ff.events`**: Non-blocking event aggregator (`.poll()`, `~9 ms`) combining TelegramBridge feed (`127.0.0.1:39085`) and workstation health (`bridge_ok`, `repl_running`, `k_free_gb`).
- **`ff.files`**: Atomic local file I/O & ripgrep search (`.read()`, `.write()`, `.patch(..., expected_sha256=...)`, `.search()`, `.ls()`, `.sha256()`).
- **`ff.tg`**: Lazy proxy to `K:\AgentInfra\TelegramBridge\tg_sdk.py` (`127.0.0.1:39085`).
- **`ff.drive`**: Zero-cache Google Drive streaming via `K:\AgentInfra\GoogleDriveDirect`.
- **`ff.hub`** & **`ff.gui`**: Universal Hub session context manager and fail-closed Desktop Grant guard.

## Verification
- `python -m unittest discover -s K:\AgentInfra\ff_sdk\tests` — **14/14 OK** (`1.71s`).
