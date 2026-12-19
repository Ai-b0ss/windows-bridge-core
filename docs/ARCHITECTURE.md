# FF Bridge Architecture

FF Bridge gives AI agents fast, owner-controlled access to your computer without turning your machine into a fragile pile of one-off scripts. The platform is organized into **three clean layers**:

```
  [ AI Clients ]      Gemini   ·   ChatGPT   ·   Claude   ·   Local CLI
                           │
                           ▼  MCP / Loopback RPC / Remote Transport
  [ Bridge Core ]     Shell & Files  ·  Browser Hub  ·  Screen  ·  Security
                           │
                           ▼  Standard plugin.json manifests
  [ Plug-ins ]        SDK & REPL  ·  Telegram  ·  Wake-on-LAN  ·  Private Addons
```

## 1. Interfaces (Clients)

Any AI assistant or local script talks to the bridge through a single protocol boundary:
- **Local Loopback (`127.0.0.1:39073`)**: Default, zero-network mode bound strictly to localhost.
- **Cloudflare Worker MCP (`cloudflare-worker/`)**: Optional remote tunnel with OAuth/Bearer protection and async flight handling (`FlightController`).
- **Private GitHub Transport (`runtime/github-transport/`)**: Optional async transport over a private repository for multi-device setups without opening inbound ports.

## 2. Bridge Core (`runtime/bridge-v3/`)

The open-source core includes only capabilities that every user benefits from:
- **Shell, Processes & Files**: Fast command execution, detached jobs with bounded logs, and atomic file operations.
- **Universal Browser Hub (`:39090`)**: Background Chrome automation in an isolated tab without stealing mouse/keyboard focus.
- **Screen & Realtime (`:39097`)**: Low-latency screen capture and bounded GUI control.
- **Owner-First Security**: Local opt-in consent, per-window desktop grants, a durable on-screen `Stop` latch, and strict zero-visible-console background execution on Windows.

## 3. Plug-in Layer (`plugins/` + `bridge-registry.json`)

Everything beyond the universal core lives as an independent module described by a lightweight `plugin.json` manifest (see [`docs/PLUGINS.md`](PLUGINS.md)):
- **Public Plugins**: Reusable modules such as `ff_sdk` (Warm Python REPL + SQLite FTS5 code index), Telegram connectors, Wake-on-LAN power control, or chat auto-reattach helpers.
- **Private Local Plugins**: Personal or organization-specific connectors (university portals, internal tools, private scripts) that register with the same `bridge` CLI via your untracked local `bridge-registry.json` — keeping the public repository completely clean.

## Unified Control (`bridge` CLI)

Instead of checking individual ports or Task Scheduler entries by hand, `tools/bridge_cli.py` (invoked via `bridge.cmd` on Windows or `python3 tools/bridge_cli.py`) provides a single entry point:
- `bridge status` — live table of Core services, discovered Plugins, and Windows autostart tasks.
- `bridge doctor` — health diagnostics with concrete fix hints (`--json` supported).
- `bridge plugins list` / `bridge plugins init <name>` — inspect or scaffold modules.
- `bridge devices` — view your local fleet registry (from untracked `bridge-registry.json`).
