# FF Windows Bridge

**A fast, owner-controlled bridge that gives AI agents safe hands on your computer** — local shell & files, background browser automation, realtime screen access, and a plug-in system for custom integrations.

[![Latest Verified Release](https://img.shields.io/badge/release-v2026.11.27--full--core-blue)](https://github.com/Ai-b0ss/windows-bridge-core/releases/tag/v2026.11.27-full-core)
[![Public Core CI](https://github.com/Ai-b0ss/windows-bridge-core/actions/workflows/ci.yml/badge.svg)](https://github.com/Ai-b0ss/windows-bridge-core/actions/workflows/ci.yml)
[![Candidate Package & RPC Smoke](https://github.com/Ai-b0ss/windows-bridge-core/actions/workflows/candidate-install.yml/badge.svg)](https://github.com/Ai-b0ss/windows-bridge-core/actions/workflows/candidate-install.yml)
[![Transport & Recovery CI](https://github.com/Ai-b0ss/windows-bridge-core/actions/workflows/prelogin-recovery.yml/badge.svg)](https://github.com/Ai-b0ss/windows-bridge-core/actions/workflows/prelogin-recovery.yml)
[![Formal Verification Gate](https://github.com/Ai-b0ss/windows-bridge-core/actions/workflows/formal-verification-gate.yml/badge.svg)](https://github.com/Ai-b0ss/windows-bridge-core/actions/workflows/formal-verification-gate.yml)

---

## What It Does

FF Bridge connects AI assistants (**Gemini**, **ChatGPT**, **Claude**, or local CLI agents) to your machine while keeping you strictly in control:

- **Runs locally by default**: binds strictly to `127.0.0.1` under your user account and never exposes your PC to the internet unless you explicitly pair a remote transport.
- **Works in the background**: automates your signed-in Chrome in an isolated tab and runs scripts/commands silently without stealing your mouse, keyboard, or popping up console windows.
- **Stays under owner control**: explicit chat consent, per-window desktop grants, and a persistent on-screen **Stop** latch that halts agent input immediately.
- **Scales cleanly**: modular **Core + Plug-ins** architecture with a single `bridge` CLI to check health, manage addons, and track paired devices across Windows, macOS, and Linux.

```
AI Clients (Gemini / ChatGPT / CLI)
        │
        ▼
  Bridge Core   ──► Shell & Files · Browser Hub · Screen · Owner Security
        │
        ▼
  Plug-ins      ──► ff_sdk & Warm REPL · Telegram · Wake-on-LAN · Private Addons
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/PLUGINS.md`](docs/PLUGINS.md) for the full design.

---

## Quick Start (Portable Release ZIP)

1. Download **`Windows-Bridge-Full-Core-Remote-20261127-verified.zip`** (and verify against `SHA256SUMS.txt`) from the [**Latest Release (`v2026.11.27-full-core`)**](https://github.com/Ai-b0ss/windows-bridge-core/releases/tag/v2026.11.27-full-core).
   - *Do not run `install.ps1` directly from a raw `git clone`: the repository excludes vendored binary archives (`Python 3.13.9`, `Node.js 22.14.0`, `GitHub CLI 2.101.0`), which are assembled deterministically by `tools/build_portable_release.py`.*
2. Extract the archive and run **`INSTALL-FRIEND.cmd`** (or `powershell -ExecutionPolicy Bypass -File install.ps1`).
3. Verify your installation with the unified CLI or quick checker:
   ```powershell
   bridge status        # live Core services, Plugins, and Windows autostart summary
   bridge doctor        # health diagnostics with concrete fix hints
   bridge plugins list  # discovered public & private modules
   bridge init          # initialize local registry & plugins folder
   bridge pair <DEVICE> # register a second laptop or friend's PC
   ```
   *(Or run **`CHECK-BRIDGE.cmd`** to verify `127.0.0.1:39073`. To start/restart manually: `%LOCALAPPDATA%\FF-Windows-Bridge\START-FF.cmd`.)*
4. Optional ChatGPT / Agent Skills: download `Windows-Bridge-ChatGPT-Skill.zip` or `Windows-Bridge-ChatGPT-Plugin.zip` from the same release and follow [`CHATGPT-SKILL-INSTALL.md`](CHATGPT-SKILL-INSTALL.md).

---

## Core vs. Plug-ins

| Layer | Component | What It Provides | Reference |
| :--- | :--- | :--- | :--- |
| **Core** | **Loopback Runtime** (`runtime/bridge-v3/`) | Shell/Python execution, atomic file ops, detached jobs with bounded logs, UIA/Win32 & hidden desktop automation. | [`docs/OPERATOR_GUIDE_RU.md`](docs/OPERATOR_GUIDE_RU.md) |
| **Core** | **Browser Hub** (`cua_browser_*`, `ff_hub.py`) | Automates signed-in Chrome in an isolated background tab (`attach -> new_tab -> find -> act -> close`) without stealing focus. | [`skills/windows-bridge/SKILL.md`](skills/windows-bridge/SKILL.md) |
| **Core** | **Owner Consent & Stop Latch** (`cua_chat_permission.py`, `cua_owner_stop.py`) | Local opt-in, per-window grants, physical-input pause (`OWNER_ACTIVE`), and durable `stop.flag` across restarts. | [`docs/design/SKILL_FIRST_PERMISSION.md`](docs/design/SKILL_FIRST_PERMISSION.md), [`docs/design/DURABLE_OWNER_STOP_RU.md`](docs/design/DURABLE_OWNER_STOP_RU.md) |
| **Core** | **Zero-Drop Updates & Recovery** (`cua_socket_transfer.py`, `tools/cua_cold_*`) | Live socket handover (`WSADuplicateSocket`), transactional deployer, and offline SHA-verified cold rollback bundle. | [`docs/OPERATOR_COLD_UPGRADE_RU.md`](docs/OPERATOR_COLD_UPGRADE_RU.md) |
| **Transport** | **Cloudflare FlightController & GitHub Inbox** (`cloudflare-worker/`, `tools/cf-flight-controller/`, `runtime/github-transport/`) | Async handover for long commands (`__flight_poll`), `39073 -> 39076` failover, output spillover compaction, and multi-device GitHub transport. | [`REMOTE-PAIRING.md`](REMOTE-PAIRING.md), [`docs/design/CF_FLIGHT_CONTROLLER_RU.md`](docs/design/CF_FLIGHT_CONTROLLER_RU.md) |
| **CLI & Plugins** | **Unified CLI & Plug-in Standard** (`tools/bridge_cli.py`, `ff_sdk/`, `plugins/`) | Single `bridge status / doctor / plugins / devices` interface, `plugin.json` manifest standard, and low-latency local `ff_sdk` (Warm REPL + FTS5 index). | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/PLUGINS.md`](docs/PLUGINS.md) |
| **Addons** | **Optional Offline Addons & Hygiene** (`tools/optional_addons.py`, `tools/workstation_hygiene_engine.py`) | Keeps the Full Core ZIP compact (~62 MB) with SHA-256-pinned offline addons (`ADDONS.cmd`) and storage hygiene gates. | [`OPTIONAL-ADDONS.md`](OPTIONAL-ADDONS.md) |

---

## Three-Way Provenance Rule

`main` in this public repository, a published portable Release ZIP, and an installed runtime on a Windows PC are **three distinct artifacts** until verified:
- Merging a PR into `main` does **not** mutate published release archives or auto-deploy to any PC.
- `tools/build_portable_release.py` verifies every bundled file byte-for-byte against `git archive <HEAD>` (`core.autocrlf=false`), scans text files against credential regexes, and embeds `public_source_commit` into `release-manifest.json`.
- `python tools/runtime_parity.py --installed <BRIDGE_ROOT>/bridge-v3 --ref origin/main --disk` verifies byte-exact SHA-256 parity between `origin/main` and an installed `bridge-v3` directory without exposing file contents or local paths.

---

## Documentation Map

### Platform & Getting Started
- [**5-Minute Onboarding Guide (`docs/ONBOARDING.md`)**](docs/ONBOARDING.md) — `bridge init`, `bridge pair`, and connecting new laptops or friends.
- [**Platform Architecture (`docs/ARCHITECTURE.md`)**](docs/ARCHITECTURE.md) — three-layer design (Clients, Core, Plug-ins) and unified `bridge` CLI.
- [**Plug-in Standard (`docs/PLUGINS.md`)**](docs/PLUGINS.md) — `plugin.json` manifest format, local registry, and separating public vs. private addons.
- [**Operator Guide / Руководство владельца (RU)**](docs/OPERATOR_GUIDE_RU.md) — day-to-day operations, chat consent, durable `Stop`, Chrome without mouse, hot updates, and response codes.
- [**Cold Upgrade & Watchdog / Холодное обновление (RU)**](docs/OPERATOR_COLD_UPGRADE_RU.md) — `cua_cold_rollback_bundle.py`, standalone recovery kit, `cua_cold_recovery_watchdog.py`, and `39073` / `39076` dual-port safety.
- [**Repository Maintenance / Сопровождение репозитория (RU)**](docs/REPOSITORY_MAINTENANCE_RU.md) — directory layout, branch & squash-merge rules, and artifact parity.
- [**Migration Provenance / Проверка происхождения установки (RU)**](docs/MIGRATION_PROVENANCE_RU.md) — strict `manifest.json` verification against Git objects.
- [**Instructions for AI Agents (`AGENTS.md`)**](AGENTS.md) — binding trust model, routing order, testing, and privacy rules.
- [**Continuous Integration Policy (`CI_POLICY.md`)**](CI_POLICY.md) — free GitHub-hosted runner rules, active workflows, and open acceptance queue.

### Pairing, Skills & Addons
- [**ChatGPT Skill & Plugin Packaging**](CHATGPT-SKILL-INSTALL.md)
- [**Managing Paired Devices from ChatGPT**](CHATGPT-REMOTE-CONTROL.md)
- [**Consented Private GitHub Remote Pairing**](REMOTE-PAIRING.md)
- [**Optional Browser & Vision Addons**](OPTIONAL-ADDONS.md)

### Deep Architecture & Security Specs (`docs/design/`, `docs/security/`, `formal-spec/`)
- [`WINDOWS_SOCKET_HANDOVER_RU.md`](docs/design/WINDOWS_SOCKET_HANDOVER_RU.md) — zero-drop WinSock listener socket transfer.
- [`CF_FLIGHT_CONTROLLER_RU.md`](docs/design/CF_FLIGHT_CONTROLLER_RU.md) — async `FlightController v0.5.2`, `OUTCOME_UNKNOWN` dedupe reconciliation, and `ContextShield` log spillover.
- [`DURABLE_OWNER_STOP_RU.md`](docs/design/DURABLE_OWNER_STOP_RU.md) — persistent `Stop` latch across restarts.
- [`GITHUB_OUTBOX_RECOVERY_RU.md`](docs/design/GITHUB_OUTBOX_RECOVERY_RU.md) & [`GITHUB_EXPLICIT_DEVICE_RU.md`](docs/security/GITHUB_EXPLICIT_DEVICE_RU.md) — reliable delivery and explicit device targeting in GitHub transport.
- [`SKILL_FIRST_PERMISSION.md`](docs/design/SKILL_FIRST_PERMISSION.md) & [`PER_WINDOW_GRANTS.md`](docs/design/PER_WINDOW_GRANTS.md) — trust model and per-window desktop grants.
- [`P0_AGENT_PLATFORM.md`](docs/design/P0_AGENT_PLATFORM.md), [`P0_DURABLE_TASK_RECOVERY.md`](docs/design/P0_DURABLE_TASK_RECOVERY.md), [`P0_DETACHED_SESSION_IDENTITY.md`](docs/design/P0_DETACHED_SESSION_IDENTITY.md), [`P0_JOB_SESSION_CLEANUP.md`](docs/design/P0_JOB_SESSION_CLEANUP.md), [`P0_PERMISSION_BROKER.md`](docs/design/P0_PERMISSION_BROKER.md), [`P0_VENDOR_CLI_CONTRACTS.md`](docs/design/P0_VENDOR_CLI_CONTRACTS.md), [`P0_AGENT_WORKFLOW_DISCOVERY.md`](docs/design/P0_AGENT_WORKFLOW_DISCOVERY.md), [`P0_HIDDEN_NATIVE_ACCEPTANCE.md`](docs/design/P0_HIDDEN_NATIVE_ACCEPTANCE.md).
- [**Historical Archive (`docs/archive/`)**](docs/archive/README.md) — superseded design drafts and branch cleanup manifests.

---

## Verification Boundary & Open Hardware/Host Gates

Automated CI on GitHub-hosted Windows/Linux runners verifies source compilation, unit/contract suites (`950+` Python tests + Node transport/supervisor suites + formal schema/invariant gates), clean portable ZIP assembly, isolated `install.ps1` bootstrap, and loopback RPC smoke tests. Real hardware/account acceptance gates that require physical multi-device or host-UI trials remain tracked openly:
- [#4](https://github.com/Ai-b0ss/windows-bridge-core/issues/4) — Real second-device pairing, consent, and remote round-trip (`P0`).
- [#6](https://github.com/Ai-b0ss/windows-bridge-core/issues/6) — Optional browser/vision offline addon validation across target workloads (`P1`).
- [#7](https://github.com/Ai-b0ss/windows-bridge-core/issues/7) — CLI/API-first Windows automation routing with native hidden UI fallback (`P1`).
- [#14](https://github.com/Ai-b0ss/windows-bridge-core/issues/14) — Automatic Windows Bridge Skill selection across independent prompts in a fresh ChatGPT chat (`P0`).
- [#16](https://github.com/Ai-b0ss/windows-bridge-core/issues/16) — Three-way parity & end-to-end task-capable Cursor / Antigravity / Office acceptance (`P0`).

## Privacy & Clean Provenance

This repository starts from a clean audited initial commit (`200a50ec1592b3731d307838dd370a57cd1383c9`) and contains **no** machine hostnames, local user paths, VPN profiles, Cloudflare/GitHub tokens, or private operational logs. Note: GitHub preserves historical comment revision metadata and unreferenced closed-PR commits (`1962f26a` from closed PR [#109](https://github.com/Ai-b0ss/windows-bridge-core/pull/109)) at the platform level even after active PR/Issue bodies and comments are scrubbed. Never attach personal self-hosted Windows runners to public pull requests; see [`CI_POLICY.md`](CI_POLICY.md).
