# FF Windows Bridge — Formal Specification & Verification Suite

## Layout
- `tla/` — TLC-ready TLA+ models & configs:
  - `FlightProtocol.tla` / `.cfg` — `FlightController` + Cloudflare `DeviceHub` DO + `RequestJournal`
  - `HubLifecycle.tla` / `.cfg` — Universal Hub session/resource lifecycle, `maintain()`, and Chrome 158 `defaultBrowserContextId` verification
  - `DesktopArbiter.tla` / `.cfg` — `DesktopModes`, `OwnerStop` preemption, FIFO `ResourceLeases`, `HumanInputArbiter`, and atomic `active-release.json` swap/rollback
- `schemas/` — Draft 2020-12 JSON Schemas (`ff-win-v3-result-v1`, `ff-bridge-active-release-v1`, `ff-flight-ticket-v1`, `ff-chat-permission-v1`, `cua-runtime-install-v1`).
- `contracts/secret_scrub_vectors.json` — 32 cross-runtime secret-scrubber parity vectors (`policy.ts` vs `flight-controller.mjs`).
