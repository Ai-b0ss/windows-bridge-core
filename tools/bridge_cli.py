#!/usr/bin/env python3
"""Unified CLI for FF Bridge (Core + Plugins + Fleet).

Commands:
    bridge status [--json] [--verbose]
    bridge doctor [--json]
    bridge plugins list [--json]
    bridge plugins init <name> [--dir PATH] [--scope public|private] [--port PORT]
    bridge devices [--json]
    bridge init [--root PATH] [--role ROLE] [--install-shim] [--force] [--json]
    bridge pair <device> [--os OS] [--role ROLE] [--transport TRANSPORT] [--notes TEXT] [--json]

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


CLI_VERSION = "0.2.0"

DEFAULT_CORE_SERVICES: list[dict[str, Any]] = [
    {
        "id": "bridge-core",
        "name": "Bridge Core",
        "port": 39073,
        "health_url": "http://127.0.0.1:39073/health",
        "required": True,
        "description": "Primary local loopback RPC & process runtime",
    },
    {
        "id": "universal-hub",
        "name": "Universal Hub",
        "port": 39090,
        "health_url": "http://127.0.0.1:39090/health",
        "required": False,
        "description": "Browser CDP, sessions, and unified agent gateway",
    },
    {
        "id": "backup-core",
        "name": "Backup Core (Prelogin)",
        "port": 39076,
        "health_url": "http://127.0.0.1:39076/health",
        "required": False,
        "description": "Failover loopback bridge listener",
    },
    {
        "id": "realtime-screen",
        "name": "Realtime Screen",
        "port": 39097,
        "health_url": "http://127.0.0.1:39097/health",
        "required": False,
        "description": "Low-latency screen diff & video ring buffer",
    },
]

REQUIRED_PLUGIN_FIELDS = ("name", "version", "scope", "description")
VALID_PLUGIN_SCOPES = ("public", "private")


def probe_endpoint(port: int | None, health_url: str | None = None, timeout: float = 1.0) -> dict[str, Any]:
    """Probe a local loopback service via HTTP (with TCP fallback)."""
    if not port and not health_url:
        return {"state": "READY", "latency_ms": None, "detail": "on-demand (no daemon port)"}

    start = time.perf_counter()
    url = health_url or (f"http://127.0.0.1:{port}/health" if port else None)

    if url:
        try:
            req = urllib.request.Request(url, method="GET")
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                elapsed = round((time.perf_counter() - start) * 1000, 1)
                raw = resp.read(2048).decode("utf-8", errors="replace")
                detail = f"HTTP {resp.status}"
                try:
                    data = json.loads(raw)
                    if isinstance(data, dict):
                        ver = data.get("version")
                        svc = data.get("service")
                        if ver and svc:
                            detail = f"{svc} v{ver}"
                        elif ver:
                            detail = f"v{ver}"
                        elif svc:
                            detail = str(svc)
                except Exception:
                    pass
                return {"state": "UP", "latency_ms": elapsed, "detail": detail}
        except urllib.error.HTTPError as exc:
            elapsed = round((time.perf_counter() - start) * 1000, 1)
            # 401/403/405/501 on loopback confirm the authenticated/POST-only daemon is live
            if exc.code in (401, 403, 405, 501):
                label = "auth-protected" if exc.code in (401, 403) else "rpc-ready"
                return {"state": "UP", "latency_ms": elapsed, "detail": f"{label} (HTTP {exc.code})"}
            return {"state": "DEGRADED", "latency_ms": elapsed, "detail": f"HTTP {exc.code}"}
        except Exception:
            pass

    if port:
        try:
            with socket.create_connection(("127.0.0.1", int(port)), timeout=timeout):
                elapsed = round((time.perf_counter() - start) * 1000, 1)
                return {"state": "UP", "latency_ms": elapsed, "detail": "tcp-listening"}
        except Exception:
            pass

    return {"state": "DOWN", "latency_ms": None, "detail": "not listening"}


def find_registry_path(explicit: str | None = None) -> Path | None:
    """Locate optional bridge-registry.json without assuming personal paths."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_reg = os.environ.get("FF_BRIDGE_REGISTRY")
    if env_reg:
        candidates.append(Path(env_reg))
    env_root = os.environ.get("FF_BRIDGE_ROOT")
    if env_root:
        candidates.append(Path(env_root) / "bridge-registry.json")

    script_root = Path(__file__).resolve().parent.parent
    candidates.append(script_root / "bridge-registry.json")
    candidates.append(Path.cwd() / "bridge-registry.json")

    for c in candidates:
        if c.is_file():
            return c
    return None


def load_registry(explicit: str | None = None) -> tuple[dict[str, Any], Path | None]:
    path = find_registry_path(explicit)
    if not path:
        return {}, None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data, path
    except Exception:
        pass
    return {}, path


def validate_plugin_manifest(data: Any) -> list[str]:
    """Return a list of validation errors for a plugin.json object."""
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["manifest must be a JSON object"]
    for field in REQUIRED_PLUGIN_FIELDS:
        val = data.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"missing or empty required field '{field}'")
    scope = data.get("scope")
    if isinstance(scope, str) and scope not in VALID_PLUGIN_SCOPES:
        errors.append(f"scope must be one of {VALID_PLUGIN_SCOPES}, got {scope!r}")
    port = data.get("port")
    if port is not None and (not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535)):
        errors.append(f"port must be an integer 1..65535 or null, got {port!r}")
    return errors


def discover_plugins(registry: dict[str, Any], extra_dirs: list[str] | None = None) -> list[dict[str, Any]]:
    """Scan plugin roots for */plugin.json manifests."""
    roots: list[Path] = []
    if extra_dirs:
        roots.extend(Path(p) for p in extra_dirs if p)
    env_dirs = os.environ.get("FF_BRIDGE_PLUGIN_DIRS", "")
    if env_dirs:
        roots.extend(Path(p) for p in env_dirs.split(os.pathsep) if p.strip())
    for p in registry.get("plugin_dirs", []):
        if isinstance(p, str) and p.strip():
            roots.append(Path(p))

    script_root = Path(__file__).resolve().parent.parent
    default_plugins = script_root / "plugins"
    if default_plugins.is_dir():
        roots.append(default_plugins)

    seen_paths: set[str] = set()
    plugins: list[dict[str, Any]] = []

    for root in roots:
        if not root.is_dir():
            continue
        try:
            entries = sorted(root.iterdir(), key=lambda x: x.name.lower())
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir():
                continue
            manifest_file = entry / "plugin.json"
            if not manifest_file.is_file():
                continue
            key = str(manifest_file.resolve())
            if key in seen_paths:
                continue
            seen_paths.add(key)
            try:
                raw = json.loads(manifest_file.read_text(encoding="utf-8"))
                errs = validate_plugin_manifest(raw)
            except Exception as exc:
                raw = {"name": entry.name, "version": "?", "scope": "private", "description": ""}
                errs = [f"invalid JSON: {exc}"]
            plugins.append(
                {
                    "manifest_path": str(manifest_file),
                    "dir": str(entry),
                    "manifest": raw if isinstance(raw, dict) else {},
                    "errors": errs,
                }
            )
    return plugins


def get_windows_task_summary() -> dict[str, Any] | None:
    """Summarize FF-* scheduled tasks on Windows without launching visible windows."""
    if platform.system() != "Windows":
        return None
    cmd = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-ScheduledTask | Where-Object { $_.TaskName -match '^FF-' } | "
        "Select-Object TaskName, @{N='State';E={$_.State.ToString()}} | ConvertTo-Json -Compress",
    ]
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=6, creationflags=creationflags)
        if p.returncode != 0 or not p.stdout.strip():
            return None
        parsed = json.loads(p.stdout)
        tasks = parsed if isinstance(parsed, list) else [parsed]
        counts = {"Running": 0, "Ready": 0, "Disabled": 0, "Other": 0}
        disabled_names: list[str] = []
        for t in tasks:
            st = str(t.get("State", "Other"))
            if st in counts:
                counts[st] += 1
            else:
                counts["Other"] += 1
            if st == "Disabled":
                disabled_names.append(str(t.get("TaskName", "")))
        return {
            "total": len(tasks),
            "counts": counts,
            "disabled_tasks": sorted(disabled_names),
        }
    except Exception:
        return None


def build_status(registry: dict[str, Any], registry_path: Path | None, include_tasks: bool = True) -> dict[str, Any]:
    core_defs = registry.get("core_services") or DEFAULT_CORE_SERVICES
    core_results: list[dict[str, Any]] = []
    for svc in core_defs:
        probe = probe_endpoint(svc.get("port"), svc.get("health_url"))
        core_results.append(
            {
                "id": svc.get("id", svc.get("name", "unknown")),
                "name": svc.get("name", svc.get("id", "unknown")),
                "port": svc.get("port"),
                "required": bool(svc.get("required", False)),
                **probe,
            }
        )

    plugin_records = discover_plugins(registry)
    plugin_results: list[dict[str, Any]] = []
    for rec in plugin_records:
        m = rec["manifest"]
        probe = probe_endpoint(m.get("port"), m.get("health_url"))
        plugin_results.append(
            {
                "name": m.get("name", Path(rec["dir"]).name),
                "version": m.get("version", "?"),
                "scope": m.get("scope", "private"),
                "port": m.get("port"),
                "description": m.get("description", ""),
                "manifest_path": rec["manifest_path"],
                "errors": rec["errors"],
                **probe,
            }
        )

    tasks = get_windows_task_summary() if include_tasks else None
    return {
        "cli_version": CLI_VERSION,
        "platform": platform.system(),
        "registry_path": str(registry_path) if registry_path else None,
        "core": core_results,
        "plugins": plugin_results,
        "tasks": tasks,
    }


def build_doctor(status: dict[str, Any]) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []

    core_by_id = {c["id"]: c for c in status["core"]}
    primary = core_by_id.get("bridge-core")
    if primary and primary["state"] == "UP":
        checks.append({"name": "Bridge Core (:39073)", "ok": True, "detail": primary["detail"], "fix": None})
    else:
        checks.append(
            {
                "name": "Bridge Core (:39073)",
                "ok": False,
                "detail": primary["detail"] if primary else "not configured",
                "fix": "Start the bridge runtime (START-FF.cmd or FF-Bridge-V3-Keeper task).",
            }
        )

    hub = core_by_id.get("universal-hub")
    if hub:
        checks.append(
            {
                "name": "Universal Hub (:39090)",
                "ok": hub["state"] == "UP",
                "detail": hub["detail"],
                "fix": None if hub["state"] == "UP" else "Check FF-Universal-Agent-Hub scheduled task.",
            }
        )

    invalid_plugins = [p for p in status["plugins"] if p["errors"]]
    checks.append(
        {
            "name": f"Plugin manifests ({len(status['plugins'])} found)",
            "ok": len(invalid_plugins) == 0,
            "detail": "all valid" if not invalid_plugins else f"{len(invalid_plugins)} invalid",
            "fix": None
            if not invalid_plugins
            else "Fix plugin.json errors in: " + ", ".join(p["name"] for p in invalid_plugins),
        }
    )

    down_plugins = [p for p in status["plugins"] if p["port"] and p["state"] == "DOWN"]
    if status["plugins"]:
        checks.append(
            {
                "name": "Plugin daemons",
                "ok": len(down_plugins) == 0,
                "detail": "all listening" if not down_plugins else f"down: {', '.join(p['name'] for p in down_plugins)}",
                "fix": None
                if not down_plugins
                else "Restart stopped plugin tasks or run 'bridge plugins list' for details.",
            }
        )

    # Disk space check on current bridge root
    root_dir = Path(status["registry_path"]).parent if status["registry_path"] else Path.cwd()
    try:
        usage = shutil.disk_usage(root_dir)
        free_gb = round(usage.free / (1024**3), 1)
        checks.append(
            {
                "name": f"Disk space ({root_dir.anchor or root_dir})",
                "ok": free_gb >= 5.0,
                "detail": f"{free_gb} GB free",
                "fix": None if free_gb >= 5.0 else "Free up at least 5 GB on the bridge drive.",
            }
        )
    except Exception:
        pass

    tasks = status.get("tasks")
    if tasks:
        disabled = tasks["counts"].get("Disabled", 0)
        checks.append(
            {
                "name": f"Windows autostart tasks ({tasks['total']} FF-*)",
                "ok": disabled <= 3,
                "detail": (
                    f"{tasks['counts']['Running']} running, "
                    f"{tasks['counts']['Ready']} ready, {disabled} disabled"
                ),
                "fix": None
                if disabled <= 3
                else "Archive or remove legacy disabled FF-* tasks to keep Task Scheduler clean.",
            }
        )

    all_ok = all(c["ok"] for c in checks)
    return {"ok": all_ok, "checks": checks}


def render_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], len(cell))
    fmt = "  ".join(f"{{:<{w}}}" for w in widths)
    lines = [fmt.format(*headers), "  ".join("-" * w for w in widths)]
    for row in rows:
        lines.append(fmt.format(*row))
    return "\n".join(lines)


def cmd_status(args: argparse.Namespace) -> int:
    registry, reg_path = load_registry(args.registry)
    st = build_status(registry, reg_path, include_tasks=not args.no_tasks)
    if args.json:
        print(json.dumps(st, indent=2, ensure_ascii=False))
        return 0

    print(f"FF Bridge Status (CLI v{CLI_VERSION}, {st['platform']})")
    if st["registry_path"]:
        print(f"Registry: {st['registry_path']}")
    print()

    print("CORE SERVICES")
    core_rows = [
        [
            c["name"],
            str(c["port"] or "-"),
            c["state"],
            f"{c['latency_ms']} ms" if c["latency_ms"] is not None else "-",
            c["detail"],
        ]
        for c in st["core"]
    ]
    print(render_table(["Service", "Port", "State", "Latency", "Detail"], core_rows))
    print()

    print(f"PLUGINS ({len(st['plugins'])})")
    if st["plugins"]:
        pl_rows = [
            [
                p["name"],
                p["version"],
                p["scope"],
                str(p["port"] or "-"),
                p["state"],
                p["detail"] if not p["errors"] else f"ERR: {p['errors'][0]}",
            ]
            for p in st["plugins"]
        ]
        print(render_table(["Plugin", "Version", "Scope", "Port", "State", "Detail"], pl_rows))
    else:
        print("  No plugins discovered. Add plugin.json manifests or configure plugin_dirs in bridge-registry.json.")

    if st["tasks"]:
        c = st["tasks"]["counts"]
        print()
        print(
            f"WINDOWS AUTOSTART (FF-*): {st['tasks']['total']} total "
            f"({c['Running']} running, {c['Ready']} ready, {c['Disabled']} disabled)"
        )
        if args.verbose and st["tasks"]["disabled_tasks"]:
            print("  Disabled: " + ", ".join(st["tasks"]["disabled_tasks"]))

    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    registry, reg_path = load_registry(args.registry)
    st = build_status(registry, reg_path, include_tasks=not args.no_tasks)
    doc = build_doctor(st)
    if args.json:
        print(json.dumps(doc, indent=2, ensure_ascii=False))
        return 0 if doc["ok"] else 1

    print(f"FF Bridge Doctor (CLI v{CLI_VERSION})")
    print()
    for chk in doc["checks"]:
        badge = "PASS" if chk["ok"] else "WARN"
        print(f"  [{badge}] {chk['name']}: {chk['detail']}")
        if chk["fix"]:
            print(f"         Fix: {chk['fix']}")
    print()
    print("Overall:", "HEALTHY" if doc["ok"] else "ATTENTION NEEDED")
    return 0 if doc["ok"] else 1


def cmd_plugins_list(args: argparse.Namespace) -> int:
    registry, reg_path = load_registry(args.registry)
    st = build_status(registry, reg_path, include_tasks=False)
    if args.json:
        print(json.dumps(st["plugins"], indent=2, ensure_ascii=False))
        return 0
    if not st["plugins"]:
        print("No plugins discovered.")
        return 0
    rows = [
        [p["name"], p["version"], p["scope"], str(p["port"] or "-"), p["state"], p["description"]]
        for p in st["plugins"]
    ]
    print(render_table(["Plugin", "Version", "Scope", "Port", "State", "Description"], rows))
    return 0


def cmd_plugins_init(args: argparse.Namespace) -> int:
    name = args.name.strip()
    if not name or any(ch in name for ch in r'\/:*?"<>| '):
        print(f"Error: invalid plugin name {name!r} (use lowercase letters, digits, hyphens).", file=sys.stderr)
        return 2
    base_dir = Path(args.dir) if args.dir else (Path.cwd() / "plugins")
    target_dir = base_dir / name
    target_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = target_dir / "plugin.json"
    if manifest_path.exists() and not args.force:
        print(f"Error: {manifest_path} already exists (pass --force to overwrite).", file=sys.stderr)
        return 1
    manifest = {
        "name": name,
        "version": "0.1.0",
        "scope": args.scope,
        "description": args.description or f"{name} plugin for FF Bridge",
        "port": args.port,
        "health_url": f"http://127.0.0.1:{args.port}/health" if args.port else None,
        "entrypoint": None,
        "autostart_task": None,
    }
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Created plugin manifest: {manifest_path}")
    return 0


def cmd_devices(args: argparse.Namespace) -> int:
    registry, reg_path = load_registry(args.registry)
    devices = registry.get("devices", [])
    if args.json:
        print(json.dumps({"registry_path": str(reg_path) if reg_path else None, "devices": devices}, indent=2, ensure_ascii=False))
        return 0
    if not devices:
        print("No devices registered. Add a 'devices' array to your local bridge-registry.json (keep it untracked).")
        return 0
    rows = [
        [
            str(d.get("name", "-")),
            str(d.get("os", "-")),
            str(d.get("role", "-")),
            str(d.get("transport", "-")),
            str(d.get("notes", "")),
        ]
        for d in devices
    ]
    print(render_table(["Device", "OS", "Role", "Transport", "Notes"], rows))
    return 0



def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.root).resolve() if args.root else Path.cwd().resolve()
    root.mkdir(parents=True, exist_ok=True)
    plugins_dir = root / "plugins"
    plugins_dir.mkdir(parents=True, exist_ok=True)
    reg_path = Path(args.registry).resolve() if args.registry else (root / "bridge-registry.json")

    created_registry = False
    if reg_path.exists() and not args.force:
        registry = json.loads(reg_path.read_text(encoding="utf-8"))
    else:
        hostname = socket.gethostname() or "LOCAL-MACHINE"
        registry = {
            "plugin_dirs": [str(plugins_dir)],
            "devices": [
                {
                    "name": hostname,
                    "os": platform.system(),
                    "role": args.role,
                    "transport": "loopback-only",
                    "notes": "Initialized via bridge init",
                }
            ],
        }
        reg_path.write_text(json.dumps(registry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        created_registry = True

    shim_installed = None
    if args.install_shim and platform.system() == "Windows":
        local_bin = Path.home() / ".local" / "bin"
        local_bin.mkdir(parents=True, exist_ok=True)
        shim_path = local_bin / "bridge.cmd"
        script_abs = Path(__file__).resolve()
        shim_body = (
            "@echo off\r\n"
            "setlocal\r\n"
            f'set "FF_BRIDGE_REGISTRY={reg_path}"\r\n'
            'set "PY_EMBED=%LOCALAPPDATA%\\FF-Windows-Bridge\\tools\\python-3.13.9-embed\\python.exe"\r\n'
            'if exist "%PY_EMBED%" (\r\n'
            f'  "%PY_EMBED%" "{script_abs}" %*\r\n'
            "  exit /b %ERRORLEVEL%\r\n"
            ")\r\n"
            f'python "{script_abs}" %*\r\n'
            "exit /b %ERRORLEVEL%\r\n"
        )
        shim_path.write_text(shim_body, encoding="utf-8")
        shim_installed = str(shim_path)

    gh_found = shutil.which("gh") is not None
    result = {
        "ok": True,
        "root": str(root),
        "plugins_dir": str(plugins_dir),
        "registry_path": str(reg_path),
        "created_registry": created_registry,
        "shim_installed": shim_installed,
        "python": platform.python_version(),
        "gh_cli": gh_found,
    }
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    print(f"FF Bridge Init (CLI v{CLI_VERSION})")
    print(f"  Root:     {root}")
    print(f"  Plugins:  {plugins_dir}")
    print(f"  Registry: {reg_path} ({'created' if created_registry else 'kept existing'})")
    if shim_installed:
        print(f"  CLI Shim: {shim_installed}")
    print(f"  Python:   {result['python']} | gh CLI: {'found' if gh_found else 'not found (optional)'}")
    print()
    print("Next steps:")
    print("  1. Run 'bridge status' to inspect live services and plugins.")
    print("  2. Run 'bridge doctor' to verify health and autostart.")
    print("  3. Run 'bridge pair <DEVICE>' to register a second laptop or friend's machine.")
    return 0


def cmd_pair(args: argparse.Namespace) -> int:
    name = args.device.strip()
    if not name:
        print("Error: device name cannot be empty.", file=sys.stderr)
        return 2

    registry, reg_path = load_registry(args.registry)
    if reg_path is None:
        reg_path = Path(args.registry).resolve() if args.registry else (Path.cwd() / "bridge-registry.json")
    devices = list(registry.get("devices", []))
    entry = {
        "name": name,
        "os": args.os,
        "role": args.role,
        "transport": args.transport,
        "notes": args.notes or "",
    }
    updated = False
    for idx, existing in enumerate(devices):
        if str(existing.get("name", "")).lower() == name.lower():
            devices[idx] = entry
            updated = True
            break
    if not updated:
        devices.append(entry)
    registry["devices"] = devices
    reg_path.write_text(json.dumps(registry, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    steps = [
        f"On {name}, download the latest verified FF Bridge release ZIP (or clone for macOS/Linux).",
        "Run INSTALL-FRIEND.cmd (Windows) or 'python3 tools/bridge_cli.py init' to bootstrap locally.",
        f"Configure transport '{args.transport}' (see REMOTE-PAIRING.md or docs/CLOUDFLARE_WORKER_SETUP.md) and verify with 'bridge doctor'.",
    ]
    payload = {
        "ok": True,
        "action": "updated" if updated else "added",
        "registry_path": str(reg_path),
        "device": entry,
        "onboarding_steps": steps,
    }
    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    print(f"{'Updated' if updated else 'Registered'} device '{name}' in {reg_path}")
    print()
    print(f"5-minute onboarding checklist for {name} ({args.os}, {args.transport}):")
    for i, step in enumerate(steps, 1):
        print(f"  {i}. {step}")
    return 0

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bridge", description="Unified CLI for FF Bridge Core, Plugins, and Devices")
    parser.add_argument("--registry", help="Path to bridge-registry.json")
    sub = parser.add_subparsers(dest="command")

    p_status = sub.add_parser("status", help="Show live status of Core services, Plugins, and Autostart")
    p_status.add_argument("--json", action="store_true", help="Output JSON")
    p_status.add_argument("--verbose", action="store_true", help="Show detailed task lists")
    p_status.add_argument("--no-tasks", action="store_true", help="Skip Windows Task Scheduler scan")
    p_status.set_defaults(func=cmd_status)

    p_doc = sub.add_parser("doctor", help="Run health diagnostics and show actionable fixes")
    p_doc.add_argument("--json", action="store_true", help="Output JSON")
    p_doc.add_argument("--no-tasks", action="store_true", help="Skip Windows Task Scheduler scan")
    p_doc.set_defaults(func=cmd_doctor)

    p_plug = sub.add_parser("plugins", help="List or scaffold FF Bridge plugins")
    plug_sub = p_plug.add_subparsers(dest="plugins_command")

    p_pl_list = plug_sub.add_parser("list", help="List discovered plugins")
    p_pl_list.add_argument("--json", action="store_true", help="Output JSON")
    p_pl_list.set_defaults(func=cmd_plugins_list)

    p_pl_init = plug_sub.add_parser("init", help="Scaffold a new plugin.json manifest")
    p_pl_init.add_argument("name", help="Plugin slug (e.g. my-addon)")
    p_pl_init.add_argument("--dir", help="Parent directory for the plugin folder (default: ./plugins)")
    p_pl_init.add_argument("--scope", choices=VALID_PLUGIN_SCOPES, default="public", help="Plugin visibility scope")
    p_pl_init.add_argument("--port", type=int, default=None, help="Optional loopback daemon port")
    p_pl_init.add_argument("--description", default="", help="Short plugin description")
    p_pl_init.add_argument("--force", action="store_true", help="Overwrite existing plugin.json")
    p_pl_init.set_defaults(func=cmd_plugins_init)

    p_dev = sub.add_parser("devices", help="List locally registered fleet devices")
    p_dev.add_argument("--json", action="store_true", help="Output JSON")
    p_dev.set_defaults(func=cmd_devices)


    p_init = sub.add_parser("init", help="Initialize local bridge-registry.json and plugins folder")
    p_init.add_argument("--root", help="Bridge root directory (default: current directory)")
    p_init.add_argument("--role", default="primary", help="Role label for this machine (default: primary)")
    p_init.add_argument("--install-shim", action="store_true", help="Install bridge.cmd into ~/.local/bin on Windows")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing bridge-registry.json")
    p_init.add_argument("--json", action="store_true", help="Output JSON")
    p_init.set_defaults(func=cmd_init)

    p_pair = sub.add_parser("pair", help="Register a device in local bridge-registry.json and print onboarding steps")
    p_pair.add_argument("device", help="Device hostname or friendly ID (e.g. LAPTOP-DEV)")
    p_pair.add_argument("--os", default="Windows", choices=("Windows", "macOS", "Linux"), help="Target OS")
    p_pair.add_argument("--role", default="friend", help="Role (primary, laptop, family, friend, server)")
    p_pair.add_argument("--transport", default="cloudflare-mcp", help="Transport (cloudflare-mcp, github-issues, loopback-only)")
    p_pair.add_argument("--notes", default="", help="Optional notes")
    p_pair.add_argument("--json", action="store_true", help="Output JSON")
    p_pair.set_defaults(func=cmd_pair)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
