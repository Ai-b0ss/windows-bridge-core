"""FF Windows Bridge v4 (FreeHand Edition) capabilities & MCP tool profiles.

Supports two profiles:
- "full" (default): 100% backward-compatible v3 manifest with all registered operations.
- "thin": FreeHand thin-kernel profile advertising only the 10 core kernel operations
  plus compact `ff_sdk` discovery metadata (~80%+ smaller token footprint).
"""
from __future__ import annotations

import importlib.util
import os
from typing import Any, Mapping, Sequence

VALID_PROFILES = ("full", "thin")

THIN_KERNEL_OPS: tuple[str, ...] = (
    "ping",
    "capabilities",
    "run_code",
    "hub",
    "read_file",
    "write_file",
    "edit_block",
    "desktop_mode_status",
    "set_desktop_mode",
    "request_status",
)


def resolve_profile(
    args: Mapping[str, Any] | None = None,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve active capabilities profile (`full` or `thin`), failing closed on invalid names."""
    source = env if env is not None else os.environ
    raw = None
    if isinstance(args, Mapping) and args.get("profile") is not None:
        raw = args.get("profile")
    elif source.get("FF_MCP_PROFILE"):
        raw = source.get("FF_MCP_PROFILE")
    if raw is None or raw == "":
        return "full"
    if not isinstance(raw, str):
        raise ValueError("PROFILE_INVALID")
    normalized = raw.strip().lower()
    if normalized not in VALID_PROFILES:
        raise ValueError("PROFILE_INVALID")
    return normalized


def detect_ff_sdk() -> dict[str, Any]:
    """Check whether local `ff_sdk` is importable inside `run_code` without importing it."""
    available = False
    try:
        available = importlib.util.find_spec("ff_sdk") is not None
    except Exception:
        available = False
    return {
        "available": available,
        "import": "from ff_sdk import ff",
        "help": "ff.help()",
        "modules": ["core", "hub", "chrome", "files", "tg", "drive", "shell", "gui"],
        "recommended_for_multi_step": True,
    }


def apply_capabilities_profile(
    result: dict[str, Any],
    *,
    args: Mapping[str, Any] | None = None,
    all_ops: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
    sdk_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Apply `full` or `thin` profile shaping to a Bridge `capabilities` response."""
    profile = resolve_profile(args, env=env)
    ops_list = sorted(all_ops) if all_ops is not None else list(result.get("operations") or [])
    sdk = sdk_info if sdk_info is not None else detect_ff_sdk()

    if profile == "full":
        shaped = dict(result)
        shaped["profile"] = "full"
        shaped["supported_profiles"] = list(VALID_PROFILES)
        shaped["ff_sdk"] = sdk
        return shaped

    ops_set = set(ops_list)
    thin_ops = [op for op in THIN_KERNEL_OPS if op in ops_set]
    raw_features = result.get("features") if isinstance(result.get("features"), dict) else {}
    return {
        "protocol_version": result.get("protocol_version"),
        "agent_sha256": result.get("agent_sha256"),
        "device": result.get("device"),
        "profile": "thin",
        "supported_profiles": list(VALID_PROFILES),
        "operations": thin_ops,
        "total_operations_available": len(ops_list),
        "full_profile_hint": "Call capabilities with args={'profile': 'full'} for the complete v3 manifest.",
        "ff_sdk": sdk,
        "features_summary": {
            "desktop_modes": raw_features.get("desktop_modes", ["coexist", "dedicated"]),
            "interactive_foreground_default_denied": raw_features.get("interactive_foreground_default_denied", True),
            "durable_request_outcomes": raw_features.get("durable_request_outcomes", True),
            "restricted_windows_mcp": raw_features.get("restricted_windows_mcp", True),
            "hub_available": "hub" in ops_set,
        },
    }
