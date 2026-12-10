"""Unit tests for FF Windows Bridge v4 FreeHand thin capabilities profile."""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runtime" / "bridge-v3"))

from ff_mcp_profiles import THIN_KERNEL_OPS, apply_capabilities_profile, resolve_profile


class TestMCPThinProfile(unittest.TestCase):
    def _sample_full_caps(self) -> tuple[dict, list[str]]:
        all_ops = sorted(set(THIN_KERNEL_OPS) | {f"legacy_op_{i:02d}" for i in range(62)})
        full = {
            "protocol_version": "ff-win-v3",
            "agent_sha256": "deadbeef" * 8,
            "device": "WIN-TEST",
            "operations": all_ops,
            "features": {
                "desktop_modes": ["coexist", "dedicated"],
                "interactive_foreground_default_denied": True,
                "durable_request_outcomes": True,
                "restricted_windows_mcp": True,
                "verbose_blob": "x" * 6000,
            },
            "agent_workflows": {"big_guide": "y" * 4000},
        }
        return full, all_ops

    def test_default_profile_is_full_and_backward_compatible(self) -> None:
        full, all_ops = self._sample_full_caps()
        shaped = apply_capabilities_profile(full, args={}, all_ops=all_ops, env={})
        self.assertEqual(shaped["profile"], "full")
        self.assertEqual(shaped["operations"], all_ops)
        self.assertIn("agent_workflows", shaped)
        self.assertIn("ff_sdk", shaped)
        self.assertEqual(shaped["ff_sdk"]["import"], "from ff_sdk import ff")

    def test_thin_profile_via_args_shrinks_payload_and_keeps_kernel_ops(self) -> None:
        full, all_ops = self._sample_full_caps()
        shaped = apply_capabilities_profile(full, args={"profile": "thin"}, all_ops=all_ops, env={})
        self.assertEqual(shaped["profile"], "thin")
        self.assertEqual(shaped["operations"], list(THIN_KERNEL_OPS))
        self.assertEqual(shaped["total_operations_available"], len(all_ops))
        self.assertNotIn("agent_workflows", shaped)
        self.assertTrue(shaped["features_summary"]["hub_available"])
        full_bytes = len(json.dumps(full))
        thin_bytes = len(json.dumps(shaped))
        self.assertLess(thin_bytes, full_bytes * 0.2)

    def test_env_var_thin_and_explicit_full_override(self) -> None:
        full, all_ops = self._sample_full_caps()
        self.assertEqual(resolve_profile({}, env={"FF_MCP_PROFILE": "thin"}), "thin")
        self.assertEqual(resolve_profile({"profile": "full"}, env={"FF_MCP_PROFILE": "thin"}), "full")
        shaped = apply_capabilities_profile(full, args={}, all_ops=all_ops, env={"FF_MCP_PROFILE": "THIN"})
        self.assertEqual(shaped["profile"], "thin")

    def test_invalid_profile_fails_closed(self) -> None:
        with self.assertRaises(ValueError) as ctx1:
            resolve_profile({"profile": "turbo"}, env={})
        self.assertEqual(str(ctx1.exception), "PROFILE_INVALID")

        with self.assertRaises(ValueError) as ctx2:
            resolve_profile({"profile": 123}, env={})
        self.assertEqual(str(ctx2.exception), "PROFILE_INVALID")


if __name__ == "__main__":
    unittest.main(verbosity=2)
