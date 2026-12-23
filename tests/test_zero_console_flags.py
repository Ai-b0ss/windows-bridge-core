"""Regression guard: never combine DETACHED_PROCESS and CREATE_NO_WINDOW.

On Windows, passing DETACHED_PROCESS | CREATE_NO_WINDOW to CreateProcessW
causes console children (powershell.exe, cmd.exe) to exit silently without
running, which caused FF-Unified-Supervisor to crash-loop bridge_v3_keeper.
"""

from pathlib import Path
import ast
import unittest


REPO_ROOT = Path(__file__).resolve().parents[1]
SCAN_DIRS = ("tools", "ff_sdk", "runtime")


def _extract_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.add(sub.id)
        elif isinstance(sub, ast.Attribute):
            names.add(sub.attr)
    return names


class TestZeroConsoleFlags(unittest.TestCase):
    def test_no_detached_plus_no_window_combination(self) -> None:
        violations: list[str] = []
        for rel_dir in SCAN_DIRS:
            root = REPO_ROOT / rel_dir
            if not root.is_dir():
                continue
            for py_file in sorted(root.rglob("*.py")):
                text = py_file.read_text(encoding="utf-8", errors="ignore")
                if "DETACHED_PROCESS" not in text or "CREATE_NO_WINDOW" not in text:
                    continue
                tree = ast.parse(text, filename=str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                        names = _extract_names(node)
                        if "DETACHED_PROCESS" in names and "CREATE_NO_WINDOW" in names:
                            rel = py_file.relative_to(REPO_ROOT).as_posix()
                            violations.append(f"{rel}:{node.lineno}")
        self.assertEqual(
            violations,
            [],
            f"Forbidden DETACHED_PROCESS | CREATE_NO_WINDOW combination found: {violations}",
        )

    def test_ff_supervisor_syntax_and_flags(self) -> None:
        sup = REPO_ROOT / "tools" / "ops" / "ff_supervisor.py"
        self.assertTrue(sup.is_file(), "tools/ops/ff_supervisor.py must exist")
        text = sup.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(sup))
        used_names = _extract_names(tree)
        self.assertIn("CREATE_NO_WINDOW", used_names)
        self.assertIn("CREATE_NEW_PROCESS_GROUP", used_names)
        self.assertNotIn("DETACHED_PROCESS", used_names)


if __name__ == "__main__":
    unittest.main()
