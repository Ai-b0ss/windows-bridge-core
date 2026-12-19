import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime" / "bridge-v3"))
import ff_win_v3_agent as core


class SearchFilesTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for directory in ("test-a", "other", "other/test-child"):
            path = self.root / directory
            path.mkdir()
            (path / "Test.txt").touch()
        (self.root / "test.txt").touch()

    def search(self, limit=200):
        with patch.object(core, "enforce_allowed") as allowed:
            data = core.op_search_files({"path": str(self.root), "query": "TEst", "max_results": limit})
            allowed.assert_called_once_with(self.root)
        return data

    def test_order_and_truncation(self):
        expected = [str(Path(base) / name) for base, dirs, files in os.walk(self.root)
                    for name in dirs + files if "test" in name.lower()]
        for limit in (1, 3, len(expected), 200):
            self.assertEqual(self.search(limit), {"results": expected[:limit], "matches": expected[:limit],
                                                   "truncated": len(expected) >= limit})

    def test_symlink_not_descended(self):
        try:
            (self.root / "test-link").symlink_to(self.root / "other", target_is_directory=True)
        except OSError as exc:
            self.skipTest(str(exc))
        self.test_order_and_truncation()

    @unittest.skipUnless(os.name == "nt", "Windows thread background mode")
    def test_worker_priority_restored_on_return_and_error(self):
        for error in (False, True):
            priority = Mock(return_value=1)
            with patch.object(core.ctypes.windll.kernel32, "SetThreadPriority", priority), \
                    patch.object(core.time, "monotonic", side_effect=[1.0, 5.0]):
                if error:
                    with patch.object(core.os.path, "join", side_effect=RuntimeError), self.assertRaises(RuntimeError):
                        self.search(1)
                else:
                    self.search(1)
            self.assertEqual([call.args[1] for call in priority.call_args_list], [0x10000, 0x20000])

    @unittest.skipUnless(os.name == "nt", "Windows thread background mode")
    def test_no_end_on_refusal_or_short_call(self):
        for now, expected in ((1.1, 0), (4.0, 1)):
            priority = Mock(return_value=0)
            with patch.object(core.ctypes.windll.kernel32, "SetThreadPriority", priority), \
                    patch.object(core.time, "monotonic", side_effect=[1.0, now]):
                self.search(1)
            self.assertEqual(priority.call_count, expected)

    def test_inaccessible_subtree(self):
        original = os.scandir

        def scan(path):
            if Path(path).name == "other":
                raise PermissionError
            return original(path)

        with patch.object(os, "scandir", scan):
            self.test_order_and_truncation()
