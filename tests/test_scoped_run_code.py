import os
import subprocess
import sys
import time
import unittest
from pathlib import Path


@unittest.skipUnless(os.name == "nt", "Windows job objects")
class ScopedCodeTests(unittest.TestCase):
    def setUp(self):
        import importlib.util
        path = Path(__file__).resolve().parents[1] / "runtime/bridge-v3/ff_win_owned_job.py"
        spec = importlib.util.spec_from_file_location("scoped_job", path)
        job = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(job)
        self.job = job
        self.api = job.kernel_api()
        self.outer = self.api.CreateJobObjectW(None, None)
        self.assertTrue(self.outer)
        self.addCleanup(self.api.CloseHandle, self.outer)
        self.cwd = str(Path(__file__).resolve().parent)
        self.addCleanup(self.reap)

    def reap(self):
        self.api.TerminateJobObject(self.outer, 1)
        for _ in range(200):
            if not self.members():
                return
            time.sleep(.02)
        self.fail("job did not drain")

    def execute(self, code, timeout=8, cleanup=False):
        return self.job.run_scoped_code([sys.executable, "-c", code], cwd=self.cwd,
            env=os.environ.copy(), timeout=timeout, agent_job=self.outer, cleanup_on_success=cleanup)

    def members(self):
        info = self.job.Accounting()
        c = self.job.C
        self.assertTrue(self.api.QueryInformationJobObject(self.outer, 1, c.byref(info), c.sizeof(info), None))
        return info.active

    def test_parallel_pipes_and_eof(self):
        code, out, err = self.execute("import sys;assert not sys.stdin.read();sys.stdout.write('X'*3000000);sys.stderr.write('Y'*100000)")
        self.assertEqual((code, len(out), len(err)), (0, 2000004, 100000))

    child = "import subprocess as s,sys;p=s.Popen([sys.executable,'-c','import time;time.sleep(30)']"
    detached = child + ", stdout=s.DEVNULL, stderr=s.DEVNULL)"

    def test_timeout_after_parent_exits(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self.execute(self.child + ")", timeout=2)
        self.assertEqual(self.members(), 0)

    def test_utf8_tail(self):
        code, out, err = self.execute("import sys;sys.stdout.buffer.write((chr(1046)*1300000+'!').encode())")
        self.assertEqual(code, 0)
        self.assertEqual(out.decode()[-500000:], chr(1046)*499999+'!')

    def test_running_timeout(self):
        with self.assertRaises(subprocess.TimeoutExpired):
            self.execute(self.detached + ";p.wait()", timeout=2)
        self.assertEqual(self.members(), 0)

    def test_failed_parent(self):
        self.assertEqual(self.execute(self.detached + ";sys.exit(7)")[0], 7)
        self.assertEqual(self.members(), 0)

    def test_explicit_cleanup(self):
        self.assertEqual(self.execute(self.child + ")", cleanup=True)[0], 0)
        self.assertEqual(self.members(), 0)

    def test_preserve_successful_background(self):
        self.assertEqual(self.execute(self.detached)[0], 0)
        self.assertGreaterEqual(self.members(), 1)
