"""Short synthetic tests. Run on Linux/WSL with python3 -B scripts/test_agent_deadline.py."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

WRAPPER = Path(__file__).with_name("agent_deadline.py").resolve()


class DeadlineTests(unittest.TestCase):
    def run_case(self, source, *args):
        # Separate supervisor process, with a test-only shortened wall budget.
        launcher = ("import sys; sys.path.insert(0, sys.argv[1]); "
                    "from agent_deadline import supervise; "
                    "sys.exit(supervise([sys.executable, '-c', *sys.argv[2:]], 1))")
        return subprocess.run([sys.executable, "-B", "-c", launcher, str(WRAPPER.parent),
                               source, *args], capture_output=True, text=True, timeout=8)

    def test_result(self):
        self.assertEqual(self.run_case("pass").returncode, 0)
        self.assertEqual(self.run_case("raise SystemExit(123)").returncode, 123)
        self.assertEqual(self.run_case("import os; os.kill(os.getppid(), 15); import time; time.sleep(4)").returncode, 143)

    def test_descendants(self):
        for wait, expected in [(True, 124), (False, 125)]:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "pid"
                child = "import time; time.sleep(6)"
                source = ("import subprocess,sys,pathlib,time; "
                          f"p=subprocess.Popen([sys.executable,'-c',{child!r}],start_new_session=True); "
                          "pathlib.Path(sys.argv[1]).write_text(str(p.pid)); "
                          f"time.sleep({5 if wait else 0})")
                result = self.run_case(source, str(path))
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertFalse((Path("/proc") / path.read_text()).exists())


if __name__ == "__main__":
    unittest.main()
