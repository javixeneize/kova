"""The launcher: SIGTERM reaches the app (docker stop and process managers send it), findings can go
to /dev/null, and the app sees the same os module it would see without the agent."""

import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

APP = (
    "import pathlib, signal, sys, time\n"
    "up, term = sys.argv[1], sys.argv[2]\n"
    "signal.signal(signal.SIGTERM, lambda *_: (pathlib.Path(term).write_text('term'), sys.exit(0)))\n"
    "pathlib.Path(up).write_text('up')\n"
    "time.sleep(60)\n"
)


@unittest.skipIf(os.name == "nt", "needs POSIX signals")
class Launcher(unittest.TestCase):
    def test_sigterm_reaches_the_app(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        up, term = os.path.join(tmp, "up"), os.path.join(tmp, "term")
        command = [sys.executable, "-m", "iast_agent", "--output", os.path.join(tmp, "f.jsonl"), "--",
                   sys.executable, "-c", APP, up, term]
        launcher = subprocess.Popen(command, env=dict(os.environ, PYTHONPATH=ROOT),
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(launcher.kill)
        deadline = time.monotonic() + 20
        while not os.path.exists(up) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(os.path.exists(up), "the app did not start")

        launcher.send_signal(signal.SIGTERM)
        _, stderr = launcher.communicate(timeout=20)
        self.assertTrue(os.path.exists(term), "the app did not get SIGTERM")
        self.assertEqual(launcher.returncode, 0, stderr.decode(errors="replace"))


def launch(output, *code):
    command = [sys.executable, "-m", "iast_agent", "--output", output, "--", sys.executable, "-c", *code]
    return subprocess.run(command, env=dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1"),
                          capture_output=True, text=True, timeout=60)


class Output(unittest.TestCase):
    def test_findings_to_dev_null(self):
        done = launch(os.devnull, "print('ran')")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("ran", done.stdout)
        self.assertIn("not a regular file", done.stderr)


class SameOs(unittest.TestCase):
    PROBE = ("import importlib, os, shutil; importlib.reload(shutil); "
             "print(os.unlink in os.supports_dir_fd, shutil.rmtree.avoids_symlink_attacks)")

    def test_exec_keeps_its_caller(self):
        # .pth files run through exec and read their caller's locals with sys._getframe(1).
        code = ("import sys\n"
                "def add_package():\n"
                "    sitedir = 'here'\n"
                "    exec(\"import sys; print(sys._getframe(1).f_locals['sitedir'])\")\n"
                "add_package()\n")
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        done = launch(os.path.join(tmp, "f.jsonl"), code)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "here"), done.stderr)

    def test_patched_functions_keep_their_capabilities(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        expected = f"{os.unlink in os.supports_dir_fd} {shutil.rmtree.avoids_symlink_attacks}"
        done = launch(os.path.join(tmp, "f.jsonl"), self.PROBE)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), expected)


if __name__ == "__main__":
    unittest.main()
