"""Django and FastAPI apps run through the launcher with the agent injected, in block mode.

Each app has the same bugs: SQL built from the query string, from a path parameter and from a JSON
body, and a shell command built from the query string. They need Django or FastAPI installed.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from iast_agent import sarif

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "tests", "fixtures")
ATTACK = "x%27%20OR%20%271%27%3D%271"  # x' OR '1'='1


def _importable(name):
    try:
        __import__(name)
        return True
    except Exception:
        return False


class Frameworks(unittest.TestCase):
    requests = [
        "GET /user?name=alice",
        f"GET /user?name={ATTACK}",
        f"GET /user/{ATTACK}",
        """POST /login {"name": "bob' OR '1'='1"}""",
        "GET /echo?msg=hello",
        "GET /echo?msg=hi%3Bid",
    ]

    def run_app(self, fixture):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        output = os.path.join(tmp, "findings.jsonl")
        command = [sys.executable, "-m", "iast_agent", "--mode", "block", "--output", output, "--",
                   sys.executable, os.path.join(FIXTURES, fixture), *self.requests]
        env = dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1")
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=180)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        statuses = dict(line.split("\t", 1)[::-1] for line in done.stdout.splitlines() if "\t" in line)
        self.assertEqual(len(statuses), len(self.requests), done.stdout + done.stderr)
        return statuses, sarif.load(output)

    def check(self, fixture):
        statuses, findings = self.run_app(fixture)
        r = self.requests
        blocked = {request for request, status in statuses.items() if status == "403"}
        self.assertEqual(blocked, {r[1], r[2], r[3], r[5]}, statuses)
        self.assertEqual({statuses[r[0]], statuses[r[4]]}, {"200"}, statuses)
        seen = {(f["rule"], f["kind"], f["source"]["origin"]) for f in findings}
        for expected in [("sql-injection", "vulnerable", "query"), ("sql-injection", "exploit", "query"),
                         ("sql-injection", "exploit", "path"), ("sql-injection", "exploit", "json"),
                         ("command-injection", "vulnerable", "query"), ("command-injection", "exploit", "query")]:
            self.assertIn(expected, seen, findings)

    @unittest.skipUnless(_importable("django"), "needs Django")
    def test_django(self):
        self.check("django_app.py")

    @unittest.skipUnless(_importable("fastapi"), "needs FastAPI")
    def test_fastapi(self):
        self.check("fastapi_app.py")


if __name__ == "__main__":
    unittest.main()
