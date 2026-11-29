"""Runs a small app through the launcher, as a user would, in report and in block mode."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlencode

from iast_agent import sarif

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "wsgi_app.py")


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.marker = os.path.join(self.tmp, "pwned")
        self.requests = [
            "/user",
            "/user?" + urlencode({"name": "alice"}),
            "/user?" + urlencode({"name": "x' OR '1'='1"}),
            "/usersafe?" + urlencode({"name": "alice", "order": "name"}),
            "/echo?" + urlencode({"msg": "hello"}),
            "/echo?" + urlencode({"msg": f"hi; touch {self.marker}"}),
        ]

    def run_app(self, mode):
        output = os.path.join(self.tmp, f"{mode}.jsonl")
        command = [sys.executable, "-m", "iast_agent", "--mode", mode, "--output", output, "--",
                   sys.executable, FIXTURE, *self.requests]
        env = dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1")
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        statuses = dict(line.split("\t", 1)[::-1] for line in done.stdout.splitlines() if "\t" in line)
        self.assertEqual(len(statuses), len(self.requests), done.stdout + done.stderr)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, f"{mode}.sarif")))
        return statuses, sarif.load(output)

    @staticmethod
    def found(findings, rule, kind, path):
        return [f for f in findings if f["rule"] == rule and f["kind"] == kind and f["request"]["path"] == path]

    def test_report_mode_finds_everything_and_blocks_nothing(self):
        statuses, findings = self.run_app("report")
        self.assertEqual(set(statuses.values()), {"200"}, statuses)
        self.assertTrue(self.found(findings, "sql-injection", "vulnerable", "/user"))
        self.assertTrue(self.found(findings, "sql-injection", "exploit", "/user"))
        self.assertTrue(self.found(findings, "command-injection", "vulnerable", "/echo"))
        self.assertTrue(self.found(findings, "command-injection", "exploit", "/echo"))
        self.assertFalse([f for f in findings if f["request"]["path"] == "/usersafe"], findings)
        self.assertTrue(os.path.exists(self.marker), "in report mode the attack runs")

    def test_block_mode_stops_only_the_attacks(self):
        statuses, findings = self.run_app("block")
        blocked = {request for request, status in statuses.items() if status == "403"}
        self.assertEqual(blocked, {self.requests[2], self.requests[5]}, statuses)
        self.assertFalse(os.path.exists(self.marker), "in block mode the attack must not run")
        exploits = [f for f in findings if f["kind"] == "exploit"]
        self.assertTrue(exploits and all(f["blocked"] for f in exploits), findings)


if __name__ == "__main__":
    unittest.main()
