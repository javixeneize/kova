"""The newer rules, end to end: a Flask app with one bug per rule, run through the launcher."""

import base64
import os
import pickle
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlencode

from iast_agent import sarif

try:
    import flask  # noqa: F401

    HAS_FLASK = True
except Exception:
    HAS_FLASK = False

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "rules_app.py")


def get(path, **params):
    return f"GET {path}?{urlencode(params)}" if params else f"GET {path}"


GADGET = base64.b64encode(b"cos\ngetcwd\n(tR.").decode()  # calls os.getcwd() when unpickled
DATA = base64.b64encode(pickle.dumps({"user": "bob"})).decode()

# request -> (rule, kind) it must produce. Exploits are blocked in block mode.
CASES = {
    get("/file", name="hello.txt"): ("path-traversal", "vulnerable"),
    get("/file", name="../secret.txt"): ("path-traversal", "exploit"),
    get("/download", name="../secret.txt"): ("path-traversal", "exploit"),
    get("/fetch", url="http://127.0.0.1:9/"): ("ssrf", "exploit"),
    get("/fetch", url="http://example.invalid/"): ("ssrf", "vulnerable"),
    get("/calc", expr="12345"): ("code-injection", "vulnerable"),
    get("/calc", expr="__import__('os').getcwd()"): ("code-injection", "exploit"),
    get("/greet", name="bob"): ("ssti", "vulnerable"),
    get("/greet", name="{{7*7}}"): ("ssti", "exploit"),
    get("/load", data=DATA): ("insecure-deserialization", "vulnerable"),
    get("/load", data=GADGET): ("insecure-deserialization", "exploit"),
    get("/hash", password="hunter2"): ("weak-hash", "vulnerable"),
    get("/search", pattern="text"): ("regex-injection", "vulnerable"),
    get("/search", pattern="(a+)+$"): ("regex-injection", "exploit"),
    get("/go", next="/dashboard"): ("open-redirect", "vulnerable"),
    get("/go", next="https://evil.example/"): ("open-redirect", "exploit"),
    get("/hello", name="<script>alert(1)</script>"): ("reflected-xss", "exploit"),
    get("/login"): ("insecure-cookie", "vulnerable"),
}


@unittest.skipUnless(HAS_FLASK, "needs Flask")
class NewerRules(unittest.TestCase):
    def run_app(self, mode):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        output = os.path.join(tmp, "findings.jsonl")
        command = [sys.executable, "-m", "iast_agent", "--mode", mode, "--output", output, "--",
                   sys.executable, FIXTURE, *CASES]
        env = dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1")
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=180)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        statuses = dict(line.split("\t", 1)[::-1] for line in done.stdout.splitlines() if "\t" in line)
        self.assertEqual(len(statuses), len(CASES), done.stdout + done.stderr)
        return statuses, sarif.load(output)

    def test_report_mode_finds_every_rule(self):
        statuses, findings = self.run_app("report")
        found = {(f["rule"], f["kind"]) for f in findings}
        for request, expected in CASES.items():
            self.assertIn(expected, found, request)
        self.assertNotIn("403", statuses.values(), statuses)
        hashed = [f for f in findings if f["rule"] == "weak-hash"]
        self.assertEqual(hashed[0]["source"]["value"], "<redacted>")

    def test_block_mode_stops_every_exploit(self):
        statuses, _ = self.run_app("block")
        for request, (_, kind) in CASES.items():
            if kind == "exploit":
                self.assertEqual(statuses[request], "403", request)
            else:
                self.assertNotEqual(statuses[request], "403", request)


if __name__ == "__main__":
    unittest.main()
