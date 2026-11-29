"""The agent counts the requests each route serves and sends the counts to the collector."""

import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "coverage_app.py")


def has(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False


class _Collector(http.server.BaseHTTPRequestHandler):
    """Takes every POST, keeps its JSON body by path and answers {}."""

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"null")
        with self.server.lock:
            self.server.received.setdefault(self.path, []).append(body)
        reply = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(reply)))
        self.end_headers()
        self.wfile.write(reply)

    def log_message(self, *args):
        pass


@unittest.skipUnless(has("flask"), "needs Flask")
class RouteCoverage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.collector = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Collector)
        self.collector.received = {}
        self.collector.lock = threading.Lock()
        threading.Thread(target=self.collector.serve_forever, daemon=True).start()
        self.addCleanup(self.collector.server_close)
        self.addCleanup(self.collector.shutdown)

    def test_counts_requests_per_route_template(self):
        url = f"http://127.0.0.1:{self.collector.server_address[1]}"
        command = [sys.executable, "-m", "iast_agent", "--service", "coverage-demo", "--collector", url,
                   "--output", os.path.join(self.tmp, "out.jsonl"), "--",
                   sys.executable, FIXTURE, "/ping", "/ping", "/orders/5", "/missing"]
        env = dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1")
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

        with self.collector.lock:
            reports = list(self.collector.received.get("/api/hits", []))
        counts = {}
        for body in reports:
            self.assertEqual(body["service"], "coverage-demo")
            for hit in body["hits"]:
                key = (hit["method"], hit["path"])
                counts[key] = counts.get(key, 0) + hit["count"]
        # Routes are counted by their template, an unknown URL by its raw path (the collector drops
        # it), and the route nobody requested is not there at all.
        self.assertEqual(counts, {("GET", "/ping"): 2, ("GET", "/orders/<int:oid>"): 1, ("GET", "/missing"): 1},
                         done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
