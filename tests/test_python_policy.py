"""Tests for Python agent per-rule blocking, path exclusions, env/release tags, and live policy hot-reload."""

import http.server
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

from iast_agent import agent as agent_mod
from iast_agent import policy as policy_mod
from iast_agent.config import Config, glob_match
from iast_agent.context import RequestContext, Source, begin, end
from iast_agent.sinks import emit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BOOTSTRAP = os.path.join(ROOT, "iast_agent", "bootstrap")

try:
    import flask  # noqa: F401
    from werkzeug.serving import make_server

    HAS_FLASK = True
except Exception:
    HAS_FLASK = False


class ConfigPolicyUnitTests(unittest.TestCase):
    def test_block_all_by_default_and_granular_unblock_and_allowlist(self):
        # Default in block mode: ALL blockable exploit rules are blocked.
        cfg = Config.from_env({"IAST_MODE": "block"})
        self.assertTrue(cfg.should_block("sql-injection", "exploit", True))
        self.assertTrue(cfg.should_block("reflected-xss", "exploit", True))
        self.assertTrue(cfg.should_block("open-redirect", "exploit", True))
        # Never block vulnerable-only or non-blockable posture findings.
        self.assertFalse(cfg.should_block("sql-injection", "vulnerable", True))
        self.assertFalse(cfg.should_block("weak-hash", "exploit", False))
        # Report mode never blocks.
        report_cfg = Config.from_env({"IAST_MODE": "report"})
        self.assertFalse(report_cfg.should_block("sql-injection", "exploit", True))

        # IAST_UNBLOCK_RULES removes specific rules while keeping every other rule blocked.
        unblock_cfg = Config.from_env({
            "IAST_MODE": "block",
            "IAST_UNBLOCK_RULES": "reflected-xss, open-redirect",
        })
        self.assertTrue(unblock_cfg.should_block("sql-injection", "exploit", True))
        self.assertTrue(unblock_cfg.should_block("command-injection", "exploit", True))
        self.assertFalse(unblock_cfg.should_block("reflected-xss", "exploit", True))
        self.assertFalse(unblock_cfg.should_block("open-redirect", "exploit", True))

        # IAST_BLOCK_RULES narrows to an allowlist; IAST_UNBLOCK_RULES still wins over it.
        allow_cfg = Config.from_env({
            "IAST_MODE": "block",
            "IAST_BLOCK_RULES": "sql-injection,command-injection",
            "IAST_UNBLOCK_RULES": "command-injection",
        })
        self.assertTrue(allow_cfg.should_block("sql-injection", "exploit", True))
        self.assertFalse(allow_cfg.should_block("command-injection", "exploit", True))
        self.assertFalse(allow_cfg.should_block("ssrf", "exploit", True))

    def test_glob_match_and_exclude_paths_are_linear(self):
        self.assertTrue(glob_match("/health", "/health"))
        self.assertFalse(glob_match("/health", "/healthz"))
        self.assertTrue(glob_match("/health*", "/healthz"))
        self.assertTrue(glob_match("/static/*", "/static/js/app.js"))
        self.assertFalse(glob_match("/static/*", "/static"))
        self.assertTrue(glob_match("/api/*/status", "/api/v1/status"))
        self.assertTrue(glob_match("/*.png", "/assets/logo.png"))

        # Adversarial ReDoS pattern must complete instantly (O(n*m) worst case, never exponential).
        self.assertFalse(glob_match("*" + "a*" * 25 + "b", "a" * 500))

        cfg = Config.from_env({"IAST_EXCLUDE_PATHS": "/health, /metrics, /static/*"})
        self.assertTrue(cfg.is_path_excluded("/health"))
        self.assertTrue(cfg.is_path_excluded("/health?probe=1"))
        self.assertTrue(cfg.is_path_excluded("/static/css/main.css"))
        self.assertFalse(cfg.is_path_excluded("/users/1"))
        self.assertFalse(cfg.should_inspect_path("/health"))
        self.assertTrue(cfg.should_inspect_path("/users/1"))

    def test_env_release_and_serverless_poll_defaults(self):
        normal = Config.from_env({
            "IAST_ENV": "Production",
            "IAST_RELEASE": "v1.4.2+abc",
            "IAST_COLLECTOR": "http://127.0.0.1:8800",
        })
        self.assertEqual(normal.environment, "production")
        self.assertEqual(normal.release, "v1.4.2+abc")
        self.assertEqual(normal.policy_poll_seconds, 30)

        faas = Config.from_env({
            "AWS_LAMBDA_FUNCTION_NAME": "checkout-fn",
            "IAST_COLLECTOR": "http://127.0.0.1:8800",
        })
        self.assertEqual(faas.policy_poll_seconds, 0)

        faas_explicit = Config.from_env({
            "AWS_LAMBDA_FUNCTION_NAME": "checkout-fn",
            "IAST_POLICY_POLL_SECONDS": "15",
        })
        self.assertEqual(faas_explicit.policy_poll_seconds, 15)

    def test_with_policy_overlays_and_resets_to_baseline(self):
        base = Config.from_env({
            "IAST_MODE": "block",
            "IAST_UNBLOCK_RULES": "open-redirect",
            "IAST_EXCLUDE_PATHS": "/health",
        })
        # All-null policy inherits 100% of baseline env.
        same = base.with_policy({
            "enabled": None,
            "mode": None,
            "block_rules": None,
            "unblock_rules": None,
            "disabled_rules": None,
            "exclude_paths": None,
        })
        self.assertEqual(same.mode, "block")
        self.assertEqual(same.unblock_rules, frozenset({"open-redirect"}))
        self.assertEqual(same.exclude_paths, ("/health",))

        # Concrete overrides replace individual fields cleanly (including empty list clearing env).
        over = base.with_policy({
            "enabled": False,
            "mode": "report",
            "unblock_rules": [],
            "disabled_rules": ["weak-hash"],
            "exclude_paths": ["/metrics", "/ready"],
        })
        self.assertFalse(over.enabled)
        self.assertEqual(over.mode, "report")
        self.assertEqual(over.unblock_rules, frozenset())
        self.assertEqual(over.disabled, frozenset({"weak-hash"}))
        self.assertEqual(over.exclude_paths, ("/metrics", "/ready"))


class StdlibPollerTests(unittest.TestCase):
    """Verify policy polling (ETag/304, Bearer auth, fail-open, emit metadata) using stdlib only."""

    def setUp(self):
        self._prev_cfg = agent_mod._config
        self._prev_base = agent_mod._base_config
        policy_mod.reset()

    def tearDown(self):
        policy_mod.reset()
        agent_mod._config = self._prev_cfg
        agent_mod._base_config = self._prev_base

    def test_poller_etag_304_bearer_auth_and_fail_open(self):
        state = {
            "etag": '"v1-abc"',
            "policy": {
                "service": "demo-svc",
                "version": 1,
                "mode": "block",
                "block_rules": [],
                "unblock_rules": ["reflected-xss"],
                "disabled_rules": None,
                "exclude_paths": ["/health"],
                "enabled": True,
            },
            "status": 200,
            "seen_auth": [],
            "seen_inm": [],
        }

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                state["seen_auth"].append(self.headers.get("Authorization"))
                inm = self.headers.get("If-None-Match")
                state["seen_inm"].append(inm)
                if state["status"] != 200:
                    self.send_response(state["status"])
                    self.end_headers()
                    return
                if inm == state["etag"]:
                    self.send_response(304)
                    self.send_header("ETag", state["etag"])
                    self.end_headers()
                    return
                body = json.dumps(state["policy"]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("ETag", state["etag"])
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)

        base = Config.from_env({
            "IAST_MODE": "block",
            "IAST_OUTPUT": "/dev/null",
            "IAST_QUIET": "1",
            "IAST_ENV": "staging",
            "IAST_RELEASE": "v0.9.1",
            "IAST_SERVICE": "demo-svc",
        })
        agent_mod._base_config = base
        agent_mod._config = base

        policy_mod.configure(
            f"http://127.0.0.1:{port}",
            "my-secret",
            "demo-svc",
            0,  # manual sync in test
            agent_mod.apply_policy,
        )

        # First sync fetches v1 and applies unblock_rules + exclude_paths.
        self.assertTrue(agent_mod.sync_policy())
        self.assertEqual(state["seen_auth"][-1], "Bearer my-secret")
        cfg = agent_mod.config()
        self.assertTrue(cfg.should_block("sql-injection", "exploit", True))
        self.assertFalse(cfg.should_block("reflected-xss", "exploit", True))
        self.assertTrue(cfg.is_path_excluded("/health"))

        # Emit attaches environment & release and honors granular unblock_rules.
        ctx = RequestContext("flask", "GET", "/search", lambda: [Source("query", "q", "<script>alert(1)</script>")])
        tok = begin(ctx)
        try:
            xss = emit(
                ctx,
                ("reflected-xss", 79, "exploit", "high", "Reflected XSS"),
                "HTML response",
                "<script>alert(1)</script>",
                Source("query", "q", "<script>alert(1)</script>"),
            )
            sqli = emit(
                ctx,
                ("sql-injection", 89, "exploit", "high", "SQLi"),
                "sqlite3.Cursor.execute",
                "SELECT * FROM users WHERE name = '' OR '1'='1'",
                Source("query", "q", "' OR '1'='1"),
            )
        finally:
            end(tok, notify=False)
        self.assertIsNotNone(xss)
        self.assertFalse(xss["blocked"])
        self.assertEqual(xss["environment"], "staging")
        self.assertEqual(xss["release"], "v0.9.1")
        self.assertIsNotNone(sqli)
        self.assertTrue(sqli["blocked"])

        # Second sync sends If-None-Match -> 304 Not Modified -> returns False.
        self.assertFalse(agent_mod.sync_policy())
        self.assertEqual(state["seen_inm"][-1], '"v1-abc"')

        # Collector error (HTTP 500) fails open and preserves active config.
        state["status"] = 500
        self.assertFalse(agent_mod.sync_policy())
        self.assertFalse(agent_mod.config().should_block("reflected-xss", "exploit", True))

        # Policy reset (all nulls) restores startup baseline cleanly.
        state["status"] = 200
        state["etag"] = '"v0-reset"'
        state["policy"] = {
            "service": "demo-svc",
            "version": 0,
            "enabled": None,
            "mode": None,
            "block_rules": None,
            "unblock_rules": None,
            "disabled_rules": None,
            "exclude_paths": None,
        }
        self.assertTrue(agent_mod.sync_policy())
        self.assertTrue(agent_mod.config().should_block("reflected-xss", "exploit", True))
        self.assertFalse(agent_mod.config().is_path_excluded("/health"))


@unittest.skipUnless(HAS_FLASK, "E2E live-policy test needs Flask")
class LivePolicyFlaskE2ETests(unittest.TestCase):
    """End-to-end hot-reload policy test against a live kova-server and Flask subprocess without restarting."""

    def setUp(self):
        from iast_server.app import create_app

        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.db_path = os.path.join(self.tmp, "collector.db")
        self.collector_app = create_app(self.db_path, token="live-tok")
        self.collector_client = self.collector_app.test_client()

        self.server = make_server("127.0.0.1", 0, self.collector_app)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def _http_status(self, url: str) -> int:
        try:
            with urllib.request.urlopen(url, timeout=3) as resp:
                resp.read()
                return resp.status
        except urllib.error.HTTPError as exc:
            code = exc.code
            try:
                exc.close()
            except Exception:
                pass
            return code

    def _wait_status(self, url: str, expected: int, timeout: float = 5.0) -> int:
        deadline = time.monotonic() + timeout
        last = -1
        while time.monotonic() < deadline:
            last = self._http_status(url)
            if last == expected:
                return last
            time.sleep(0.15)
        return last

    def test_live_unblock_exclude_and_kill_switch_without_app_restart(self):
        # Write a tiny Flask app started via PYTHONPATH bootstrap (zero code changes in app!).
        app_script = os.path.join(self.tmp, "live_app.py")
        with open(app_script, "w", encoding="utf-8") as fh:
            fh.write(
                "import json, sqlite3, sys, flask\n"
                "from werkzeug.serving import make_server\n"
                "app = flask.Flask(__name__)\n"
                "conn = sqlite3.connect(':memory:', check_same_thread=False)\n"
                "conn.execute('CREATE TABLE items (name TEXT)')\n"
                "conn.execute(\"INSERT INTO items VALUES ('book')\")\n"
                "@app.get('/search')\n"
                "def search():\n"
                "    q = flask.request.args.get('q', '')\n"
                "    rows = conn.execute(f\"SELECT name FROM items WHERE name = '{q}'\").fetchall()\n"
                "    return json.dumps([r[0] for r in rows])\n"
                "@app.get('/greet')\n"
                "def greet():\n"
                "    name = flask.request.args.get('name', '')\n"
                "    return f'<html><body>Hello {name}</body></html>', 200, {'Content-Type': 'text/html'}\n"
                "@app.get('/health')\n"
                "def health():\n"
                "    q = flask.request.args.get('q', '')\n"
                "    conn.execute(f\"SELECT name FROM items WHERE name = '{q}'\").fetchall()\n"
                "    return 'ok'\n"
                "srv = make_server('127.0.0.1', 0, app)\n"
                "print(srv.server_port, flush=True)\n"
                "srv.serve_forever()\n"
            )

        env = dict(os.environ)
        env["PYTHONPATH"] = os.pathsep.join(p for p in (BOOTSTRAP, ROOT, env.get("PYTHONPATH")) if p)
        env.update({
            "IAST_ENABLED": "1",
            "IAST_MODE": "block",
            "IAST_OUTPUT": "/dev/null",
            "IAST_QUIET": "1",
            "IAST_SERVICE": "live-shop",
            "IAST_COLLECTOR": f"http://127.0.0.1:{self.port}",
            "IAST_TOKEN": "live-tok",
            "IAST_ENV": "production",
            "IAST_RELEASE": "v3.0.0",
            "IAST_POLICY_POLL_SECONDS": "1",
        })
        proc = subprocess.Popen(
            [sys.executable, app_script],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        def _cleanup_proc():
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

        self.addCleanup(_cleanup_proc)

        port_line = proc.stdout.readline().strip()
        self.assertTrue(port_line.isdigit(), f"app failed to start: {proc.stderr.read() if proc.poll() is not None else port_line!r}")
        app_port = int(port_line)
        base = f"http://127.0.0.1:{app_port}"
        sqli_payload = urllib.parse.quote("' OR '1'='1")
        xss_payload = urllib.parse.quote("<script>alert(1)</script>")
        sqli_url = f"{base}/search?q={sqli_payload}"
        xss_url = f"{base}/greet?name={xss_payload}"
        health_url = f"{base}/health?q={sqli_payload}"

        # 1. By default in block mode, BOTH sql-injection AND reflected-xss return HTTP 403!
        self.assertEqual(self._http_status(sqli_url), 403)
        self.assertEqual(self._http_status(xss_url), 403)

        # 2. Live policy update: unblock reflected-xss ONLY, and exclude /health (NO app restart!).
        put = self.collector_client.put(
            "/api/policy/live-shop",
            json={
                "mode": "block",
                "block_rules": [],
                "unblock_rules": ["reflected-xss"],
                "exclude_paths": ["/health", "/static/*"],
            },
        )
        self.assertEqual(put.status_code, 200)

        # Background poller picks it up within ~1s: reflected-xss flips 403 -> 200, SQLi stays 403, /health skips!
        self.assertEqual(self._wait_status(xss_url, 200), 200)
        self.assertEqual(self._http_status(sqli_url), 403)
        self.assertEqual(self._http_status(health_url), 200)

        # 3. Kill-switch live: enabled=False stops blocking & inspection immediately without restart.
        self.assertEqual(self.collector_client.put("/api/policy/live-shop", json={"enabled": False}).status_code, 200)
        self.assertEqual(self._wait_status(sqli_url, 200), 200)

        # 4. Delete policy override -> reverts cleanly to startup block-all defaults!
        self.assertEqual(self.collector_client.delete("/api/policy/live-shop").status_code, 200)
        self.assertEqual(self._wait_status(sqli_url, 403), 403)
        self.assertEqual(self._http_status(xss_url), 403)

        # 5. Verify collector stored findings with environment & release tags and ZERO /health findings.
        deadline = time.monotonic() + 3.0
        stored = []
        while time.monotonic() < deadline:
            stored = self.collector_client.get("/api/findings?service=live-shop&environment=production").get_json()
            if len(stored) >= 2:
                break
            time.sleep(0.1)
        self.assertTrue(len(stored) >= 2)
        for item in stored:
            self.assertEqual(item["environment"], "production")
            self.assertEqual(item["release"], "v3.0.0")
        self.assertFalse(any(item["path"] == "/health" for item in stored))


if __name__ == "__main__":
    unittest.main()
