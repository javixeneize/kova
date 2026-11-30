"""Freeze-safe telemetry flush and serverless auto-detection tests (#27)."""

import http.server
import json
import os
import shutil
import tempfile
import threading
import time
import unittest

import iast_agent
from iast_agent import agent, context, coverage, identity, sender
from iast_agent.config import (
    DEFAULT_FLUSH_TIMEOUT_MS,
    MAX_FLUSH_TIMEOUT_MS,
    MIN_FLUSH_TIMEOUT_MS,
    Config,
    detect_serverless_platform,
    is_serverless,
    serverless_service_name,
)
from iast_agent.sinks import emit


class _RecordingCollector(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        delay = getattr(self.server, "delay", 0.0)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"null"
        if delay > 0:
            self.server.release.wait(timeout=delay)
        try:
            body = json.loads(raw or b"null")
        except Exception:
            body = None
        with self.server.lock:
            self.server.received.setdefault(self.path, []).append(body)
        reply = b"{}"
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)
        except OSError:
            pass

    def log_message(self, *args):
        pass


def _start_server(delay: float = 0.0):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RecordingCollector)
    srv.received = {}
    srv.lock = threading.Lock()
    srv.delay = delay
    srv.release = threading.Event()
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


class ServerlessConfigTests(unittest.TestCase):
    def test_detects_aws_gcp_and_azure_runtimes(self):
        self.assertEqual(detect_serverless_platform({}), "")
        self.assertFalse(is_serverless({}))

        aws_env = {"AWS_LAMBDA_FUNCTION_NAME": "checkout-fn"}
        self.assertEqual(detect_serverless_platform(aws_env), "aws-lambda")
        self.assertTrue(is_serverless(aws_env))
        self.assertEqual(serverless_service_name(aws_env), "checkout-fn")
        self.assertIn("(aws-lambda)", identity.runtime(aws_env))
        self.assertLessEqual(len(identity.runtime(aws_env)), 80)

        gcf_env = {"FUNCTION_TARGET": "handle_order"}
        self.assertEqual(detect_serverless_platform(gcf_env), "gcp-functions")
        self.assertEqual(serverless_service_name(gcf_env), "handle_order")

        run_env = {"K_SERVICE": "orders-run"}
        self.assertEqual(detect_serverless_platform(run_env), "gcp-cloud-run")
        self.assertEqual(serverless_service_name(run_env), "orders-run")

        gcf_gen2_env = {"K_SERVICE": "orders-fn", "FUNCTION_SIGNATURE_TYPE": "http"}
        self.assertEqual(detect_serverless_platform(gcf_gen2_env), "gcp-functions")

        azure_env = {"FUNCTIONS_WORKER_RUNTIME": "python", "WEBSITE_SITE_NAME": "orders-az"}
        self.assertEqual(detect_serverless_platform(azure_env), "azure-functions")
        self.assertEqual(serverless_service_name(azure_env), "orders-az")

    def test_config_auto_enables_flush_service_and_tmp_output_on_lambda(self):
        cfg = Config.from_env(env={"AWS_LAMBDA_FUNCTION_NAME": "billing-lambda"})
        self.assertTrue(cfg.flush_on_request)
        self.assertEqual(cfg.flush_timeout_ms, DEFAULT_FLUSH_TIMEOUT_MS)
        self.assertEqual(cfg.service, "billing-lambda")
        self.assertTrue(cfg.output.startswith(os.path.abspath(tempfile.gettempdir())))

        # Explicit overrides win over serverless auto-defaults
        explicit = Config.from_env(
            env={
                "AWS_LAMBDA_FUNCTION_NAME": "billing-lambda",
                "IAST_SERVICE": "custom-svc",
                "IAST_FLUSH_ON_REQUEST": "0",
                "IAST_FLUSH_TIMEOUT_MS": "25",
                "IAST_OUTPUT": "/dev/null",
            }
        )
        self.assertFalse(explicit.flush_on_request)
        self.assertEqual(explicit.flush_timeout_ms, MIN_FLUSH_TIMEOUT_MS)
        self.assertEqual(explicit.service, "custom-svc")
        self.assertEqual(explicit.output, "/dev/null")

        capped = Config.from_env(env={"IAST_FLUSH_TIMEOUT_MS": "999999"})
        self.assertEqual(capped.flush_timeout_ms, MAX_FLUSH_TIMEOUT_MS)
        self.assertFalse(capped.flush_on_request)


class FreezeSafeFlushTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self._prev_cfg = agent._config
        self._prev_end_cb = context._on_request_end
        self._prev_ctx_tok = context._current.set(None)
        self.addCleanup(self._restore)

    def _restore(self):
        context.on_request_end(self._prev_end_cb)
        try:
            context._current.reset(self._prev_ctx_tok)
        except Exception:
            context._current.set(None)
        agent._config = self._prev_cfg
        coverage.reset()
        sender.reset()

    def test_flushes_routes_findings_and_hits_before_request_returns(self):
        srv = _start_server()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_address[1]}"

        out_path = os.path.join(self.tmp, "findings.jsonl")
        agent._config = Config.from_env(
            env={},
            collector=url,
            service="lambda-py-test",
            output=out_path,
            quiet=True,
            flush_on_request=True,
            flush_timeout_ms=1000,
        )
        sender.configure(url, "", request_timeout=1.0)
        coverage.reset()
        context.on_request_end(agent._on_request_end)

        # Simulate startup route discovery + single invocation that finds a vuln and finishes
        sender.send_routes("lambda-py-test", "lambda", [{"method": "GET", "path": "/orders/{id}"}])
        ctx = context.RequestContext(
            "lambda",
            "GET",
            "/orders/42",
            collect=lambda: [context.Source("query", "name", "' OR '1'='1")],
            route=lambda: "/orders/{id}",
        )
        tok = context.begin(ctx)
        try:
            emit(
                ctx,
                ("sql-injection", 89, "exploit", "high", "SQL injection"),
                "sqlite3.Cursor.execute",
                "SELECT * FROM orders WHERE name = '' OR '1'='1'",
                ctx.sources[0],
            )
        finally:
            context.end(tok)

        # Immediately after context.end() — before any process exit or 10s coverage timer —
        # routes, findings, and hits MUST already be at the collector.
        with srv.lock:
            routes = list(srv.received.get("/api/routes", []))
            findings = list(srv.received.get("/api/findings", []))
            hits = list(srv.received.get("/api/hits", []))

        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["service"], "lambda-py-test")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0][0]["rule"], "sql-injection")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["hits"], [{"method": "GET", "path": "/orders/{id}", "count": 1}])

    def test_flush_obeys_strict_fail_open_timeout_when_collector_hangs(self):
        srv = _start_server(delay=5.0)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.release.set)
        url = f"http://127.0.0.1:{srv.server_address[1]}"

        out_path = os.path.join(self.tmp, "hang.jsonl")
        agent._config = Config.from_env(
            env={},
            collector=url,
            service="hang-lambda",
            output=out_path,
            quiet=True,
            flush_on_request=True,
            flush_timeout_ms=200,
        )
        sender.configure(url, "", request_timeout=0.2)
        coverage.reset()
        context.on_request_end(agent._on_request_end)

        ctx = context.RequestContext(
            "lambda",
            "GET",
            "/slow",
            collect=lambda: [context.Source("query", "q", "../etc/passwd")],
            route=lambda: "/slow",
        )
        start = time.monotonic()
        tok = context.begin(ctx)
        try:
            emit(
                ctx,
                ("path-traversal", 22, "exploit", "high", "Path traversal"),
                "builtins.open",
                "/srv/../etc/passwd",
                ctx.sources[0],
            )
        finally:
            context.end(tok)
        elapsed = time.monotonic() - start

        # Must return promptly within the configured timeout (well below the 5s server hang).
        self.assertLess(elapsed, 1.2, f"flush took too long against hanging collector: {elapsed:.2f}s")
        # Calling public iast_agent.flush() directly also remains bounded and never raises.
        start2 = time.monotonic()
        iast_agent.flush(timeout_ms=120)
        self.assertLess(time.monotonic() - start2, 1.0)


if __name__ == "__main__":
    unittest.main()
