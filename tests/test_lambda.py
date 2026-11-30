"""AWS Lambda HTTP event adapter tests: API Gateway v1/v2, ALB, Function URLs & exec wrapper (#28)."""

import asyncio
import base64
import gzip
import http.server
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest

import iast_agent
from iast_agent import agent, context, coverage, sender, sinks
from iast_agent.config import Config
from iast_agent.frameworks import lambda_hooks
from iast_agent.sinks import dbapi

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WRAPPER_SCRIPT = os.path.join(ROOT, "iast_agent", "bootstrap", "kova-lambda-wrapper")


class _MockCollector(http.server.BaseHTTPRequestHandler):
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


def _start_collector():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockCollector)
    srv.received = {}
    srv.lock = threading.Lock()
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _apigw_v2_event(
    method="GET",
    raw_path="/users/42",
    route_key="GET /users/{id}",
    raw_query="name=alice",
    query_params=None,
    path_params=None,
    headers=None,
    cookies=None,
    body=None,
    is_base64=False,
):
    return {
        "version": "2.0",
        "routeKey": route_key,
        "rawPath": raw_path,
        "rawQueryString": raw_query,
        "cookies": cookies if cookies is not None else ["session=tok-abc123"],
        "headers": headers if headers is not None else {"host": "api.example.com", "x-forwarded-proto": "https"},
        "queryStringParameters": query_params if query_params is not None else {"name": "alice"},
        "pathParameters": path_params if path_params is not None else {"id": "42"},
        "requestContext": {
            "domainName": "api.example.com",
            "http": {"method": method, "path": raw_path, "protocol": "HTTP/1.1"},
        },
        "body": body,
        "isBase64Encoded": is_base64,
    }


def _apigw_v1_event(method="POST", path="/orders/7", resource="/orders/{id}", body=None, is_base64=False, headers=None):
    return {
        "resource": resource,
        "path": path,
        "httpMethod": method,
        "headers": headers if headers is not None else {
            "Host": "rest.example.com",
            "X-Forwarded-Proto": "https",
            "Content-Type": "application/json",
            "Cookie": "sid=v1cookie; theme=dark",
        },
        "multiValueHeaders": {"X-Custom": ["first-hdr", "second-hdr"]},
        "queryStringParameters": {"q": "hello"},
        "multiValueQueryStringParameters": {"q": ["hello", "world"]},
        "pathParameters": {"id": "7"},
        "requestContext": {"domainName": "rest.example.com"},
        "body": body,
        "isBase64Encoded": is_base64,
    }


def _alb_event(method="GET", path="/search", query=None, headers=None):
    return {
        "requestContext": {"elb": {"targetGroupArn": "arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/app/1"}},
        "httpMethod": method,
        "path": path,
        "queryStringParameters": query if query is not None else {"file": "..%2F..%2Fetc%2Fpasswd"},
        "headers": headers if headers is not None else {"host": "alb.example.com", "x-forwarded-proto": "http"},
        "body": "",
        "isBase64Encoded": False,
    }


class LambdaEventParsingTests(unittest.TestCase):
    def test_parses_apigw_v2_function_url_apigw_v1_alb_and_ignores_non_http(self):
        # API Gateway v2
        v2 = _apigw_v2_event(
            body=base64.b64encode(b'{"user":{"name":"eve"}}').decode("ascii"),
            is_base64=True,
            headers={"host": "api.example.com", "content-type": "application/json"},
        )
        p2 = lambda_hooks.parse_event(v2)
        self.assertIsNotNone(p2)
        self.assertEqual(p2.schema, "apigw-v2")
        self.assertEqual(p2.method, "GET")
        self.assertEqual(p2.route_template, "/users/{id}")
        self.assertEqual(p2.own_host, "api.example.com")
        self.assertTrue(p2.secure)
        srcs2 = lambda_hooks.extract_sources(v2, p2)
        triples2 = {(s.origin, s.name, s.value) for s in srcs2}
        self.assertIn(("query", "name", "alice"), triples2)
        self.assertIn(("path", "id", "42"), triples2)
        self.assertIn(("cookie", "session", "tok-abc123"), triples2)
        self.assertIn(("json", "$.user.name", "eve"), triples2)

        # Lambda Function URL ($default routeKey -> no route template, uses rawPath)
        fn_url = _apigw_v2_event(route_key="$default", raw_path="/fn/hello")
        pf = lambda_hooks.parse_event(fn_url)
        self.assertEqual(pf.schema, "apigw-v2")
        self.assertIsNone(pf.route_template)
        self.assertEqual(pf.raw_path, "/fn/hello")

        # API Gateway v1 (REST)
        v1 = _apigw_v1_event(body=base64.b64encode(b'{"item":"book"}').decode("ascii"), is_base64=True)
        p1 = lambda_hooks.parse_event(v1)
        self.assertEqual(p1.schema, "apigw-v1")
        self.assertEqual(p1.method, "POST")
        self.assertEqual(p1.route_template, "/orders/{id}")
        srcs1 = lambda_hooks.extract_sources(v1, p1)
        triples1 = {(s.origin, s.name, s.value) for s in srcs1}
        self.assertIn(("query", "q", "hello"), triples1)
        self.assertIn(("query", "q", "world"), triples1)
        self.assertIn(("header", "x-custom", "first-hdr"), triples1)
        self.assertNotIn(("header", "x-custom", "second-hdr"), triples1)
        self.assertIn(("cookie", "sid", "v1cookie"), triples1)
        self.assertIn(("json", "$.item", "book"), triples1)

        # ALB (URL-decoded query string)
        alb = _alb_event()
        pa = lambda_hooks.parse_event(alb)
        self.assertEqual(pa.schema, "alb")
        self.assertFalse(pa.secure)
        srcs_a = lambda_hooks.extract_sources(alb, pa)
        self.assertIn(("query", "file", "../../etc/passwd"), {(s.origin, s.name, s.value) for s in srcs_a})

        # Non-HTTP Lambda triggers return None
        self.assertIsNone(lambda_hooks.parse_event({"Records": [{"eventSource": "aws:sqs", "body": "hi"}]}))
        self.assertIsNone(lambda_hooks.parse_event({"source": "aws.events", "detail-type": "Scheduled Event"}))
        self.assertIsNone(lambda_hooks.parse_event("raw string"))


class LambdaAdapterRuntimeTests(unittest.TestCase):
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
        lambda_hooks._reset_reported_routes()

    def _configure(self, url, mode="report"):
        out = os.path.join(self.tmp, f"findings-{mode}.jsonl")
        agent._config = Config.from_env(
            env={},
            collector=url,
            service="orders-lambda",
            mode=mode,
            output=out,
            quiet=True,
            flush_on_request=True,
            flush_timeout_ms=1000,
        )
        sender.configure(url, "", request_timeout=1.0)
        coverage.reset()
        lambda_hooks._reset_reported_routes()
        context.on_request_end(agent._on_request_end)

    def test_detects_flushes_and_blocks_sqli_responses_and_swallowed_exceptions(self):
        srv = _start_collector()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_address[1]}"

        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE TABLE users (id INT, name TEXT)")
        conn.execute("INSERT INTO users VALUES (1, 'alice')")
        self.addCleanup(conn.close)

        @iast_agent.wrap_lambda
        def sql_handler(event, ctx):
            name = (event.get("queryStringParameters") or {}).get("name", "")
            query = f"SELECT id, name FROM users WHERE name = '{name}'"
            # Intentionally swallow generic Exception to verify Kova still enforces 403
            try:
                dbapi.check(query, "sqlite3.Connection.execute")
                rows = conn.execute(query).fetchall()
            except Exception:
                return {"statusCode": 500, "body": "swallowed"}
            return {"statusCode": 200, "body": json.dumps(rows)}

        # 1. Report mode: executes and flushes route + finding + hit immediately before return
        self._configure(url, mode="report")
        ev_attack = _apigw_v2_event(
            raw_query="name=%27%20OR%20%271%27%3D%271",
            query_params={"name": "' OR '1'='1"},
        )
        res_report = sql_handler(ev_attack, {})
        self.assertEqual(res_report["statusCode"], 200)

        with srv.lock:
            routes = list(srv.received.get("/api/routes", []))
            findings = list(srv.received.get("/api/findings", []))
            hits = list(srv.received.get("/api/hits", []))

        self.assertEqual(len(routes), 1)
        self.assertEqual(routes[0]["framework"], "aws-lambda")
        self.assertEqual(routes[0]["routes"][0]["path"], "/users/{id}")
        self.assertTrue(any(f["rule"] == "sql-injection" and f["kind"] == "exploit" and not f["blocked"]
                            for batch in findings for f in batch))
        self.assertEqual(hits[0]["hits"], [{"method": "GET", "path": "/users/{id}", "count": 1}])

        # 2. Block mode (even with catch-all except Exception): returns valid 403
        self._configure(url, mode="block")
        with srv.lock:
            srv.received.clear()
        res_block = sql_handler(ev_attack, {})
        self.assertEqual(res_block["statusCode"], 403)
        self.assertIn("Kova RASP", res_block["body"])
        with srv.lock:
            blocked_findings = [f for batch in srv.received.get("/api/findings", []) for f in batch]
        self.assertTrue(any(f["rule"] == "sql-injection" and f["blocked"] is True for f in blocked_findings))

        # 3. ALB block mode returns statusDescription + HEAD returns empty body
        @iast_agent.wrap_lambda
        def file_handler(event, ctx):
            fname = (event.get("queryStringParameters") or {}).get("file", "")
            from urllib.parse import unquote_plus
            target = f"/srv/public/{unquote_plus(fname)}"
            sinks.guarded(lambda c: sinks.analyze_path(c, target, "builtins.open"))
            return {"statusCode": 200, "body": "ok"}

        alb_res = file_handler(_alb_event(method="HEAD"), {})
        self.assertEqual(alb_res["statusCode"], 403)
        self.assertEqual(alb_res["statusDescription"], "403 Forbidden")
        self.assertEqual(alb_res["body"], "")

        # 4. Non-HTTP event passes through untouched
        @iast_agent.wrap_lambda
        def sqs_handler(event, ctx):
            return {"processed": len(event["Records"])}

        self.assertEqual(sqs_handler({"Records": [{"body": "x"}]}, {}), {"processed": 1})

    def test_response_inspection_xss_gzip_redirect_and_v2_cookies_plus_async_handler(self):
        srv = _start_collector()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        self._configure(url, mode="block")

        # Reflected XSS in gzipped + base64-encoded HTML response + insecure v2 cookie
        @iast_agent.wrap_lambda
        def html_handler(event, ctx):
            q = (event.get("queryStringParameters") or {}).get("q", "")
            gz = gzip.compress(f"<html><body>Hello {q}</body></html>".encode("utf-8"))
            return {
                "statusCode": 200,
                "headers": {"Content-Type": "text/html; charset=utf-8", "Content-Encoding": "gzip"},
                "cookies": ["sid=abc123; Path=/"],
                "body": base64.b64encode(gz).decode("ascii"),
                "isBase64Encoded": True,
            }

        xss_ev = _apigw_v2_event(
            raw_path="/greet",
            route_key="GET /greet",
            raw_query="q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
            query_params={"q": "<script>alert(1)</script>"},
        )
        res_xss = html_handler(xss_ev, {})
        self.assertEqual(res_xss["statusCode"], 403)

        # Open redirect via Location header in async Lambda handler
        @iast_agent.wrap_lambda
        async def async_redirect(event, ctx):
            await asyncio.sleep(0)
            nxt = (event.get("queryStringParameters") or {}).get("next", "/")
            return {"statusCode": 302, "headers": {"Location": nxt}, "body": ""}

        redir_ev = _apigw_v2_event(
            raw_path="/go",
            route_key="GET /go",
            raw_query="next=https%3A%2F%2Fevil.example%2F",
            query_params={"next": "https://evil.example/"},
        )
        res_redir = asyncio.run(async_redirect(redir_ev, {}))
        self.assertEqual(res_redir["statusCode"], 403)

        with srv.lock:
            rules = {f["rule"] for batch in srv.received.get("/api/findings", []) for f in batch}
        self.assertIn("reflected-xss", rules)
        self.assertIn("insecure-cookie", rules)
        self.assertIn("open-redirect", rules)

    def test_zero_code_exec_wrapper_auto_instruments_unmodified_lambda_handler(self):
        srv = _start_collector()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        url = f"http://127.0.0.1:{srv.server_address[1]}"

        # Write a completely unmodified Lambda handler + tiny runtime harness invoking _HANDLER
        handler_file = os.path.join(self.tmp, "my_lambda.py")
        with open(handler_file, "w", encoding="utf-8") as fh:
            fh.write(
                "import os\n"
                "def handler(event, context):\n"
                "    name = (event.get('queryStringParameters') or {}).get('name', 'default.txt')\n"
                "    path = os.path.join('/srv/data', name)\n"
                "    try:\n"
                "        with open(path, 'r') as f:\n"
                "            return {'statusCode': 200, 'body': f.read()}\n"
                "    except OSError:\n"
                "        return {'statusCode': 404, 'body': 'missing'}\n"
            )

        runner = os.path.join(self.tmp, "invoke.py")
        with open(runner, "w", encoding="utf-8") as fh:
            fh.write(
                "import importlib, json, os\n"
                "mod_name, fn_name = os.environ['_HANDLER'].rsplit('.', 1)\n"
                "fn = getattr(importlib.import_module(mod_name), fn_name)\n"
                "ev = {\n"
                "    'version': '2.0', 'routeKey': 'GET /files',\n"
                "    'rawPath': '/files', 'rawQueryString': 'name=../../etc/passwd',\n"
                "    'queryStringParameters': {'name': '../../etc/passwd'},\n"
                "    'headers': {'host': 'fn.example.com'},\n"
                "    'requestContext': {'http': {'method': 'GET', 'path': '/files'}},\n"
                "}\n"
                "print(json.dumps(fn(ev, {})))\n"
            )

        env = dict(
            os.environ,
            PYTHONPATH=self.tmp,
            AWS_LAMBDA_FUNCTION_NAME="zero-code-py-fn",
            _HANDLER="my_lambda.handler",
            IAST_COLLECTOR=url,
            IAST_MODE="block",
            IAST_QUIET="1",
            IAST_OUTPUT="/dev/null",
        )
        done = subprocess.run(
            [WRAPPER_SCRIPT, sys.executable, runner],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        resp = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertEqual(resp["statusCode"], 403)

        with srv.lock:
            findings = [f for batch in srv.received.get("/api/findings", []) for f in batch]
            hits = srv.received.get("/api/hits", [])
        self.assertTrue(any(f["rule"] == "path-traversal" and f["blocked"] and f["service"] == "zero-code-py-fn"
                            and "(aws-lambda)" in f["runtime"] for f in findings))
        self.assertTrue(any(h["service"] == "zero-code-py-fn" for h in hits))


if __name__ == "__main__":
    unittest.main()
