"""Regression tests for security bypasses, edge cases, and bugs fixed in the codebase audit."""

import asyncio
import functools
import gzip
import hashlib
import io
import json
import os
import pickle
import shutil
import subprocess
import tempfile
import unittest
import urllib.error
import urllib.request

from iast_agent import config, coverage, frames, sarif, sender, wsgi
from iast_agent.context import RequestContext, Source, begin, end
from iast_agent.detection import nosql, pickle_data, regex, sql, template, url as url_det
from iast_agent.errors import IastBlocked
from iast_agent.frameworks import decode_response_body, extract_body_sources, safe_hostname, walk_json
from iast_agent.sinks import _SQL, analyze_mongo, analyze_xml, commands, deserialize, emit, hashes, network

try:
    import flask
    HAS_FLASK = True
except ImportError:
    HAS_FLASK = False

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


class AuditDetectorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        from iast_agent import agent
        self._old_cfg = agent._config
        self.out = os.path.join(self.tmp, "audit.jsonl")
        agent._config = config.Config(output=self.out, quiet=True)
        self.addCleanup(setattr, agent, "_config", self._old_cfg)

    def test_open_redirect_backslash_and_whitespace_bypasses(self):
        for payload in (
            r"https://evil.com\@ownhost.com",
            r"  https://evil.com\@ownhost.com",
            r"//evil.com\@ownhost.com",
            r"https://evil.com\ownhost.com/path",
        ):
            self.assertEqual(
                url_det.classify_redirect(payload, payload, own_host="ownhost.com"),
                url_det.OFFSITE,
                f"Expected OFFSITE for {payload!r}",
            )
        self.assertEqual(url_det.classify_redirect("/dashboard?tab=1", "/dashboard?tab=1", own_host="ownhost.com"), url_det.TARGET)
        self.assertEqual(url_det.classify_redirect("https://ownhost.com/home", "https://ownhost.com/home", own_host="ownhost.com"), url_det.TARGET)

    def test_redos_fixed_repeat_and_overlapping_alternation(self):
        for bad in ("(a+){50}", "(a+){2}", "(a|a)+", "(a|aa)+", r"(\w|a)+", "(ab|ac)+"):
            self.assertEqual(regex.classify(bad, bad), regex.NESTED, f"Expected NESTED for {bad!r}")
        for ok in ("(foo|bar)+", "(a|b)+", r"(\d|[a-z])+", "[a-z]{50}", "(a+){1}"):
            self.assertEqual(regex.classify(ok, ok), regex.PATTERN, f"Expected PATTERN for {ok!r}")

    def test_ssti_whitespace_control_long_payload(self):
        long_payload = "{%-" + (" " * 300) + "print(7*7) -%}"
        self.assertEqual(template.classify(long_payload, long_payload), template.SYNTAX)
        long_expr = "{{-" + (" " * 300) + "7*7 -}}"
        self.assertEqual(template.classify(long_expr, long_expr), template.SYNTAX)

    def test_mysql_system_variable_not_ignored_as_param(self):
        # Verify tokenizer does NOT classify @@version as a harmless MySQL param token.
        tokens = sql.tokenize("SELECT @@version", sql.MYSQL)
        self.assertFalse(any(t.kind == "param" and t.text == "@@version" for t in tokens), tokens)
        payload = "' UNION SELECT @@version--"
        query = f"SELECT name FROM users WHERE name = '{payload}'"
        verdict = sql.classify(query, payload, sql.tokenize(query, sql.MYSQL), sql.MYSQL)
        self.assertEqual(verdict, sql.STRUCTURE)

    def test_pickle_extended_gadgets_and_latin1_and_load(self):
        # Craft raw pickle opcodes invoking newly covered dangerous modules.
        for mod, fn in (("logging.config", "listen"), ("venv", "create"), ("zipimport", "zipimporter")):
            blob = f"c{mod}\n{fn}\n(tR.".encode("latin-1")
            self.assertEqual(pickle_data.classify(blob, blob.decode("latin-1")), pickle_data.GADGET, (mod, fn))

        deserialize.install()
        raw = b"clogging.config\nlisten\n(tR."
        ctx = RequestContext("flask", "POST", "/load", lambda: [Source("body", "raw", raw.decode("latin-1"))])
        tok = begin(ctx)
        try:
            from iast_agent import agent
            agent._config = config.Config(output=self.out, quiet=True, mode="block")
            with self.assertRaises(IastBlocked):
                pickle.load(io.BytesIO(raw))
        finally:
            end(tok)

    @unittest.skipUnless(HAS_YAML, "needs PyYAML")
    def test_yaml_unsafe_load_blocked(self):
        deserialize.install()
        payload = "!!python/object/apply:os.system ['echo hi']"
        ctx = RequestContext("flask", "POST", "/yaml", lambda: [Source("body", "raw", payload)])
        tok = begin(ctx)
        try:
            from iast_agent import agent
            agent._config = config.Config(output=self.out, quiet=True, mode="block")
            with self.assertRaises(IastBlocked):
                yaml.unsafe_load(payload)
        finally:
            end(tok)

    def test_ssrf_ipv6_nat64_6to4_teredo(self):
        # NAT64 (64:ff9b::169.254.169.254), 6to4 (2002:7f00:0001::1 = 127.0.0.1),
        # Teredo encoding 127.0.0.1 (inverted 0x7f000001 -> 0x80fffffe).
        for target in (
            "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
            "http://[2002:7f00:0001::1]/admin",
            "http://[2001:0000:4136:e378:0000:0000:80ff:fffe]/admin",
        ):
            self.assertEqual(url_det.classify_fetch(target, target), url_det.INTERNAL, target)

    def test_nosql_enriched_dict_and_deep_json(self):
        # Parse from JSON at runtime (like {**request.json, "active": True}) so the key is not a literal co_const.
        user_json = '{"' + '$ne": ""}'
        ctx = RequestContext("flask", "POST", "/login", lambda: [Source("body", "raw", user_json)])
        tok = begin(ctx)
        try:
            enriched = {**json.loads(user_json), "active": True}
            finding = analyze_mongo(ctx, [enriched], "pymongo.Collection.find")
            self.assertIsNotNone(finding)
            self.assertEqual((finding["rule"], finding["kind"]), ("nosql-injection", "exploit"))
        finally:
            end(tok)
        # Deeply nested JSON must not raise RecursionError.
        deep = ("[" * 2000) + ("]" * 2000)
        self.assertIsNone(nosql.parse_operators(deep))

    def test_command_injection_asyncio_and_subshell_c(self):
        orig_os_system = os.system
        self.addCleanup(setattr, os, "system", orig_os_system)
        commands.install()
        from iast_agent import agent
        agent._config = config.Config(output=self.out, quiet=True, mode="block")

        payload = "127.0.0.1; id"
        ctx = RequestContext("starlette", "GET", "/run", lambda: [Source("query", "host", payload)])
        tok = begin(ctx)
        try:
            # 1) shell=False with explicit ["sh", "-c", ...]
            with self.assertRaises(IastBlocked):
                subprocess.Popen(["sh", "-c", f"echo {payload}"])

            # 2) asyncio.create_subprocess_shell
            async def run_async_shell():
                return await asyncio.create_subprocess_shell(f"echo {payload}")

            with self.assertRaises(IastBlocked):
                asyncio.run(run_async_shell())
        finally:
            end(tok)

    def test_xml_wrapped_xxe_detected(self):
        xxe = '<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'
        wrapped = f"<envelope>{xxe}</envelope>"
        ctx = RequestContext("flask", "POST", "/xml", lambda: [Source("body", "raw", xxe)])
        tok = begin(ctx)
        try:
            finding = analyze_xml(ctx, wrapped, "xml.etree.ElementTree.fromstring")
            self.assertIsNotNone(finding)
            self.assertEqual((finding["rule"], finding["kind"]), ("xxe", "exploit"))
        finally:
            end(tok)

    def test_secret_scrubbing_in_sink_value(self):
        secret = "SuperSecretToken999!"
        ctx = RequestContext(
            "flask", "POST", "/login",
            lambda: [
                Source("form", "password", secret),
                Source("query", "user", "alice"),
            ],
        )
        tok = begin(ctx)
        try:
            emit(
                ctx, _SQL[sql.LITERAL], "sqlite3.Cursor.execute",
                f"SELECT * FROM u WHERE user='alice' AND pw='{secret}' AND hdr='Bearer eyJhbGciOiJIUzI1NiJ9.abc.def'",
                Source("query", "user", "alice"),
            )
        finally:
            end(tok)
        with open(self.out, encoding="utf-8") as fh:
            [rec] = [json.loads(line) for line in fh]
        self.assertNotIn(secret, rec["sink_value"])
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", rec["sink_value"])
        self.assertIn("<redacted>", rec["sink_value"])


class AuditAgentCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        from iast_agent import agent
        self._old_cfg = agent._config
        self.out = os.path.join(self.tmp, "core.jsonl")
        agent._config = config.Config(output=self.out, quiet=True)
        self.addCleanup(setattr, agent, "_config", self._old_cfg)

    def test_walk_json_bounded_bfs_and_deep_nesting_preserves_sources(self):
        # Deeply nested JSON must not raise RecursionError.
        deep = ("[" * 2500) + '"val"' + ("]" * 2500)
        res = extract_body_sources(deep.encode(), "application/json")
        self.assertIsInstance(res, list)
        # Wide JSON must be bounded to <= 2000 nodes.
        wide = {f"k{i}": f"v{i}" for i in range(5000)}
        items = list(walk_json(wide))
        self.assertLessEqual(len(items), 2000)

    def test_safe_hostname_malformed_inputs(self):
        for bad in ("x[y", "[broken", "http://[::1"):
            self.assertEqual(safe_hostname(bad), "", bad)
        self.assertEqual(safe_hostname("example.com:8080"), "example.com")
        self.assertEqual(safe_hostname("https://API.Example.com/x"), "api.example.com")

    def test_decode_response_body_gzip_and_bomb_cap(self):
        html = b"<html><body><script>alert(1)</script></body></html>"
        gz = gzip.compress(html)
        self.assertEqual(decode_response_body(gz, "gzip"), html.decode("utf-8"))

        # 5 MiB of zeros compresses tiny, must be capped at <= 1 MiB.
        bomb = gzip.compress(b"A" * (5 * 1024 * 1024))
        decoded = decode_response_body(bomb, "gzip")
        self.assertLessEqual(len(decoded), 1024 * 1024)

    def test_starlette_duplicate_content_type_first_wins(self):
        from iast_agent.frameworks.starlette_hooks import _Body, _sources

        scope = {
            "query_string": b"",
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-type", b"text/plain"),
            ],
            "path_params": {},
        }
        body = _Body()
        body.chunks.append(b'{"name": "alice"}')
        body.complete = True
        items = _sources(scope, body)
        self.assertTrue(any(s.origin == "json" and s.name == "$.name" and s.value == "alice" for s in items), items)

    def test_frames_is_code_constant_skips_one_char_and_globals(self):
        one_char = "a"
        self.assertFalse(frames.is_code_constant(one_char))

        global _AUDIT_MUTABLE_GLOBAL
        _AUDIT_MUTABLE_GLOBAL = "".join(["dynamic", "_global_", "value"])
        self.assertFalse(frames.is_code_constant(_AUDIT_MUTABLE_GLOBAL))

    def test_frames_code_location_unwraps_partial_and_cbv(self):
        def target_fn(x, y):
            return x + y

        p = functools.partial(target_fn, 1)
        f_path, line = frames.code_location(p)[:2]
        self.assertTrue(f_path.endswith("test_audit_fixes.py"))
        self.assertGreater(line, 0)

        class FakeView:
            def get(self):
                return "ok"

        def wrapper():
            pass
        wrapper.view_class = FakeView
        cbv_path, cbv_line = frames.code_location(wrapper)[:2]
        self.assertTrue(cbv_path.endswith("test_audit_fixes.py"))
        self.assertGreater(cbv_line, 0)

    def test_hashlib_native_object_outside_request(self):
        hashes.install()
        h = hashlib.md5(b"hello")
        self.assertNotIsInstance(h, hashes._HashProxy)
        self.assertEqual(h.hexdigest(), "5d41402abc4b2a76b9719d911017c592")

    def test_sender_rejects_non_http_and_blocks_redirects(self):
        old_url, old_token = sender._url, sender._token
        self.addCleanup(lambda: (setattr(sender, "_url", old_url), setattr(sender, "_token", old_token)))
        sender.configure("file:///etc/passwd", token="secret")
        self.assertIsNone(sender._url)

        # _NoRedirect must reject 302 redirect responses with HTTPError.
        handler = sender._NoRedirect()
        req = urllib.request.Request("http://127.0.0.1:8800/api/findings")

        class FakeResp:
            code = 302
            headers = {"Location": "http://evil.example/steal"}

            def close(self):
                pass

        with self.assertRaises(urllib.error.HTTPError) as cm:
            handler.http_response(req, FakeResp())
        cm.exception.close()

    def test_sarif_escaping_non_dict_and_driver_name(self):
        jsonl = os.path.join(self.tmp, "mixed.jsonl")
        finding = {
            "rule": "custom-rule", "cwe": "CWE-999", "kind": "exploit", "severity": "high",
            "message": "Found [bad] {input} \\ here",
            "request": {"method": "GET", "path": "/x"},
            "location": {"relative": "app/main.py", "line": "42"},
            "source": {"origin": "query", "name": "q", "value": "x"},
        }
        with open(jsonl, "w", encoding="utf-8") as fh:
            fh.write("[1, 2, 3]\n\"just-a-string\"\n" + json.dumps(finding) + "\n")
        loaded = sarif.load(jsonl)
        self.assertEqual(len(loaded), 1)
        doc = sarif.to_sarif(loaded)
        driver = doc["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "kova")
        self.assertIn("custom-rule", {r["id"] for r in driver["rules"]})
        msg = doc["runs"][0]["results"][0]["message"]["text"]
        self.assertIn(r"\[bad\]", msg)
        self.assertIn(r"\{input\}", msg)

    def test_coverage_unmatched_cap_preserves_matched_routes(self):
        from iast_agent import agent
        agent._config = config.Config(output=self.out, collector="http://127.0.0.1:9", quiet=True)
        orig_start = coverage._start_locked
        coverage._start_locked = lambda: None  # avoid leaking a background timer thread across unittest
        self.addCleanup(setattr, coverage, "_start_locked", orig_start)
        with coverage._lock:
            coverage._counts.clear()
            coverage._unmatched_keys.clear()
        try:
            matched_ctx = RequestContext("flask", "GET", "/orders/1", lambda: [], route=lambda: "/orders/<int:id>")
            coverage.record(matched_ctx)
            for i in range(500):
                unmatched_ctx = RequestContext("flask", "GET", f"/404-{i}", lambda: [], route=lambda: None)
                coverage.record(unmatched_ctx)
            with coverage._lock:
                self.assertIn(("GET", "/orders/<int:id>"), coverage._counts)
                self.assertLessEqual(len(coverage._unmatched_keys), coverage._MAX_UNMATCHED)
        finally:
            with coverage._lock:
                coverage._counts.clear()
                coverage._unmatched_keys.clear()

    def test_wsgi_streaming_yields_incrementally(self):
        yielded = []

        def app(environ, start_response):
            start_response("200 OK", [("Content-Type", "text/plain")])

            def gen():
                for i in range(3):
                    yielded.append(i)
                    yield f"chunk{i}".encode()

            return gen()

        wrapped = wsgi.IastMiddleware(app)
        body = wrapped({"REQUEST_METHOD": "GET", "PATH_INFO": "/stream"}, lambda s, h, exc=None: None)
        it = iter(body)
        # First chunk is peeked to catch IastBlocked, but chunks 1 & 2 must NOT be eagerly buffered.
        first = next(it)
        self.assertEqual(first, b"chunk0")
        self.assertEqual(yielded, [0])
        self.assertEqual(next(it), b"chunk1")
        self.assertEqual(yielded, [0, 1])
        body.close()

    def test_ssrf_urllib_redirect_to_internal_ip_blocked(self):
        network.install()
        from iast_agent import agent
        agent._config = config.Config(output=self.out, quiet=True, mode="block")

        user_url = "http://93.184.216.34/start"
        src = Source("query", "u", user_url)
        ctx = RequestContext("flask", "GET", "/fetch", lambda: [src])
        ctx.notes["_active_fetch_source"] = src
        tok = begin(ctx)
        try:
            handler = urllib.request.HTTPRedirectHandler()
            req = urllib.request.Request(user_url)
            with self.assertRaises(IastBlocked):
                handler.redirect_request(req, None, 302, "Found", {}, "http://169.254.169.254/latest/meta-data/")
        finally:
            end(tok)


@unittest.skipUnless(HAS_FLASK, "needs Flask")
class AuditServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _sample(self, **overrides):
        base = {
            "rule": "sql-injection", "cwe": "CWE-89", "kind": "exploit", "severity": "critical",
            "confidence": "high", "message": "SQLi", "sink": "sqlite3.Cursor.execute",
            "sink_value": "SELECT * FROM u WHERE a='' OR 1=1",
            "source": {"origin": "query", "name": "a", "value": "' OR 1=1"},
            "request": {"method": "GET", "path": "/user", "framework": "flask"},
            "location": {"file": "app.py", "relative": "app.py", "line": 10, "function": "view"},
            "stack": ["app.py:10 in view"], "service": "svc", "blocked": True,
        }
        base.update(overrides)
        return base

    def test_non_dict_json_returns_400_and_routes_batch_limit(self):
        from iast_server.app import create_app

        app = create_app(os.path.join(self.tmp, "val.db"))
        client = app.test_client()
        client.post("/api/findings", json=self._sample())
        fid = client.get("/api/findings").get_json()[0]["id"]

        for bad in ([1, 2], "hello", 123):
            self.assertEqual(client.post("/api/findings/bulk", json=bad).status_code, 400)
            self.assertEqual(client.patch(f"/api/findings/{fid}", json=bad).status_code, 400)
            self.assertEqual(client.post(f"/api/findings/{fid}/notes", json=bad).status_code, 400)

        too_many_routes = [{"method": "GET", "path": f"/r{i}"} for i in range(1001)]
        self.assertEqual(
            client.post("/api/routes", json={"service": "svc", "routes": too_many_routes}).status_code,
            400,
        )

    def test_exact_path_template_sink_filters_and_export_folding(self):
        from iast_server.app import create_app

        app = create_app(os.path.join(self.tmp, "filt.db"))
        client = app.test_client()

        vuln = self._sample(kind="vulnerable", blocked=False, request={"method": "GET", "path": "/user"})
        exp = self._sample(kind="exploit", blocked=True, request={"method": "GET", "path": "/user"})
        other = self._sample(kind="vulnerable", blocked=False, sink="psycopg2.execute",
                             request={"method": "GET", "path": "/usersafe"},
                             location={"file": "app.py", "line": 20, "function": "safe"})
        param = self._sample(kind="vulnerable", blocked=False, sink="sqlite3.Cursor.execute",
                             request={"method": "GET", "path": "/items/42"},
                             location={"file": "app.py", "line": 30, "function": "item"})
        self.assertEqual(client.post("/api/findings", json=[vuln, exp, other, param]).status_code, 200)

        # Exact path=/user must NOT match /usersafe.
        by_user = client.get("/api/findings?path=/user&view=vulnerabilities").get_json()
        self.assertEqual(len(by_user), 1)
        self.assertEqual(by_user[0]["path"], "/user")

        # Parameterized route template matches /items/42 only.
        by_tpl = client.get("/api/findings?path=/items/<int:item_id>&view=vulnerabilities").get_json()
        self.assertEqual([r["path"] for r in by_tpl], ["/items/42"])

        # Exact sink filter.
        by_sink = client.get("/api/findings?sink=psycopg2.execute&view=vulnerabilities").get_json()
        self.assertEqual([r["path"] for r in by_sink], ["/usersafe"])

        # Export with view=vulnerabilities folds the /user twin pair (3 rows instead of 4).
        exported = json.loads(client.get("/api/export?format=json&status=&view=vulnerabilities").data)
        self.assertEqual(len(exported), 3)

        # Mark the exploit as false_positive -> export with exclude_fp=1 drops it.
        all_rows = client.get("/api/findings?status=").get_json()
        exp_id = next(r["id"] for r in all_rows if r["kind"] == "exploit")
        self.assertEqual(client.patch(f"/api/findings/{exp_id}", json={"status": "false_positive"}).status_code, 200)
        exp_export = json.loads(client.get("/api/export?format=json&kind=exploit&status=&exclude_fp=1").data)
        self.assertEqual(exp_export, [])

    def test_csv_formula_escaping_and_sarif_cwe_validation(self):
        from iast_server.app import _csv_cell, _to_sarif

        for tricky in ("=1+1", " =cmd", "\t+SUM(A1)", "\n=1+1", "\r@evil"):
            self.assertTrue(_csv_cell(tricky).startswith("'"), tricky)
        self.assertEqual(_csv_cell("normal text"), "normal text")

        doc = _to_sarif([
            {"id": 1, "rule": "sql-injection", "cwe": "CWE-89", "severity": "critical", "kind": "exploit",
             "message": "SQLi", "file": "app.py", "line": 10},
            {"id": 2, "rule": "custom", "cwe": "CWE-not-a-number", "severity": "medium", "kind": "vulnerable",
             "message": "Bad", "file": "app.py", "line": 20},
        ])
        driver = doc["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "kova")
        rules = {r["id"]: r for r in driver["rules"]}
        self.assertIn("external/cwe/cwe-89", rules["sql-injection"]["properties"]["tags"])
        self.assertEqual(rules["custom"]["properties"]["tags"], ["security"])

    def test_backlog_twin_dedup_top_paths_and_autoincrement_events(self):
        from iast_server.app import create_app

        app = create_app(os.path.join(self.tmp, "store.db"))
        store = app.extensions["iast_store"]
        client = app.test_client()

        # Ingest a twin pair (vulnerable + exploit) -> backlog should count 1 open, not 2.
        vuln = self._sample(kind="vulnerable", severity="high", blocked=False)
        exp = self._sample(kind="exploit", severity="critical", blocked=True)
        store.ingest_many([vuln, exp])
        bl = store.backlog(window_key="24h")
        last_bucket = bl["buckets"][-1]
        self.assertEqual(last_bucket["critical"] + last_bucket["high"] + last_bucket["medium"] + last_bucket["low"], 1)

        # Close all findings -> top_paths must omit paths with 0 open.
        for f in store.list({}):
            store.set_status(f["id"], "fixed")
        self.assertEqual(store.summary()["top_paths"], [])

        # Purging service preserves AUTOINCREMENT monotonic event IDs and SSE cursor reset works.
        prev_max = store.last_event()
        self.assertGreater(prev_max, 0)
        store.delete_service("svc")
        store.ingest(self._sample(service="svc2"))
        new_max = store.last_event()
        self.assertGreater(new_max, prev_max)

        # SSE client with stale Last-Event-ID > max_id resets cursor and streams events.
        resp = client.get("/api/stream", headers={"Last-Event-ID": str(new_max + 999)}, buffered=False)
        self.addCleanup(resp.close)
        chunks = (c.decode() for c in resp.response)
        self.assertTrue(next(chunks).startswith("retry:"))
        data_chunk = next(chunks)
        payload = json.loads(data_chunk.split("data: ", 1)[1])
        self.assertTrue(any(e["service"] == "svc2" for e in payload))


if __name__ == "__main__":
    unittest.main()
