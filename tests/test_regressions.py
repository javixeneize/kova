"""Regression tests for detection bypasses, false positives, framework/sink bugs and server concurrency."""

import asyncio
import base64
import hashlib
import http.client
import io
import json
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
import xml.sax
import xml.sax.handler

from iast_agent import config, frames, upload
from iast_agent.context import RequestContext, Source, begin, busy, end
from iast_agent.detection import ldap, path, pickle_data, pycode, regex, shell, sql, template, url, xmldoc
from iast_agent.errors import IastBlocked
from iast_agent.frameworks import body_source, parse_cookies, parse_multipart
from iast_agent.sinks import (
    LDAP_DN_ESCAPED,
    LDAP_FILTER_ESCAPED,
    analyze_ldap_dn,
    analyze_ldap_filter,
    analyze_mongo,
    analyze_shell,
    analyze_xml,
    dbapi,
    hashes,
    network,
    responses,
    xmlparsers,
)

try:
    import flask  # noqa: F401
    HAS_FLASK = True
except Exception:
    HAS_FLASK = False

try:
    import django  # noqa: F401
    HAS_DJANGO = True
except Exception:
    HAS_DJANGO = False

try:
    import starlette  # noqa: F401
    HAS_STARLETTE = True
except Exception:
    HAS_STARLETTE = False


class DetectionRegressions(unittest.TestCase):
    def test_sql_keyword_sequences_are_structure_not_identifier(self):
        self.assertEqual(
            sql.classify("SELECT * FROM users WHERE name = id UNION SELECT password FROM admins",
                         "id UNION SELECT password FROM admins"),
            sql.STRUCTURE,
        )
        self.assertEqual(
            sql.classify("SELECT * FROM users WHERE id = col OR TRUE", "col OR TRUE"),
            sql.STRUCTURE,
        )
        self.assertEqual(
            sql.classify("SELECT * FROM users ORDER BY users.name", "users.name"),
            sql.IDENTIFIER,
        )

    def test_sql_prefix_and_suffix_concatenation_exploits(self):
        self.assertEqual(
            sql.classify("SELECT * FROM items ORDER BY col_id; DROP TABLE users--", "id; DROP TABLE users--"),
            sql.STRUCTURE,
        )
        self.assertEqual(
            sql.classify("SELECT * FROM users WHERE id = 10 OR 1=1", "0 OR 1=1"),
            sql.STRUCTURE,
        )
        self.assertEqual(
            sql.classify("SELECT * FROM users WHERE 1=1 OR user_id = 1", "1=1 OR user"),
            sql.STRUCTURE,
        )
        # Coincidence in the middle of unrelated words must still be ignored.
        self.assertIsNone(sql.classify("SELECT name FROM users WHERE id = 1", "e FROM u"))

    def test_pycode_prefix_and_backslash_exploits(self):
        self.assertEqual(
            pycode.classify("get_x() or __import__('os').system('id')", "x() or __import__('os').system('id')"),
            pycode.STRUCTURE,
        )
        self.assertEqual(pycode.classify("eval('a\\')", "a\\"), pycode.STRUCTURE)
        self.assertEqual(pycode.classify("'a\\' + ' + ''", "a\\"), pycode.STRUCTURE)

    def test_shell_option_outranks_word_and_handles_spaces(self):
        self.assertGreater(shell.rank(shell.OPTION), shell.rank(shell.WORD))
        self.assertEqual(shell.classify_shell("tar -v --checkpoint=1 foo", "-v --checkpoint=1"), shell.OPTION)
        self.assertEqual(shell.classify_shell("tar foo --checkpoint=1", "foo --checkpoint=1"), shell.OPTION)

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        out = os.path.join(tmp, "f.jsonl")
        from iast_agent import agent
        old_cfg = agent._config
        agent._config = config.Config(output=out, quiet=True, mode="block")
        self.addCleanup(setattr, agent, "_config", old_cfg)

        # Harmless WORD param alongside --option exploit must still choose OPTION (blocked).
        name, opt = "backup", "--checkpoint-action=exec=sh"
        ctx = RequestContext("flask", "GET", "/tar", lambda: [
            Source("query", "name", name),
            Source("query", "opt", opt),
        ])
        tok = begin(ctx)
        try:
            finding = analyze_shell(ctx, f"tar -czf {name}.tgz {opt}", "os.system")
            self.assertIsNotNone(finding)
            self.assertEqual((finding["rule"], finding["kind"], finding["blocked"]),
                             ("argument-injection", "exploit", True))
        finally:
            end(tok)

        # 1-char pipe coincidence must NOT trigger on hardcoded pipes.
        safe = "safe"
        ctx2 = RequestContext("flask", "GET", "/log", lambda: [Source("query", "a", "|")])
        tok = begin(ctx2)
        try:
            self.assertIsNone(analyze_shell(ctx2, f"echo {safe} | wc -l", "os.system"))
        finally:
            end(tok)

    def test_path_dotdot_requires_segment_boundary(self):
        self.assertIsNone(path.classify("/app/uploads/foo..bar.txt", ".."))
        self.assertEqual(path.classify("/app/uploads/..", ".."), path.TRAVERSAL)
        self.assertEqual(path.classify("/app/uploads/../secret", "../secret"), path.TRAVERSAL)

    def test_url_ssrf_and_redirect_fixes(self):
        for host in ("127.1", "0177.0.0.1", "0x7f.0.0.1", "169.254.43518", "100.100.100.200",
                     "::ffff:127.0.0.1", "::ffff:100.100.100.200"):
            self.assertTrue(url.is_internal(host), host)
        self.assertFalse(url.is_internal("93.184.216.34"))

        # Scheme / port substrings must not false-positive as SSRF.
        self.assertIsNone(url.classify_fetch("https://127.0.0.1:8080/health", "https"))
        self.assertIsNone(url.classify_fetch("http://127.0.0.1:8080/health", "8080"))
        self.assertEqual(url.classify_fetch("http://127.1/admin", "127.1"), url.INTERNAL)

        # Open redirect with fixed leading '/' or 'https://' prefix.
        self.assertEqual(url.classify_redirect("//evil.com", "/evil.com", "example.com"), url.OFFSITE)
        self.assertEqual(url.classify_redirect("/\\evil.com", "\\evil.com", "example.com"), url.OFFSITE)
        self.assertEqual(url.classify_redirect("https://evil.com/p", "evil.com", "example.com"), url.OFFSITE)
        # Malformed IPv6 URL must not raise ValueError.
        self.assertIsNone(url.classify_redirect("http://[broken", "http://[broken", "example.com"))
        self.assertIsNone(url.classify_fetch("http://[broken", "broken"))

    def test_pickle_stack_global_pop_and_memo_bypasses(self):
        # POP decoy between STACK_GLOBAL args: os, system, decoy, POP, STACK_GLOBAL
        p_pop = b"\x80\x04\x8c\x02os\x8c\x06system\x8c\x05decoy0\x93\x8c\x02id\x85R."
        self.assertEqual(pickle_data.classify(p_pop, base64.b64encode(p_pop).decode()), pickle_data.GADGET)

        # MEMOIZE + BINGET pushing 'os' after unrelated strings:
        # PROTO 4, SHORT_BINUNICODE 'os', MEMOIZE (0), POP, SHORT_BINUNICODE 'x', SHORT_BINUNICODE 'y',
        # BINGET 0, SHORT_BINUNICODE 'system', STACK_GLOBAL, STOP
        p_memo = b"\x80\x04\x8c\x02os\x940\x8c\x01x\x8c\x01y\x68\x00\x8c\x06system\x93."
        self.assertEqual(pickle_data.classify(p_memo, base64.b64encode(p_memo).decode()), pickle_data.GADGET)

    def test_regex_nested_groups_character_class_and_linear_time(self):
        self.assertEqual(regex.classify("((a)+)+", "((a)+)+"), regex.NESTED)
        self.assertEqual(regex.classify("(([a-z]+))+", "(([a-z]+))+"), regex.NESTED)
        # '+' and '*' inside character class are literals, not quantifiers.
        self.assertEqual(regex.classify("([a-z+*])+", "([a-z+*])+"), regex.PATTERN)
        # Must run in linear time, never catastrophic backtracking.
        evil = "(" + "+" * 10000 + "a"
        t0 = time.perf_counter()
        self.assertEqual(regex.classify(evil, evil), regex.PATTERN)
        self.assertLess(time.perf_counter() - t0, 0.2)

    def test_template_ignores_bare_delimiters_and_substrings(self):
        self.assertIsNone(template.classify("Hello {{ user }}", "{{"))
        self.assertIsNone(template.classify("Hello bob", "ell"))
        self.assertEqual(template.classify("Hello {{7*7}}", "{{7*7}}"), template.SYNTAX)
        self.assertEqual(template.classify("Hello bob", "bob"), template.TEXT)

    def test_ldap_dn_trailing_backslash_and_escape_isolation(self):
        self.assertEqual(ldap.classify_dn("cn=alice\\,dc=example,dc=com", "alice\\"), ldap.STRUCTURE)

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        from iast_agent import agent
        old_cfg = agent._config
        agent._config = config.Config(output=os.path.join(tmp, "f.jsonl"), quiet=True)
        self.addCleanup(setattr, agent, "_config", old_cfg)

        # Escaping for a filter must NOT suppress DN injection.
        user = "alice"
        ctx = RequestContext("flask", "GET", "/ldap", lambda: [Source("query", "u", user)])
        ctx.notes[LDAP_FILTER_ESCAPED] = {user}
        tok = begin(ctx)
        try:
            self.assertIsNone(analyze_ldap_filter(ctx, f"(uid={user})", "ldap3.Connection.search"))
            finding = analyze_ldap_dn(ctx, f"uid={user},dc=example", "ldap3.Connection.delete")
            self.assertIsNotNone(finding)
            self.assertEqual(finding["rule"], "ldap-injection")
        finally:
            end(tok)
        self.assertNotEqual(LDAP_FILTER_ESCAPED, LDAP_DN_ESCAPED)

    def test_xml_utf16_seekable_file_and_prefix_coincidence(self):
        xml_str = '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'
        utf16_bytes = xml_str.encode("utf-16")
        decoded = xmldoc.text_of(utf16_bytes)
        self.assertTrue(xmldoc.external_entities(decoded))
        src = body_source(utf16_bytes)
        self.assertIsNotNone(src)
        self.assertTrue(xmldoc.external_entities(src.value))

        # Seekable real file object must be read without advancing its position.
        with tempfile.TemporaryFile() as fh:
            fh.write(utf16_bytes)
            fh.seek(0)
            self.assertTrue(xmldoc.external_entities(xmldoc.text_of(fh)))
            self.assertEqual(fh.tell(), 0)

        # Short 4-char prefix "<?xm" must NOT trigger XXE against an unrelated XML doc.
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        from iast_agent import agent
        old_cfg = agent._config
        agent._config = config.Config(output=os.path.join(tmp, "f.jsonl"), quiet=True)
        self.addCleanup(setattr, agent, "_config", old_cfg)

        ctx = RequestContext("flask", "GET", "/x", lambda: [Source("query", "q", "<?xm")])
        tok = begin(ctx)
        try:
            self.assertIsNone(analyze_xml(ctx, '<?xml version="1.0"?><cfg/>', "lxml.etree.fromstring"))
        finally:
            end(tok)

        # Chunked ExpatParser.feed() splitting the DTD across calls must still trigger XXE.
        xmlparsers.install()
        xxe = '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>'
        ctx2 = RequestContext("flask", "POST", "/sax", lambda: [Source("body", "body", xxe)])
        tok = begin(ctx2)
        try:
            parser = xml.sax.make_parser()
            parser.setFeature(xml.sax.handler.feature_external_ges, True)
            agent._config = config.Config(output=os.path.join(tmp, "f2.jsonl"), quiet=True, mode="block")
            with self.assertRaises(IastBlocked):
                parser.feed(xxe[:25].encode())
                parser.feed(xxe[25:].encode())
        finally:
            end(tok)


class SinkAndFrameRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        from iast_agent import agent
        self._old_cfg = agent._config
        agent._config = config.Config(output=os.path.join(self.tmp, "f.jsonl"), quiet=True)
        self.addCleanup(setattr, agent, "_config", self._old_cfg)

    def test_is_code_constant_uses_identity(self):
        def view(val):
            _default = "admin.txt"
            return frames.is_code_constant(val), frames.is_code_constant(_default)

        runtime_val = "".join(["admin", ".", "txt"])
        is_const_runtime, is_const_literal = view(runtime_val)
        self.assertFalse(is_const_runtime)
        self.assertTrue(is_const_literal)

    def test_reflected_xss_no_fp_on_static_html(self):
        html = '<html><body><div class="box"><p>Hello</p><script>init()</script></div></body></html>'
        for benign in ("<div>", "<p>", "<b>", "<script>", 'class="', 'href="'):
            ctx = RequestContext("flask", "GET", "/", lambda v=benign: [Source("query", "q", v)])
            tok = begin(ctx)
            try:
                self.assertIsNone(responses._reflection(ctx, html, None, True), benign)
            finally:
                end(tok)

        for attack in ("<script>alert(1)</script>", "<img src=x onerror=alert(1)>",
                       "<svg/onload=alert(1)>", '" onmouseover="alert(1)', '"><img src=x>'):
            ctx = RequestContext("flask", "GET", "/", lambda v=attack: [Source("query", "q", v)])
            tok = begin(ctx)
            try:
                f = responses._reflection(ctx, f"<div>{attack}</div>", None, True)
                self.assertIsNotNone(f, attack)
                self.assertEqual(f["rule"], "reflected-xss")
            finally:
                end(tok)

    def test_mongo_hardcoded_operator_no_fp_but_dynamic_operator_caught(self):
        # Hardcoded "$set" in query must NOT trigger when user sends ?q=$set.
        user_val = "".join(["$", "set"])
        ctx = RequestContext("flask", "GET", "/u", lambda: [Source("query", "q", user_val)])
        tok = begin(ctx)
        try:
            self.assertIsNone(analyze_mongo(ctx, [{"$set": {"bio": "hi"}}], "pymongo.Collection.update_one"))
            # Dynamic operator key from request MUST trigger.
            finding = analyze_mongo(ctx, [{user_val: {"bio": "hi"}}], "pymongo.Collection.update_one")
            self.assertIsNotNone(finding)
            self.assertEqual((finding["rule"], finding["kind"]), ("nosql-injection", "exploit"))
        finally:
            end(tok)

    def test_hashlib_incremental_update_detected(self):
        hashes.install()
        ctx = RequestContext("flask", "POST", "/pw", lambda: [Source("form", "pw", "hunter2")])
        tok = begin(ctx)
        try:
            h = hashlib.md5()
            h.update(b"hunter2")
            _ = h.hexdigest()
        finally:
            end(tok)
        with open(os.path.join(self.tmp, "f.jsonl"), encoding="utf-8") as fh:
            lines = [json.loads(line) for line in fh]
        self.assertTrue(any(f["rule"] == "weak-hash" and f["sink"] == "hashlib.md5" for f in lines), lines)

    def test_pooled_http_connection_reuse_checked(self):
        network.install()
        from iast_agent import agent
        agent._config = config.Config(output=os.path.join(self.tmp, "net.jsonl"), quiet=True, mode="block")

        # Create connection outside request context (simulating a pre-existing pooled connection).
        conn = http.client.HTTPConnection("127.0.0.1", 9)
        ctx = RequestContext("flask", "GET", "/ssrf", lambda: [Source("query", "host", "127.0.0.1")])
        tok = begin(ctx)
        try:
            with self.assertRaises(IastBlocked):
                conn.putrequest("GET", "/admin")
        finally:
            end(tok)
            conn.close()

    def test_dbapi_checked_handles_sync_and_async_generators(self):
        class FakeCursor:
            def stream(self, query):
                # Inside driver generator, busy() must be True.
                yield ("inside", busy())

            async def astream(self, query):
                yield ("inside", busy())

        FakeCursor.stream = dbapi.checked(FakeCursor.stream, "fake.stream", sql.POSTGRES)
        FakeCursor.astream = dbapi.checked(FakeCursor.astream, "fake.astream", sql.POSTGRES)

        ctx = RequestContext("flask", "GET", "/", lambda: [Source("query", "x", "abc")])
        tok = begin(ctx)
        try:
            cur = FakeCursor()
            for tag, was_busy in cur.stream("SELECT 1"):
                self.assertEqual(tag, "inside")
                self.assertTrue(was_busy)
                self.assertFalse(busy())  # caller body must NOT be guarded

            async def run_async():
                async for tag, was_busy in cur.astream("SELECT 1"):
                    self.assertEqual(tag, "inside")
                    self.assertTrue(was_busy)
                    self.assertFalse(busy())

            asyncio.run(run_async())
        finally:
            end(tok)

    def test_cookie_and_multipart_parsing(self):
        cookies = dict(parse_cookies("a=1; user=' OR 1=1--; c=3"))
        self.assertEqual(cookies, {"a": "1", "user": "' OR 1=1--", "c": "3"})

        body = (
            b"------b\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nalice\r\n"
            b"------b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"../../x.txt\"\r\n"
            b"Content-Type: text/plain\r\n\r\nhi\r\n------b--\r\n"
        )
        fields = dict(parse_multipart("multipart/form-data; boundary=----b", body))
        self.assertEqual(fields, {"name": "alice", "file": "../../x.txt"})

    def test_empty_output_env_falls_back(self):
        cfg = config.Config.from_env(output="")
        self.assertTrue(cfg.output.endswith("iast-findings.jsonl"))


@unittest.skipUnless(HAS_FLASK, "needs Flask")
class FrameworkRegressions(unittest.TestCase):
    def test_flask_errorhandler_does_not_swallow_block_and_json_not_eagerly_read(self):
        from iast_agent.frameworks import flask_hooks

        flask_hooks.install()
        app = flask.Flask(__name__)

        @app.errorhandler(Exception)
        def catch_all(e):
            return f"swallowed {type(e).__name__}", 500

        @app.get("/blocked")
        def blocked():
            raise IastBlocked({"message": "sqli"})

        @app.post("/raw")
        def raw():
            # Calling a sink before reading JSON must NOT have already consumed request.stream.
            req = flask.request._get_current_object()
            _ = flask_hooks._sources()
            self.assertNotIn("_cached_json", req.__dict__)
            self.assertNotIn("_cached_data", req.__dict__)
            return req.get_data(as_text=True)

        client = app.test_client()
        self.assertEqual(client.get("/blocked").status_code, 403)
        resp = client.post("/raw", data='{"k":"v"}', content_type="application/json")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.get_data(as_text=True), '{"k":"v"}')

    @unittest.skipUnless(HAS_STARLETTE, "needs Starlette")
    def test_starlette_bad_host_does_not_crash_reply(self):
        from iast_agent.frameworks.starlette_hooks import _Reply

        sent = []

        async def fake_send(msg):
            sent.append(msg)

        reply = _Reply(fake_send, {"headers": [(b"host", b"[broken")], "scheme": "http"})
        asyncio.run(reply.send({"type": "http.response.start", "status": 200, "headers": []}))
        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0]["status"], 200)

    @unittest.skipUnless(HAS_DJANGO, "needs Django")
    def test_django_max_age_zero_not_flagged_as_insecure_cookie(self):
        from django.conf import settings
        if not settings.configured:
            settings.configure(SECRET_KEY="test", ALLOWED_HOSTS=["*"])
            django.setup()
        from django.http import HttpResponse
        from django.test import RequestFactory
        from iast_agent import agent
        from iast_agent.frameworks import django_hooks

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        old_cfg = agent._config
        out = os.path.join(tmp, "dj.jsonl")
        agent._config = config.Config(output=out, quiet=True)
        self.addCleanup(setattr, agent, "_config", old_cfg)

        req = RequestFactory().get("/")
        resp = HttpResponse("ok")
        resp.set_cookie("session_id", "", max_age=0)
        ctx = RequestContext("django", "GET", "/", lambda: [])
        tok = begin(ctx)
        try:
            django_hooks._inspect(req, resp)
        finally:
            end(tok)
        self.assertFalse(os.path.exists(out))


@unittest.skipUnless(HAS_FLASK, "needs Flask")
class ServerRegressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _sample(self, **overrides):
        base = {
            "rule": "sql-injection", "cwe": "CWE-89", "kind": "exploit", "severity": "critical",
            "confidence": "high", "message": "SQLi", "sink": "sqlite3.Cursor.execute",
            "sink_value": "SELECT * FROM u WHERE a='' OR 1=1",
            "source": {"origin": "query", "name": "a", "value": "' OR 1=1"},
            "request": {"method": "GET", "path": "/u", "framework": "flask"},
            "location": {"file": "app.py", "relative": "app.py", "line": 10, "function": "view"},
            "stack": ["app.py:10 in view"], "service": "svc", "blocked": True,
        }
        base.update(overrides)
        return base

    def test_concurrent_ingest_has_no_integrity_errors(self):
        from iast_server.store import Store

        store = Store(os.path.join(self.tmp, "concurrent.db"))
        errors = []
        barrier = threading.Barrier(10)

        def worker():
            barrier.wait()
            try:
                store.ingest(self._sample())
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(10)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        [item] = store.list({})
        self.assertEqual(item["occurrences"], 10)

    def test_repeat_unblocked_updates_blocked_flag(self):
        from iast_server.store import Store

        store = Store(os.path.join(self.tmp, "blocked.db"))
        store.ingest(self._sample(blocked=True))
        self.assertTrue(store.list({})[0]["blocked"])
        store.ingest(self._sample(blocked=False))
        self.assertFalse(store.list({})[0]["blocked"])

    def test_sse_burst_over_100_drops_zero_events(self):
        from iast_server.app import create_app

        app = create_app(os.path.join(self.tmp, "sse.db"))
        client = app.test_client()
        batch = [self._sample(source={"origin": "query", "name": f"p{i}", "value": "x"}) for i in range(250)]
        self.assertEqual(client.post("/api/findings", json=batch).status_code, 200)

        resp = client.get("/api/stream", headers={"Last-Event-ID": "0"}, buffered=False)
        self.addCleanup(resp.close)
        chunks = (c.decode() for c in resp.response)
        self.assertTrue(next(chunks).startswith("retry:"))

        received_ids = []
        for _ in range(3):  # 100 + 100 + 50
            chunk = next(chunks)
            data = json.loads(chunk.split("data: ", 1)[1])
            received_ids.extend(r["id"] for r in data)
        self.assertEqual(received_ids, list(range(1, 251)))

    def test_allowed_host_with_port_and_batch_limit_and_upload_chunking(self):
        from werkzeug.serving import make_server
        from iast_server.app import create_app

        app = create_app(os.path.join(self.tmp, "host.db"), allowed_hosts=["iast.internal:8800"])
        client = app.test_client()
        self.assertEqual(client.get("/api/summary", base_url="http://iast.internal:8800").status_code, 200)
        # Over 1000 items must return 400 rather than silently dropping items.
        too_many = [self._sample() for _ in range(1001)]
        self.assertEqual(client.post("/api/findings", json=too_many).status_code, 400)

        # upload.upload() chunks large finding lists cleanly.
        app2 = create_app(os.path.join(self.tmp, "up.db"))
        server = make_server("127.0.0.1", 0, app2, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        items = [self._sample(source={"origin": "query", "name": f"k{i}", "value": "x"}) for i in range(250)]
        totals = upload.upload(items, f"http://127.0.0.1:{server.server_port}", chunk_size=100)
        self.assertEqual(totals, {"new": 250, "updated": 0, "rejected": 0})
        self.assertEqual(len(app2.extensions["iast_store"].list({})), 250)

    def test_triage_notes_bulk_sort_activity_windows_export_and_service_delete(self):
        from iast_server.app import create_app

        app = create_app(os.path.join(self.tmp, "console.db"))
        client = app.test_client()
        # Ingest 3 findings across 2 services, including a formula-like payload for CSV safety.
        f1 = self._sample(service="app-a", rule="sql-injection", severity="critical",
                          source={"origin": "query", "name": "=cmd|' /C calc'!A0", "value": "=1+1"})
        f2 = self._sample(service="app-a", rule="ssrf", severity="high", kind="vulnerable", blocked=False,
                          source={"origin": "query", "name": "url", "value": "http://example.test"})
        f3 = self._sample(service="app-b", rule="xss", severity="medium", kind="vulnerable", blocked=False,
                          source={"origin": "query", "name": "q", "value": "hello"})
        self.assertEqual(client.post("/api/findings", json=[f1, f1, f2, f3]).status_code, 200)

        # Sorting by occurrences desc puts f1 (2 hits) first; asc puts 1-hit items first.
        by_hits_desc = client.get("/api/findings?sort=occurrences&order=desc").get_json()
        self.assertEqual(by_hits_desc[0]["occurrences"], 2)
        by_hits_asc = client.get("/api/findings?sort=occurrences&order=asc").get_json()
        self.assertEqual(by_hits_asc[0]["occurrences"], 1)

        # Triage notes + status change audit entry.
        fid1 = by_hits_desc[0]["id"]
        note_resp = client.post(f"/api/findings/{fid1}/notes", json={"text": "Checked in code review"})
        self.assertEqual(note_resp.status_code, 200)
        note_id = note_resp.get_json()["id"]
        self.assertEqual(client.patch(f"/api/findings/{fid1}",
                                      json={"status": "accepted", "note": "Internal only"}).status_code, 200)
        detail = client.get(f"/api/findings/{fid1}").get_json()
        self.assertEqual(detail["status"], "accepted")
        self.assertEqual(len(detail["notes"]), 2)
        self.assertEqual(client.delete(f"/api/findings/{fid1}/notes/{note_id}").status_code, 200)
        self.assertEqual(len(client.get(f"/api/findings/{fid1}").get_json()["notes"]), 1)

        # Bulk status update.
        all_ids = [item["id"] for item in by_hits_desc]
        bulk = client.post("/api/findings/bulk", json={"ids": all_ids, "status": "fixed", "note": "Patched"})
        self.assertEqual(bulk.status_code, 200)
        self.assertEqual(bulk.get_json()["updated"], 3)
        self.assertEqual(client.get("/api/findings?status=open").get_json(), [])

        # Explicit activity windows (1h, 24h, 7d, 30d) and /api/events?since=.
        act_30d = client.get("/api/activity?window=30d").get_json()
        self.assertEqual((act_30d["window"], act_30d["step"], len(act_30d["buckets"])), (30 * 86400, 86400, 30))
        self.assertEqual(len(client.get(f"/api/events?since={int(time.time()) - 60}").get_json()), 4)
        self.assertEqual(client.get(f"/api/events?since={int(time.time()) + 60}").get_json(), [])

        # Export SARIF, CSV (formula escaped), and JSON.
        sarif_resp = client.get("/api/export?format=sarif&status=")
        self.assertEqual(sarif_resp.status_code, 200)
        sarif_doc = json.loads(sarif_resp.data)
        self.assertEqual(sarif_doc["version"], "2.1.0")
        self.assertEqual(len(sarif_doc["runs"][0]["results"]), 3)

        csv_resp = client.get("/api/export?format=csv&status=")
        self.assertEqual(csv_resp.status_code, 200)
        csv_text = csv_resp.data.decode("utf-8")
        # Leading '=' in source_name must be escaped with leading apostrophe against formula injection.
        self.assertIn("'=cmd|", csv_text)

        json_resp = client.get("/api/export?format=json&status=")
        self.assertEqual(json_resp.status_code, 200)
        self.assertEqual(len(json.loads(json_resp.data)), 3)
        self.assertEqual(client.get("/api/export?format=xml").status_code, 400)

        # Delete service removes its findings, events, and notes cleanly.
        del_resp = client.delete("/api/services/app-a")
        self.assertEqual(del_resp.status_code, 200)
        self.assertEqual(del_resp.get_json()["findings_deleted"], 2)
        remaining = client.get("/api/findings?status=").get_json()
        self.assertEqual({f["service"] for f in remaining}, {"app-b"})

    def test_routes_ingest_map_and_agent_discovery(self):
        """POST /api/routes + GET /api/map merge discovered routes with findings, surface clean
        route-only apps in /api/summary, enforce auth tokens, and clean up on service deletion."""
        from iast_server import create_app
        from iast_agent import agent as iast_agent_mod
        from iast_agent import routes as agent_routes

        db_path = os.path.join(self.tmp, "routes_map.db")
        app = create_app(db_path, token="map-secret")
        client = app.test_client()

        # Auth check on POST /api/routes.
        unauth = client.post("/api/routes", json={"service": "shop-api", "routes": [{"method": "GET", "path": "/health"}]})
        self.assertEqual(unauth.status_code, 401)
        self.assertEqual(client.get("/api/map").status_code, 400)

        headers = {"Authorization": "Bearer map-secret"}
        # Ingest routes for a brand-new clean app (zero findings) and a vulnerable app.
        r1 = client.post(
            "/api/routes",
            headers=headers,
            json={
                "service": "clean-svc",
                "framework": "fastapi",
                "routes": [
                    {"method": "GET", "path": "/health", "handler": "health", "file": "main.py", "line": 12},
                    {"method": "GET", "path": "/items/{item_id}", "handler": "get_item", "file": "main.py", "line": 20},
                ],
            },
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["stored"], 2)

        # Route-only clean app must appear in /api/summary with 0 open findings.
        summary = client.get("/api/summary").get_json()
        clean_row = next((s for s in summary["services"] if s["service"] == "clean-svc"), None)
        self.assertIsNotNone(clean_row)
        self.assertEqual(clean_row["open"], 0)
        self.assertEqual(clean_row["framework"], "fastapi")

        # Ingest routes + findings for shop-api and verify merge in GET /api/map.
        client.post(
            "/api/routes",
            headers=headers,
            json={
                "service": "shop-api",
                "framework": "flask",
                "routes": [
                    {"method": "GET", "path": "/health", "handler": "health", "file": "shop.py", "line": 8},
                    {"method": "GET", "path": "/users", "handler": "list_users", "file": "shop.py", "line": 15},
                    {"method": "POST", "path": "/checkout", "handler": "checkout", "file": "shop.py", "line": 40},
                ],
            },
        )
        f_resp = client.post(
            "/api/findings",
            headers=headers,
            json=self._sample(
                service="shop-api",
                framework="flask",
                rule="sql-injection",
                kind="exploit",
                severity="critical",
                sink="sqlite3.Cursor.execute",
                source={"origin": "query", "name": "q", "value": "' OR 1=1--"},
                request={"method": "GET", "path": "/users"},
                location={"file": "shop.py", "line": 18, "function": "list_users"},
            ),
        )
        self.assertEqual(f_resp.status_code, 200)

        m = client.get("/api/map?service=shop-api").get_json()
        self.assertEqual(m["service"], "shop-api")
        self.assertEqual(m["framework"], "flask")
        self.assertEqual(m["stats"]["endpoints"], 3)
        self.assertEqual(m["stats"]["exploited"], 1)
        self.assertEqual(m["stats"]["vulnerable"], 1)
        self.assertEqual(m["stats"]["clean"], 2)
        self.assertEqual(m["stats"]["sinks"], 1)
        self.assertEqual(len(m["edges"]), 1)
        self.assertEqual(m["edges"][0]["sink"], "sqlite3.Cursor.execute")
        self.assertEqual(m["sinks"][0]["category"], "database")

        # Deleting a service deletes its routes too.
        client.delete("/api/services/clean-svc")
        self.assertEqual(client.get("/api/map?service=clean-svc").get_json()["stats"]["endpoints"], 0)

        # Agent Flask route extraction (mocking sender.send_routes + config).
        from flask import Flask
        sample = Flask("sample_route_app")

        @sample.route("/ping")
        def ping():
            return "pong"

        @sample.route("/orders/<int:oid>", methods=["GET", "POST"])
        def orders(oid):
            return str(oid)

        captured = []
        old_cfg = iast_agent_mod._config
        old_send = agent_routes.sender.send_routes
        try:
            iast_agent_mod._config = iast_agent_mod.Config(collector="http://127.0.0.1:8800", service="sample-svc")
            agent_routes.sender.send_routes = lambda svc, fw, rts: captured.append((svc, fw, rts))
            agent_routes.report_flask(sample)
            agent_routes.report_flask(sample)  # second call is deduplicated
        finally:
            iast_agent_mod._config = old_cfg
            agent_routes.sender.send_routes = old_send

        self.assertEqual(len(captured), 1)
        svc, fw, rts = captured[0]
        self.assertEqual((svc, fw), ("sample-svc", "flask"))
        pairs = {(r["method"], r["path"]) for r in rts}
        self.assertEqual(pairs, {("GET", "/ping"), ("GET", "/orders/<int:oid>"), ("POST", "/orders/<int:oid>")})

        # Legacy raw path-param URLs like /user/1 and /user/x' OR '1'='1 normalize to /user/{name}
        # while /user (query param) remains a distinct endpoint, and concrete URLs match discovered routes.
        for req_path, val in [("/user/1", "1"), ("/user/x' OR '1'='1", "x' OR '1'='1")]:
            self.assertEqual(
                client.post(
                    "/api/findings",
                    headers=headers,
                    json=self._sample(
                        service="norm-api", framework="starlette", rule="sql-injection",
                        kind="exploit", severity="critical", sink="sqlite3.Connection.execute",
                        source={"origin": "path", "name": "name", "value": val},
                        request={"method": "GET", "path": req_path},
                        location={"file": "api.py", "line": 30, "function": "user_by_path"},
                    ),
                ).status_code,
                200,
            )
        self.assertEqual(
            client.post(
                "/api/findings",
                headers=headers,
                json=self._sample(
                    service="norm-api", framework="starlette", rule="sql-injection",
                    kind="vulnerable", severity="high", sink="sqlite3.Connection.execute",
                    source={"origin": "query", "name": "name", "value": "alice"},
                    request={"method": "GET", "path": "/user"},
                    location={"file": "api.py", "line": 25, "function": "user"},
                ),
            ).status_code,
            200,
        )
        nm = client.get("/api/map?service=norm-api").get_json()
        ep_by_path = {e["path"]: e for e in nm["endpoints"]}
        self.assertEqual(set(ep_by_path.keys()), {"/user", "/user/{name}"})
        self.assertEqual(ep_by_path["/user/{name}"]["search_path"], "/user/")
        self.assertEqual(len(ep_by_path["/user/{name}"]["findings"]), 1)
        self.assertEqual(ep_by_path["/user/{name}"]["findings"][0]["sink"], "sqlite3.Connection.execute")
        # Concrete query-taint URL matching a discovered parameterized route merges into that template.
        client.post(
            "/api/routes",
            headers=headers,
            json={"service": "norm-api", "framework": "starlette",
                  "routes": [{"method": "GET", "path": "/items/{item_id}", "handler": "get_item"}]},
        )
        client.post(
            "/api/findings",
            headers=headers,
            json=self._sample(
                service="norm-api", framework="starlette", rule="sql-injection",
                kind="exploit", severity="critical", sink="sqlite3.Connection.execute",
                source={"origin": "query", "name": "q", "value": "' OR 1=1--"},
                request={"method": "GET", "path": "/items/42"},
                location={"file": "api.py", "line": 50, "function": "get_item"},
            ),
        )
        nm2 = client.get("/api/map?service=norm-api").get_json()
        self.assertIn("/items/{item_id}", {e["path"] for e in nm2["endpoints"]})
        self.assertNotIn("/items/42", {e["path"] for e in nm2["endpoints"]})

    def test_route_hits_mark_executed_endpoints(self):
        """POST /api/hits counts the requests each discovered route served (by template, by raw
        path, through Django's ANY routes and HEAD), drops paths no route matches, and /api/map
        tells the endpoints a request ran from the ones none has reached."""
        from iast_server import create_app

        client = create_app(os.path.join(self.tmp, "hits.db"), token="hits-secret").test_client()
        headers = {"Authorization": "Bearer hits-secret"}
        self.assertEqual(client.post("/api/hits", json={"service": "shop", "hits": []}).status_code, 401)
        self.assertEqual(client.post("/api/hits", headers=headers, json={"service": "shop"}).status_code, 400)
        no_service = {"service": "", "hits": [{"method": "GET", "path": "/", "count": 1}]}
        self.assertEqual(client.post("/api/hits", headers=headers, json=no_service).status_code, 400)

        client.post("/api/routes", headers=headers, json={"service": "shop", "framework": "flask", "routes": [
            {"method": "GET", "path": "/health"},
            {"method": "GET", "path": "/orders/<int:oid>"},
            {"method": "POST", "path": "/orders/<int:oid>"},
            {"method": "GET", "path": "/admin"},
            {"method": "GET", "path": "/report"},
        ]})
        client.post("/api/routes", headers=headers, json={"service": "dj", "framework": "django", "routes": [
            {"method": "ANY", "path": "/items/<int:pk>/"},
        ]})
        # A finding on /report: a request ran it even though no count arrived for it.
        client.post("/api/findings", headers=headers, json=self._sample(
            service="shop", framework="flask", rule="sql-injection", kind="vulnerable", severity="high",
            sink="sqlite3.Cursor.execute", source={"origin": "query", "name": "q", "value": "x"},
            request={"method": "GET", "path": "/report"},
            location={"file": "shop.py", "line": 9, "function": "report"},
        ))

        first = client.post("/api/hits", headers=headers, json={"service": "shop", "hits": [
            {"method": "GET", "path": "/health", "count": 3},  # the template itself
            {"method": "GET", "path": "/orders/42", "count": 2},  # a raw path
            {"method": "HEAD", "path": "/health", "count": 1},  # HEAD is served by GET
            {"method": "GET", "path": "/wp-login.php", "count": 9},  # no such route: dropped
            {"method": "GET", "path": "/orders/7", "count": "lots"},  # unreadable count: skipped
        ]})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.get_json()["first_runs"], 2)
        again = client.post("/api/hits", headers=headers,
                            json={"service": "shop", "hits": [{"method": "GET", "path": "/health", "count": 1}]})
        self.assertEqual(again.get_json()["first_runs"], 0)
        django = client.post("/api/hits", headers=headers,
                             json={"service": "dj", "hits": [{"method": "POST", "path": "/items/<int:pk>/", "count": 1}]})
        self.assertEqual(django.get_json()["first_runs"], 1)

        m = client.get("/api/map?service=shop").get_json()
        by_key = {(e["method"], e["path"]): e for e in m["endpoints"]}
        self.assertEqual(by_key[("GET", "/health")]["hits"], 5)
        self.assertTrue(by_key[("GET", "/health")]["last_hit"])
        self.assertEqual(by_key[("GET", "/orders/<int:oid>")]["hits"], 2)
        self.assertTrue(by_key[("GET", "/orders/<int:oid>")]["executed"])
        self.assertFalse(by_key[("POST", "/orders/<int:oid>")]["executed"])
        self.assertFalse(by_key[("GET", "/admin")]["executed"])
        self.assertEqual(by_key[("GET", "/report")]["hits"], 0)
        self.assertTrue(by_key[("GET", "/report")]["executed"])
        self.assertNotIn(("GET", "/wp-login.php"), by_key)
        self.assertEqual((m["stats"]["executed"], m["stats"]["not_executed"]), (3, 2))

        # Reporting the routes again (the app restarted) keeps the counts.
        client.post("/api/routes", headers=headers,
                    json={"service": "shop", "framework": "flask", "routes": [{"method": "GET", "path": "/health"}]})
        m2 = client.get("/api/map?service=shop").get_json()
        self.assertEqual({(e["method"], e["path"]): e["hits"] for e in m2["endpoints"]}[("GET", "/health")], 5)

    def test_old_database_gets_route_counts(self):
        """A collector database from before route counts gains the columns and keeps its routes."""
        from iast_server.store import Store

        path = os.path.join(self.tmp, "v4.db")
        conn = sqlite3.connect(path)
        conn.executescript("""
            CREATE TABLE routes (
                id INTEGER PRIMARY KEY, service TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL,
                handler TEXT, file TEXT, line INTEGER NOT NULL DEFAULT 0, framework TEXT,
                last_seen TEXT NOT NULL, UNIQUE(service, method, path)
            );
            INSERT INTO routes (service, method, path, last_seen) VALUES ('old', 'GET', '/ping', '2026-01-01T00:00:00Z');
            PRAGMA user_version = 4;
        """)
        conn.commit()
        conn.close()

        store = Store(path)
        self.assertEqual(store.ingest_hits("old", [{"method": "GET", "path": "/ping", "count": 2}]), 1)
        endpoint = store.app_map("old")["endpoints"][0]
        self.assertEqual((endpoint["path"], endpoint["hits"], endpoint["executed"]), ("/ping", 2, True))

    def test_sinks_are_grouped_by_what_they_are(self):
        """The map groups sinks by kind. The rule decides; a name can mislead (urlopen is no file)."""
        from iast_server.store import _sink_category

        self.assertEqual(_sink_category("urllib.request.urlopen", "ssrf"), "network")
        self.assertEqual(_sink_category("builtins.open", "path-traversal"), "filesystem")
        self.assertEqual(_sink_category("re", "regex-injection"), "regex")
        self.assertEqual(_sink_category("hashlib.md5", "weak-hash"), "crypto")
        self.assertEqual(_sink_category("urllib.request.urlopen", "some-new-rule"), "network")
        self.assertEqual(_sink_category("something.else", "some-new-rule"), "other")


if __name__ == "__main__":
    unittest.main()
