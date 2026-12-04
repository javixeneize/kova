"""Tests for real-time webhooks: SSRF defense, formatters, HMAC signing, cooldown, CRUD, and live delivery."""

import hashlib
import hmac
import http.server
import json
import os
import shutil
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

try:
    import flask  # noqa: F401

    HAS_FLASK = True
except Exception:
    HAS_FLASK = False

from iast_server import webhooks as wh

AUTH = {"Authorization": "Bearer hook-secret"}


def _finding(**overrides):
    base = {
        "rule": "sql-injection",
        "cwe": "CWE-89",
        "kind": "exploit",
        "severity": "critical",
        "confidence": "high",
        "message": "Request input changed the structure of an SQL query",
        "sink": "sqlite3.Cursor.execute",
        "sink_value": "SELECT * FROM users WHERE name = '' OR '1'='1'",
        "source": {"origin": "query", "name": "name", "value": "' OR '1'='1"},
        "request": {"method": "GET", "path": "/user", "framework": "flask"},
        "location": {"file": "/srv/app/main.py", "relative": "main.py", "line": 20, "function": "user"},
        "stack": ["main.py:20 in user"],
        "service": "shop-api",
        "environment": "production",
        "release": "v2.5.0",
        "language": "python",
        "blocked": False,
    }
    base.update(overrides)
    return base


class _Receiver:
    """In-process local HTTP receiver capturing webhook requests for deterministic assertions."""

    def __init__(self, statuses=None, redirect_to=None):
        self.received = []
        self._statuses = list(statuses) if statuses is not None else []
        self._redirect_to = redirect_to
        self._lock = threading.Lock()
        self._event = threading.Event()
        parent = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                headers = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.received.append({"path": self.path, "headers": headers, "body": body})
                    code = parent._statuses.pop(0) if parent._statuses else 200
                    parent._event.set()
                if parent._redirect_to:
                    self.send_response(302)
                    self.send_header("Location", parent._redirect_to)
                    self.end_headers()
                    return
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, fmt, *args):
                pass

        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}/hook"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class WebhookUnitTests(unittest.TestCase):
    """Stdlib-only tests for URL validation, SSRF defense, masking, HMAC signing, and provider formatting."""

    def test_detect_provider_and_mask_tokens(self):
        slack_url = "/".join(("https://hooks.slack.com/services", "T-EXAMPLE", "B-EXAMPLE", "FakeTokenValue123456UvWx"))
        discord_url = "/".join(("https://discord.com/api/webhooks", "123456789012345678", "FakeDiscordToken98763210"))
        teams_url = "https://org.webhook.office.com/webhookb2/aaaaaaaa-bbbb-cccc/IncomingWebhook/1234567890abcdef1234/xyz?sig=supersecret"
        generic_url = "https://ops.example.com/webhooks/kova?token=secret123"

        self.assertEqual(wh.detect_webhook_kind(slack_url), "slack")
        self.assertEqual(wh.detect_webhook_kind(discord_url), "discord")
        self.assertEqual(wh.detect_webhook_kind(teams_url), "teams")
        self.assertEqual(wh.detect_webhook_kind(generic_url), "generic")

        masked_slack = wh.mask_webhook_url(slack_url)
        self.assertNotIn("FakeTokenValue", masked_slack)
        self.assertTrue(masked_slack.endswith("UvWx"))

        masked_discord = wh.mask_webhook_url(discord_url)
        self.assertNotIn("FakeDiscordToken", masked_discord)
        self.assertTrue(masked_discord.endswith("3210"))

        masked_teams = wh.mask_webhook_url(teams_url)
        self.assertNotIn("supersecret", masked_teams)
        self.assertIn("?•••", masked_teams)

        masked_generic = wh.mask_webhook_url(generic_url)
        self.assertNotIn("secret123", masked_generic)
        self.assertIn("?•••", masked_generic)

    def test_ssrf_blocks_private_loopback_metadata_and_bad_schemes(self):
        disallowed = [
            "http://127.0.0.1:8080/hook",
            "http://localhost:8080/hook",
            "http://sub.localhost/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://10.0.0.5/hook",
            "http://172.16.0.10/hook",
            "http://192.168.1.25/hook",
            "http://100.64.0.1/hook",
            "http://[::1]:8080/hook",
            "http://[::ffff:127.0.0.1]:8080/hook",
            "http://[fe80::1]/hook",
            "http://[fc00::1]/hook",
            "file:///etc/passwd",
            "ftp://example.com/hook",
            "http://user:pass@example.com/hook",
            "https://example.com/hook\r\nX-Injected: 1",
        ]
        for bad in disallowed:
            with self.subTest(url=bad):
                with self.assertRaises(wh.WebhookValidationError):
                    wh.validate_webhook_url(bad, allow_private=False)

        # Public URL passes syntax validation.
        self.assertEqual(
            wh.validate_webhook_url("https://hooks.slack.com/services/T1/B1/secret", allow_private=False),
            "https://hooks.slack.com/services/T1/B1/secret",
        )
        # Private URL is allowed only when explicitly opted in.
        self.assertEqual(
            wh.validate_webhook_url("http://127.0.0.1:9999/hook", allow_private=True),
            "http://127.0.0.1:9999/hook",
        )

    def test_ssrf_blocks_dns_rebinding_at_delivery_time(self):
        fake_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with mock.patch("socket.getaddrinfo", return_value=fake_addr):
            res = wh.deliver_http(
                "https://attacker-rebind.example/hook",
                b"{}",
                event="attack.exploited",
                delivery_id="d1",
                allow_private=False,
            )
        self.assertFalse(res["ok"])
        self.assertIsNone(res["status_code"])
        self.assertIn("private or loopback", res["error"])

    def test_formatters_sanitize_untrusted_payloads_and_match_schema(self):
        hostile = {
            "finding_id": 7,
            "outcome": "new",
            "reopened": False,
            "status": "open",
            "service": "shop-api",
            "environment": "production",
            "release": "v2.5.0",
            "language": "python",
            "framework": "flask",
            "rule": "sql-injection",
            "cwe": "CWE-89",
            "severity": "critical",
            "kind": "exploit",
            "blocked": False,
            "occurrences": 3,
            "method": "GET",
            "path": "/search?q=<!channel><http://evil.test|click>",
            "source_origin": "query",
            "source_name": "q",
            "sink": "sqlite3.Cursor.execute",
            "sink_value": "SELECT * FROM t WHERE x='@everyone ```breakout``` <!here>'",
            "file": "app.py",
            "line": 42,
            "function": "search",
            "message": "Exploit <!channel> [click](https://evil.test) @everyone",
        }
        pub = "https://kova.example.internal/"

        # Generic JSON payload + HMAC signature
        gen = wh.format_payload("generic", "attack.exploited", hostile, public_url=pub, delivery_id="del-1", sent_at="2026-12-04T10:00:00Z")
        self.assertEqual(gen["version"], "1")
        self.assertEqual(gen["event"], "attack.exploited")
        self.assertEqual(gen["dashboard_url"], "https://kova.example.internal/?service=shop-api&finding=7")
        self.assertEqual(gen["finding"]["environment"], "production")
        self.assertEqual(gen["finding"]["release"], "v2.5.0")
        body = json.dumps(gen, separators=(",", ":")).encode("utf-8")
        sig = wh.sign_payload("my-secret", body)
        expected = "sha256=" + hmac.new(b"my-secret", body, hashlib.sha256).hexdigest()
        self.assertEqual(sig, expected)

        # Validate schema file loads cleanly and has matching required keys
        schema_path = os.path.join(os.path.dirname(__file__), "..", "spec", "protocol", "webhook.schema.json")
        with open(schema_path, encoding="utf-8") as fh:
            schema = json.load(fh)
        for req in schema["required"]:
            self.assertIn(req, gen)

        # Slack escapes <!channel>, <!here>, <http://...>
        slack_payload = wh.format_payload("slack", "attack.exploited", hostile, public_url=pub, sent_at="2026-12-04T10:00:00Z")
        slack_dump = json.dumps(slack_payload)
        self.assertNotIn("<!channel>", slack_dump)
        self.assertNotIn("<!here>", slack_dump)
        self.assertNotIn("<http://evil.test|click>", slack_dump)
        self.assertIn("&lt;!channel&gt;", slack_dump)
        self.assertIn("Open in Kova", slack_dump)

        # Discord blocks all mentions and neutralizes code-block breakouts
        discord_payload = wh.format_payload("discord", "attack.exploited", hostile, public_url=pub, sent_at="2026-12-04T10:00:00Z")
        self.assertEqual(discord_payload["allowed_mentions"], {"parse": []})
        embed = discord_payload["embeds"][0]
        self.assertEqual(embed["url"], "https://kova.example.internal/?service=shop-api&finding=7")
        obs_field = [f for f in embed["fields"] if f["name"] == "Observed value"][0]["value"]
        self.assertNotIn("```breakout```", obs_field)

        # Teams Adaptive Card escapes markdown links and includes Action.OpenUrl
        teams_payload = wh.format_payload("teams", "attack.exploited", hostile, public_url=pub, sent_at="2026-12-04T10:00:00Z")
        card = teams_payload["attachments"][0]["content"]
        self.assertEqual(card["type"], "AdaptiveCard")
        self.assertEqual(card["version"], "1.4")
        self.assertEqual(card["actions"][0]["url"], "https://kova.example.internal/?service=shop-api&finding=7")
        self.assertNotIn("[click](https://evil.test)", json.dumps(card))


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class WebhookCollectorIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kova_webhooks_")
        self.db_path = os.path.join(self.tmp, "iast.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_v10_database_migrates_to_v11_cleanly(self):
        from iast_server import store
        from iast_server.app import create_app

        v10_path = os.path.join(self.tmp, "v10.db")
        conn = sqlite3.connect(v10_path)
        v10_schema = store._SCHEMA.split("CREATE TABLE IF NOT EXISTS webhooks")[0]
        conn.executescript(v10_schema)
        conn.execute(
            "INSERT INTO findings (fingerprint, service, rule, kind, severity, first_seen, last_seen, language, environment) "
            "VALUES ('fp10', 'legacy-v10', 'sql-injection', 'vulnerable', 'high', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'python', 'prod')"
        )
        conn.execute("PRAGMA user_version = 10")
        conn.commit()
        conn.close()

        app = create_app(v10_path, token="hook-secret")
        self.addCleanup(app.extensions["iast_webhooks"].stop)
        client = app.test_client()

        check = sqlite3.connect(v10_path)
        self.addCleanup(check.close)
        self.assertGreaterEqual(check.execute("PRAGMA user_version").fetchone()[0], 11)
        tables = {r[0] for r in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue({"webhooks", "webhook_deliveries"}.issubset(tables))

        [legacy] = client.get("/api/findings?status=").get_json()
        self.assertEqual(legacy["service"], "legacy-v10")
        res = client.get("/api/webhooks")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.get_json()["webhooks"], [])

    def test_crud_redaction_and_validation(self):
        from iast_server.app import create_app

        app = create_app(self.db_path, token="hook-secret", allow_private_webhooks=False)
        self.addCleanup(app.extensions["iast_webhooks"].stop)
        client = app.test_client()

        # Private/loopback target rejected by default
        bad = client.post("/api/webhooks", json={"url": "http://127.0.0.1:9999/hook"})
        self.assertEqual(bad.status_code, 400)
        self.assertIn("private", bad.get_json()["error"])

        # Create public Slack webhook with secret
        fake_slack = "/".join(("https://hooks.slack.com/services", "T-EXAMPLE", "B-EXAMPLE", "FakeSlackHookToken9999"))
        create = client.post("/api/webhooks", json={
            "name": "SecOps Slack",
            "url": fake_slack,
            "secret": "whsec_topsecret",
            "min_severity": "high",
            "events": ["finding.new", "attack.exploited"],
            "services": ["shop-api"],
            "environments": ["Production"],
            "cooldown_seconds": 120,
        })
        self.assertEqual(create.status_code, 201)
        hook = create.get_json()
        self.assertEqual(hook["kind"], "slack")  # auto-detected
        self.assertTrue(hook["has_secret"])
        self.assertNotIn("secret", hook)
        self.assertNotIn("url", hook)
        self.assertNotIn("FakeSlackHookToken", hook["url_masked"])
        self.assertEqual(hook["environments"], ["production"])

        hid = hook["id"]

        # PUT without url or secret preserves both!
        upd = client.put(f"/api/webhooks/{hid}", json={"cooldown_seconds": 60, "enabled": False})
        self.assertEqual(upd.status_code, 200)
        body = upd.get_json()
        self.assertEqual(body["cooldown_seconds"], 60)
        self.assertFalse(body["enabled"])
        self.assertTrue(body["has_secret"])
        raw = app.extensions["iast_store"].get_webhook(hid, include_secrets=True)
        self.assertEqual(raw["secret"], "whsec_topsecret")
        self.assertIn("FakeSlackHookToken9999", raw["url"])

        # PUT with secret="" explicitly clears secret
        cleared = client.put(f"/api/webhooks/{hid}", json={"secret": ""})
        self.assertEqual(cleared.status_code, 200)
        self.assertFalse(cleared.get_json()["has_secret"])

        # Non-JSON POST to /test rejected (CSRF protection)
        csrf_try = client.post(f"/api/webhooks/{hid}/test", data="x=1", content_type="application/x-www-form-urlencoded")
        self.assertEqual(csrf_try.status_code, 400)

        # Delete
        deleted = client.delete(f"/api/webhooks/{hid}")
        self.assertEqual(deleted.status_code, 200)
        self.assertEqual(client.get(f"/api/webhooks/{hid}").status_code, 404)

    def test_live_async_delivery_hmac_filtering_coalescing_and_cooldown(self):
        from iast_server.app import create_app

        recv = _Receiver()
        self.addCleanup(recv.close)

        app = create_app(
            self.db_path,
            token="hook-secret",
            public_url="https://kova.example.com",
            allow_private_webhooks=True,
        )
        dispatcher = app.extensions["iast_webhooks"]
        dispatcher._retry_backoff = 0.05
        self.addCleanup(dispatcher.stop)
        client = app.test_client()

        create = client.post("/api/webhooks", json={
            "name": "Generic SIEM",
            "kind": "generic",
            "url": recv.url,
            "secret": "siem-secret-123",
            "events": ["finding.new", "attack.exploited"],
            "min_severity": "high",
            "services": ["shop-api"],
            "environments": ["production"],
            "cooldown_seconds": 60,
        })
        self.assertEqual(create.status_code, 201)
        hid = create.get_json()["id"]

        # 1) Non-matching service, env, severity, and blocked attack (attack.blocked unchecked) -> 0 alerts
        ignored = [
            _finding(service="other-app"),
            _finding(environment="staging", location={"file": "/srv/app/main.py", "relative": "main.py", "line": 80, "function": "staging_only"}),
            _finding(rule="weak-hash", severity="medium", kind="vulnerable"),
            _finding(blocked=True, kind="exploit", location={"file": "/srv/app/main.py", "relative": "main.py", "line": 90, "function": "blocked_ep"}),
        ]
        resp = client.post("/api/findings", headers=AUTH, json=ignored)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(dispatcher.flush(timeout=3.0))
        self.assertEqual(len(recv.received), 0)

        # Subscribing to attack.blocked delivers blocked exploits cleanly.
        blocked_hook = client.post("/api/webhooks", json={
            "name": "Blocked watcher",
            "kind": "generic",
            "url": recv.url,
            "events": ["attack.blocked"],
            "min_severity": "high",
            "cooldown_seconds": 0,
        }).get_json()
        client.post("/api/findings", headers=AUTH, json=_finding(
            blocked=True, kind="exploit",
            location={"file": "/srv/app/main.py", "relative": "main.py", "line": 90, "function": "blocked_ep"},
        ))
        self.assertTrue(dispatcher.flush(timeout=3.0))
        self.assertEqual(len(recv.received), 1)
        self.assertEqual(recv.received[0]["headers"]["x-kova-event"], "attack.blocked")
        client.delete(f"/api/webhooks/{blocked_hook['id']}")
        recv.received.clear()

        # 2) First-ever unblocked SQLi exploit in shop-api/production:
        # Subscribed to BOTH finding.new and attack.exploited -> MUST coalesce into ONE attack.exploited with is_new=True!
        resp = client.post("/api/findings", headers=AUTH, json=_finding(blocked=False))
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(dispatcher.flush(timeout=3.0))
        self.assertEqual(len(recv.received), 1)

        req = recv.received[0]
        self.assertEqual(req["headers"]["x-kova-event"], "attack.exploited")
        expected_sig = "sha256=" + hmac.new(b"siem-secret-123", req["body"], hashlib.sha256).hexdigest()
        self.assertEqual(req["headers"]["x-kova-signature-256"], expected_sig)
        payload = json.loads(req["body"].decode("utf-8"))
        self.assertTrue(payload["is_new"])
        self.assertEqual(payload["finding"]["service"], "shop-api")
        self.assertIn("https://kova.example.com/?service=shop-api&finding=", payload["dashboard_url"])

        # 3) Burst duplicate within 60s cooldown -> suppressed!
        for _ in range(5):
            client.post("/api/findings", headers=AUTH, json=_finding(blocked=False))
        self.assertTrue(dispatcher.flush(timeout=3.0))
        self.assertEqual(len(recv.received), 1)

        # 4) Different finding (command-injection) fires immediately despite cooldown on SQLi!
        client.post("/api/findings", headers=AUTH, json=_finding(
            rule="command-injection", cwe="CWE-78", kind="vulnerable", sink="os.system",
        ))
        self.assertTrue(dispatcher.flush(timeout=3.0))
        self.assertEqual(len(recv.received), 2)
        self.assertEqual(recv.received[1]["headers"]["x-kova-event"], "finding.new")

        # 5) Reopening a fixed finding triggers finding.new with reopened=True
        findings = client.get("/api/findings?status=open").get_json()
        cmdi = [f for f in findings if f["rule"] == "command-injection"][0]
        client.patch(f"/api/findings/{cmdi['id']}", json={"status": "fixed"})
        dispatcher.clear_cooldowns()
        client.post("/api/findings", headers=AUTH, json=_finding(
            rule="command-injection", cwe="CWE-78", kind="vulnerable", sink="os.system",
        ))
        self.assertTrue(dispatcher.flush(timeout=3.0))
        self.assertEqual(len(recv.received), 3)
        reopened_payload = json.loads(recv.received[2]["body"].decode("utf-8"))
        self.assertEqual(reopened_payload["event"], "finding.new")
        self.assertTrue(reopened_payload["reopened"])

        # 6) False positive finding never triggers alerts
        client.patch(f"/api/findings/{cmdi['id']}", json={"status": "false_positive"})
        dispatcher.clear_cooldowns()
        client.post("/api/findings", headers=AUTH, json=_finding(
            rule="command-injection", cwe="CWE-78", kind="vulnerable", sink="os.system",
        ))
        self.assertTrue(dispatcher.flush(timeout=3.0))
        self.assertEqual(len(recv.received), 3)

        # 7) Delivery log recorded on webhook + /test works synchronously
        test_resp = client.post(f"/api/webhooks/{hid}/test", json={})
        self.assertEqual(test_resp.status_code, 200)
        test_data = test_resp.get_json()
        self.assertTrue(test_data["ok"])
        self.assertEqual(test_data["status_code"], 200)
        self.assertEqual(len(recv.received), 4)
        self.assertEqual(recv.received[3]["headers"]["x-kova-event"], "webhook.test")

        deliveries = client.get(f"/api/webhooks/{hid}/deliveries").get_json()["deliveries"]
        self.assertEqual(len(deliveries), 4)
        self.assertEqual(deliveries[0]["event"], "webhook.test")
        self.assertTrue(deliveries[0]["ok"])

    def test_retry_on_5xx_no_retry_on_4xx_and_block_redirects(self):
        from iast_server.app import create_app

        # 500 then 200 -> retried once and succeeds
        flaky = _Receiver(statuses=[500, 200])
        self.addCleanup(flaky.close)
        # 400 -> not retried
        client_err = _Receiver(statuses=[400, 200])
        self.addCleanup(client_err.close)
        # 302 redirect -> blocked for security
        redir_target = _Receiver()
        self.addCleanup(redir_target.close)
        redir = _Receiver(redirect_to=redir_target.url)
        self.addCleanup(redir.close)

        app = create_app(self.db_path, token="hook-secret", allow_private_webhooks=True)
        dispatcher = app.extensions["iast_webhooks"]
        dispatcher._retry_backoff = 0.02
        self.addCleanup(dispatcher.stop)
        client = app.test_client()

        h1 = client.post("/api/webhooks", json={"name": "Flaky", "url": flaky.url, "cooldown_seconds": 0}).get_json()["id"]
        h2 = client.post("/api/webhooks", json={"name": "BadReq", "url": client_err.url, "cooldown_seconds": 0}).get_json()["id"]
        h3 = client.post("/api/webhooks", json={"name": "Redir", "url": redir.url, "cooldown_seconds": 0}).get_json()["id"]

        client.post("/api/findings", headers=AUTH, json=_finding(blocked=False))
        self.assertTrue(dispatcher.flush(timeout=3.0))

        self.assertEqual(len(flaky.received), 2)
        self.assertEqual(client.get(f"/api/webhooks/{h1}").get_json()["last_status"], 200)

        self.assertEqual(len(client_err.received), 1)
        self.assertEqual(client.get(f"/api/webhooks/{h2}").get_json()["last_status"], 400)

        self.assertEqual(len(redir.received), 1)
        self.assertEqual(len(redir_target.received), 0)  # redirect was NOT followed!
        redir_detail = client.get(f"/api/webhooks/{h3}").get_json()
        self.assertEqual(redir_detail["last_status"], 302)
        self.assertIn("redirect blocked", redir_detail["last_error"])

    def test_env_webhook_seeding_is_idempotent(self):
        from iast_server.app import create_app

        recv = _Receiver()
        self.addCleanup(recv.close)

        seed = {
            "url": recv.url,
            "kind": "generic",
            "secret": "env-secret",
            "min_severity": "critical",
            "events": ["attack.exploited", "attack.blocked"],
        }
        app1 = create_app(self.db_path, allow_private_webhooks=True, env_webhook=seed)
        app1.extensions["iast_webhooks"].stop()

        # Second startup updates in place instead of creating a duplicate row.
        seed2 = {**seed, "min_severity": "high"}
        app2 = create_app(self.db_path, allow_private_webhooks=True, env_webhook=seed2)
        self.addCleanup(app2.extensions["iast_webhooks"].stop)

        hooks = app2.test_client().get("/api/webhooks").get_json()["webhooks"]
        self.assertEqual(len(hooks), 1)
        self.assertTrue(hooks[0]["from_env"])
        self.assertTrue(hooks[0]["has_secret"])
        self.assertEqual(hooks[0]["min_severity"], "high")
        self.assertEqual(hooks[0]["events"], ["attack.exploited", "attack.blocked"])

    def test_delivery_log_prunes_at_50_and_cli_rejects_private_without_flag(self):
        from iast_server import __main__ as cli_main
        from iast_server.store import Store

        store = Store(self.db_path)
        hook = store.create_webhook({"url": "https://ops.example.com/hook", "name": "Prune test"})
        for idx in range(60):
            store.record_webhook_delivery(hook["id"], "attack.exploited", idx + 1, "app", 200, True, None, 12)
        logs = store.list_webhook_deliveries(hook["id"], limit=100)
        self.assertEqual(len(logs), 50)
        self.assertEqual(logs[0]["finding_id"], 60)

        # CLI fails fast with exit code 2 if --webhook-url targets loopback without --allow-private-webhooks
        rc = cli_main.main(["--db", self.db_path, "--webhook-url", "http://127.0.0.1:9999/hook"])
        self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
