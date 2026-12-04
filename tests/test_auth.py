"""Tests for optional built-in dashboard authentication, CSRF protection, rate limiting, and session revocation."""

import os
import shutil
import sqlite3
import tempfile
import time
import unittest

try:
    import flask  # noqa: F401

    HAS_FLASK = True
except Exception:
    HAS_FLASK = False

from iast_server import auth as auth_mod

AGENT_AUTH = {"Authorization": "Bearer agent-tok"}


def _finding(**overrides):
    base = {
        "rule": "sql-injection",
        "cwe": "CWE-89",
        "kind": "exploit",
        "severity": "critical",
        "confidence": "high",
        "message": "SQLi",
        "sink": "sqlite3.Cursor.execute",
        "sink_value": "SELECT * FROM u WHERE x='1'",
        "source": {"origin": "query", "name": "x", "value": "' OR 1=1--"},
        "request": {"method": "GET", "path": "/u", "framework": "flask"},
        "location": {"file": "/app/main.py", "relative": "main.py", "line": 10, "function": "u"},
        "stack": ["main.py:10 in u"],
        "service": "billing",
        "blocked": False,
    }
    base.update(overrides)
    return base


class AuthUnitTests(unittest.TestCase):
    """Stdlib-only unit tests for password hashing, constant-time verification, and rate limiting."""

    def test_pbkdf2_hash_and_verify(self):
        hashed = auth_mod.hash_password("s3cr3t-pass!", iterations=100_000)
        self.assertTrue(hashed.startswith("pbkdf2:sha256:100000$"))
        self.assertTrue(auth_mod.verify_password(hashed, "s3cr3t-pass!"))
        self.assertFalse(auth_mod.verify_password(hashed, "wrong-pass"))
        # Plaintext mode still works and rejects malformed hashes
        self.assertTrue(auth_mod.verify_password("plain-secret", "plain-secret"))
        self.assertFalse(auth_mod.verify_password("pbkdf2:sha256:10$salt$abcd", "anything"))

    def test_rate_limiter_sliding_window(self):
        rl = auth_mod.LoginRateLimiter(max_attempts=3, window_seconds=60)
        self.assertIsNone(rl.retry_after("1.2.3.4", now=100.0))
        self.assertIsNone(rl.record_failure("1.2.3.4", now=100.0))
        self.assertIsNone(rl.record_failure("1.2.3.4", now=105.0))
        wait = rl.record_failure("1.2.3.4", now=110.0)
        self.assertIsNotNone(wait)
        self.assertGreaterEqual(wait, 50)
        self.assertIsNone(rl.retry_after("9.9.9.9", now=110.0))
        # Window expires cleanly
        self.assertIsNone(rl.retry_after("1.2.3.4", now=161.0))


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class DashboardAuthIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kova_auth_")
        self.db_path = os.path.join(self.tmp, "iast.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_auth_disabled_by_default_preserves_open_access(self):
        from iast_server.app import create_app

        app = create_app(self.db_path, token="agent-tok")
        self.addCleanup(app.extensions["iast_webhooks"].stop)
        client = app.test_client()

        status = client.get("/api/auth/status")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.get_json(), {
            "auth_enabled": False,
            "authenticated": True,
            "username": None,
            "csrf_token": None,
        })
        self.assertEqual(client.get("/api/summary").status_code, 200)
        self.assertEqual(client.put("/api/policy/billing", json={"mode": "block"}).status_code, 200)

    def test_login_cookie_csrf_agent_separation_and_revocation(self):
        from iast_server.app import create_app

        hashed_pw = auth_mod.hash_password("CorrectHorse42!", iterations=100_000)
        app = create_app(self.db_path, token="agent-tok", auth_user="secops", auth_password=hashed_pw)
        self.addCleanup(app.extensions["iast_webhooks"].stop)
        client = app.test_client()

        # 1) Unauthenticated dashboard reads/writes are blocked with 401
        st = client.get("/api/auth/status").get_json()
        self.assertTrue(st["auth_enabled"])
        self.assertFalse(st["authenticated"])

        for route in ("/api/summary", "/api/findings", "/api/policies", "/api/webhooks", "/api/export?format=json"):
            r = client.get(route)
            self.assertEqual(r.status_code, 401, route)
            self.assertTrue(r.get_json()["auth_required"])
        self.assertEqual(client.put("/api/policy/billing", json={"mode": "block"}).status_code, 401)

        # 2) Agent telemetry & policy endpoints remain accessible via Bearer token ONLY (no login cookie)
        self.assertEqual(client.post("/api/findings", headers=AGENT_AUTH, json=_finding()).status_code, 200)
        self.assertEqual(client.post("/api/routes", headers=AGENT_AUTH, json={
            "service": "billing", "framework": "flask", "routes": [{"method": "GET", "path": "/u"}],
        }).status_code, 200)
        self.assertEqual(client.post("/api/hits", headers=AGENT_AUTH, json={
            "service": "billing", "hits": [{"method": "GET", "path": "/u", "count": 1}],
        }).status_code, 200)
        self.assertEqual(client.get("/api/policy?service=billing", headers=AGENT_AUTH).status_code, 200)
        # Missing Bearer token on agent endpoint still returns 401
        self.assertEqual(client.post("/api/findings", json=_finding()).status_code, 401)

        # 3) Wrong credentials rejected
        bad = client.post("/api/auth/login", json={"username": "secops", "password": "wrong"})
        self.assertEqual(bad.status_code, 401)

        # 4) Valid login over HTTPS sets HttpOnly + SameSite=Lax + Secure cookie & returns CSRF token
        ok = client.post(
            "/api/auth/login",
            json={"username": "secops", "password": "CorrectHorse42!"},
            headers={"X-Forwarded-Proto": "https"},
        )
        self.assertEqual(ok.status_code, 200)
        body = ok.get_json()
        self.assertTrue(body["authenticated"])
        self.assertEqual(body["username"], "secops")
        csrf = body["csrf_token"]
        self.assertTrue(csrf and len(csrf) >= 20)

        set_cookie = ok.headers.get("Set-Cookie", "")
        self.assertIn(f"{auth_mod.COOKIE_NAME}=", set_cookie)
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)
        self.assertIn("Secure", set_cookie)

        # Raw cookie value must NEVER be persisted in SQLite — only its SHA-256 hash.
        raw_cookie = set_cookie.split(f"{auth_mod.COOKIE_NAME}=", 1)[1].split(";", 1)[0]
        conn = sqlite3.connect(self.db_path)
        self.addCleanup(conn.close)
        hashes = [r[0] for r in conn.execute("SELECT token_hash FROM sessions").fetchall()]
        self.assertEqual(len(hashes), 1)
        self.assertNotEqual(hashes[0], raw_cookie)
        self.assertEqual(hashes[0], auth_mod.hash_session_token(raw_cookie))

        # 5) Authenticated GETs succeed
        summary = client.get("/api/summary")
        self.assertEqual(summary.status_code, 200)
        self.assertEqual(summary.get_json()["services"][0]["service"], "billing")

        # 6) State-changing dashboard APIs require valid X-Kova-CSRF header
        no_csrf = client.put("/api/policy/billing", json={"mode": "block"})
        self.assertEqual(no_csrf.status_code, 403)
        bad_csrf = client.put("/api/policy/billing", json={"mode": "block"}, headers={auth_mod.CSRF_HEADER: "wrong"})
        self.assertEqual(bad_csrf.status_code, 403)
        good_csrf = client.put("/api/policy/billing", json={"mode": "block"}, headers={auth_mod.CSRF_HEADER: csrf})
        self.assertEqual(good_csrf.status_code, 200)

        # 7) Logout revokes session server-side; replaying old cookie fails with 401
        out = client.post("/api/auth/logout", json={}, headers={auth_mod.CSRF_HEADER: csrf})
        self.assertEqual(out.status_code, 200)
        self.assertEqual(client.get("/api/summary").status_code, 401)
        replay = client.get("/api/summary", headers={"Cookie": f"{auth_mod.COOKIE_NAME}={raw_cookie}"})
        self.assertEqual(replay.status_code, 401)

    def test_password_rotation_invalidates_existing_sessions(self):
        from iast_server.app import create_app

        app1 = create_app(self.db_path, auth_password="old-password")
        self.addCleanup(app1.extensions["iast_webhooks"].stop)
        c1 = app1.test_client()
        login_res = c1.post("/api/auth/login", json={"username": "admin", "password": "old-password"})
        self.assertEqual(login_res.status_code, 200)
        cookie_val = login_res.headers["Set-Cookie"].split(f"{auth_mod.COOKIE_NAME}=", 1)[1].split(";", 1)[0]

        # Restart collector with rotated password -> old session cookie is immediately rejected!
        app2 = create_app(self.db_path, auth_password="new-password")
        self.addCleanup(app2.extensions["iast_webhooks"].stop)
        c2 = app2.test_client()
        res = c2.get("/api/summary", headers={"Cookie": f"{auth_mod.COOKIE_NAME}={cookie_val}"})
        self.assertEqual(res.status_code, 401)

    def test_brute_force_rate_limiting_returns_429(self):
        from iast_server.app import create_app

        app = create_app(self.db_path, auth_password="real-password")
        app.extensions["iast_auth"].rate_limiter = auth_mod.LoginRateLimiter(max_attempts=3, window_seconds=120)
        self.addCleanup(app.extensions["iast_webhooks"].stop)
        client = app.test_client()

        for _ in range(2):
            r = client.post("/api/auth/login", json={"username": "admin", "password": "bad"}, environ_base={"REMOTE_ADDR": "10.1.2.3"})
            self.assertEqual(r.status_code, 401)
        # 3rd failure hits threshold -> 429 with Retry-After
        locked = client.post("/api/auth/login", json={"username": "admin", "password": "bad"}, environ_base={"REMOTE_ADDR": "10.1.2.3"})
        self.assertEqual(locked.status_code, 429)
        self.assertIn("Retry-After", locked.headers)

        # Even correct password from locked IP is rejected until window expires
        still_locked = client.post("/api/auth/login", json={"username": "admin", "password": "real-password"}, environ_base={"REMOTE_ADDR": "10.1.2.3"})
        self.assertEqual(still_locked.status_code, 429)

        # Different IP can still log in cleanly
        other_ip = client.post("/api/auth/login", json={"username": "admin", "password": "real-password"}, environ_base={"REMOTE_ADDR": "10.1.2.4"})
        self.assertEqual(other_ip.status_code, 200)

    def test_v11_database_migrates_to_v12_cleanly(self):
        from iast_server import store
        from iast_server.app import create_app

        v11_path = os.path.join(self.tmp, "v11.db")
        conn = sqlite3.connect(v11_path)
        v11_schema = store._SCHEMA.split("CREATE TABLE IF NOT EXISTS sessions")[0]
        conn.executescript(v11_schema)
        conn.execute("PRAGMA user_version = 11")
        conn.commit()
        conn.close()

        app = create_app(v11_path, auth_password="pw")
        self.addCleanup(app.extensions["iast_webhooks"].stop)

        check = sqlite3.connect(v11_path)
        self.addCleanup(check.close)
        self.assertGreaterEqual(check.execute("PRAGMA user_version").fetchone()[0], 12)
        tables = {r[0] for r in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("sessions", tables)


if __name__ == "__main__":
    unittest.main()
