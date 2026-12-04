"""Tests for live runtime policies, deployment environment/release tags, and v9 -> v10 migration."""

import json
import os
import shutil
import sqlite3
import tempfile
import unittest

try:
    import flask  # noqa: F401

    HAS_FLASK = True
except Exception:
    HAS_FLASK = False

AUTH = {"Authorization": "Bearer pol-secret"}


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
        "blocked": True,
    }
    base.update(overrides)
    return base


@unittest.skipUnless(HAS_FLASK, "the collector needs Flask")
class PolicyAndMetadataTests(unittest.TestCase):
    def setUp(self):
        from iast_server.app import create_app

        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.db_path = os.path.join(self.tmp, "iast.db")
        self.app = create_app(self.db_path, token="pol-secret")
        self.client = self.app.test_client()

    def test_agent_policy_requires_token_and_returns_defaults_with_etag(self):
        # Missing / wrong token is rejected on GET /api/policy.
        self.assertEqual(self.client.get("/api/policy?service=shop-api").status_code, 401)
        self.assertEqual(
            self.client.get("/api/policy?service=shop-api", headers={"Authorization": "Bearer bad"}).status_code,
            401,
        )

        # With valid token, default empty policy returns version 0, all null fields, and an ETag.
        resp = self.client.get("/api/policy?service=shop-api", headers=AUTH)
        self.assertEqual(resp.status_code, 200)
        etag = resp.headers.get("ETag")
        self.assertTrue(etag and etag.startswith('"v0-'))
        data = resp.get_json()
        self.assertEqual(data["service"], "shop-api")
        self.assertEqual(data["version"], 0)
        self.assertEqual(data["source"], "default")
        for field in ("enabled", "mode", "block_rules", "unblock_rules", "disabled_rules", "exclude_paths"):
            self.assertIsNone(data[field])

        # Matching If-None-Match returns 304 Not Modified without body.
        not_mod = self.client.get(
            "/api/policy?service=shop-api",
            headers={**AUTH, "If-None-Match": etag},
        )
        self.assertEqual(not_mod.status_code, 304)
        self.assertEqual(not_mod.data, b"")
        self.assertEqual(not_mod.headers.get("ETag"), etag)

        # Weak ETag prefix is also handled cleanly.
        weak_mod = self.client.get(
            "/api/policy?service=shop-api",
            headers={**AUTH, "If-None-Match": f"W/{etag}"},
        )
        self.assertEqual(weak_mod.status_code, 304)

    def test_global_and_service_policy_inheritance_and_live_unblock(self):
        # Set global '*' policy: block mode, exclude /health and /metrics, unblock open-redirect.
        put_global = self.client.put(
            "/api/policy/*",
            json={
                "mode": "block",
                "unblock_rules": ["open-redirect"],
                "exclude_paths": ["/health", "/metrics"],
            },
        )
        self.assertEqual(put_global.status_code, 200)
        g_detail = put_global.get_json()
        self.assertEqual(g_detail["policy"]["version"], 1)
        self.assertEqual(g_detail["effective"]["mode"], "block")
        self.assertEqual(g_detail["effective"]["unblock_rules"], ["open-redirect"])
        self.assertEqual(g_detail["effective"]["exclude_paths"], ["/health", "/metrics"])

        # Service with no override inherits global '*' policy cleanly.
        eff_resp = self.client.get("/api/policy?service=billing-api", headers=AUTH)
        self.assertEqual(eff_resp.status_code, 200)
        etag_v1 = eff_resp.headers["ETag"]
        eff = eff_resp.get_json()
        self.assertEqual(eff["source"], "global")
        self.assertEqual(eff["mode"], "block")
        self.assertEqual(eff["unblock_rules"], ["open-redirect"])
        self.assertEqual(eff["exclude_paths"], ["/health", "/metrics"])
        self.assertIsNone(eff["enabled"])

        # Service override: re-enable all blockable rules (unblock_rules: []) while inheriting exclude_paths!
        put_svc = self.client.put(
            "/api/policy/billing-api",
            json={"unblock_rules": [], "block_rules": []},
        )
        self.assertEqual(put_svc.status_code, 200)
        svc_eff = self.client.get("/api/policy?service=billing-api", headers={**AUTH, "If-None-Match": etag_v1})
        self.assertEqual(svc_eff.status_code, 200)  # ETag changed!
        etag_v2 = svc_eff.headers["ETag"]
        self.assertNotEqual(etag_v1, etag_v2)
        svc_data = svc_eff.get_json()
        self.assertEqual(svc_data["source"], "service")
        self.assertEqual(svc_data["mode"], "block")  # inherited from global
        self.assertEqual(svc_data["unblock_rules"], [])  # overridden back to block-all!
        self.assertEqual(svc_data["exclude_paths"], ["/health", "/metrics"])  # inherited from global

        # Update service policy to unblock reflected-xss live -> version increments and ETag changes.
        put_svc2 = self.client.put(
            "/api/policy/billing-api",
            json={"enabled": True, "mode": "block", "block_rules": [], "unblock_rules": ["reflected-xss"]},
        )
        self.assertEqual(put_svc2.status_code, 200)
        self.assertEqual(put_svc2.get_json()["policy"]["version"], 2)
        svc_eff2 = self.client.get("/api/policy?service=billing-api", headers={**AUTH, "If-None-Match": etag_v2})
        self.assertEqual(svc_eff2.status_code, 200)
        self.assertEqual(svc_eff2.get_json()["unblock_rules"], ["reflected-xss"])
        etag_v3 = svc_eff2.headers["ETag"]

        # List policies returns global first, then app overrides, plus known rules metadata.
        listing = self.client.get("/api/policies").get_json()
        self.assertEqual([p["service"] for p in listing["policies"]], ["*", "billing-api"])
        rule_map = {r["id"]: r for r in listing["rules"]}
        self.assertTrue(rule_map["sql-injection"]["blockable"])
        self.assertTrue(rule_map["reflected-xss"]["blockable"])
        self.assertFalse(rule_map["weak-hash"]["blockable"])
        self.assertFalse(rule_map["insecure-cookie"]["blockable"])

        # Deleting the service override reverts cleanly to global policy with a fresh ETag.
        del_resp = self.client.delete("/api/policy/billing-api")
        self.assertEqual(del_resp.status_code, 200)
        self.assertTrue(del_resp.get_json()["deleted"])
        reverted = self.client.get("/api/policy?service=billing-api", headers={**AUTH, "If-None-Match": etag_v3})
        self.assertEqual(reverted.status_code, 200)
        self.assertEqual(reverted.get_json()["source"], "global")
        self.assertEqual(reverted.get_json()["unblock_rules"], ["open-redirect"])

    def test_policy_validation_rejects_malformed_inputs(self):
        self.assertEqual(self.client.put("/api/policy/app", data="not json").status_code, 400)
        self.assertEqual(self.client.put("/api/policy/app", json={"mode": "destroy"}).status_code, 400)
        self.assertEqual(self.client.put("/api/policy/app", json={"enabled": "yes"}).status_code, 400)
        self.assertEqual(self.client.put("/api/policy/app", json={"enabled": 1}).status_code, 400)
        self.assertEqual(self.client.put("/api/policy/app", json={"unblock_rules": "sql-injection"}).status_code, 400)
        self.assertEqual(self.client.put("/api/policy/app", json={"unblock_rules": ["bad rule!"]}).status_code, 400)
        self.assertEqual(self.client.put("/api/policy/app", json={"exclude_paths": ["no-leading-slash"]}).status_code, 400)
        self.assertEqual(self.client.put("/api/policy/app", json={"exclude_paths": ["/ok\n/bad"]}).status_code, 400)
        self.assertEqual(
            self.client.put("/api/policy/app", json={"unblock_rules": [f"rule-{i}" for i in range(51)]}).status_code,
            400,
        )

    def test_environment_and_release_tags_on_findings_routes_summary_and_export(self):
        # Ingest findings with environment & release across two apps and environments.
        r1 = self.client.post(
            "/api/findings",
            json=[
                _finding(service="shop-api", environment="Production", release="v2.1.0", rule="sql-injection"),
                _finding(
                    service="shop-api",
                    environment="staging",
                    release="v2.2.0-rc1",
                    rule="reflected-xss",
                    severity="high",
                    sink="flask.Response",
                    location={"file": "/srv/app/views.py", "relative": "views.py", "line": 42, "function": "search"},
                ),
            ],
            headers=AUTH,
        )
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["new"], 2)

        # Route-only service with environment & release.
        r2 = self.client.post(
            "/api/routes",
            json={
                "service": "auth-svc",
                "framework": "gin",
                "language": "go",
                "environment": "production",
                "release": "sha-9f8e7d6",
                "routes": [{"method": "GET", "path": "/health"}],
            },
            headers=AUTH,
        )
        self.assertEqual(r2.status_code, 200)

        # Filtering findings by environment.
        prod_findings = self.client.get("/api/findings?environment=production").get_json()
        self.assertEqual(len(prod_findings), 1)
        self.assertEqual(prod_findings[0]["environment"], "production")
        self.assertEqual(prod_findings[0]["release"], "v2.1.0")

        staging_findings = self.client.get("/api/findings?environment=staging").get_json()
        self.assertEqual(len(staging_findings), 1)
        self.assertEqual(staging_findings[0]["rule"], "reflected-xss")
        self.assertEqual(staging_findings[0]["release"], "v2.2.0-rc1")

        # Summary lists all environments and attaches environment/release to each service.
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual(summary["environments"], ["production", "staging"])
        by_svc = {s["service"]: s for s in summary["services"]}
        self.assertEqual(by_svc["shop-api"]["environments"], ["production", "staging"])
        self.assertEqual(by_svc["auth-svc"]["environment"], "production")
        self.assertEqual(by_svc["auth-svc"]["release"], "sha-9f8e7d6")

        # Summary filtered by environment scopes counts cleanly.
        prod_summary = self.client.get("/api/summary?environment=production").get_json()
        self.assertEqual(prod_summary["open"]["critical"], 1)
        self.assertEqual(prod_summary["open"]["high"], 0)
        self.assertEqual(prod_summary["environments"], ["production", "staging"])

        # App map includes environment and release.
        app_map = self.client.get("/api/map?service=auth-svc").get_json()
        self.assertEqual(app_map["environment"], "production")
        self.assertEqual(app_map["release"], "sha-9f8e7d6")

        # Exports (CSV & SARIF) include environment & release and honor ?environment=.
        csv_text = self.client.get("/api/export?format=csv&environment=production").get_data(as_text=True)
        self.assertTrue(csv_text.startswith("id,service,language,environment,release,"))
        self.assertIn(",production,v2.1.0,", csv_text)
        self.assertNotIn("staging", csv_text)

        sarif = self.client.get("/api/export?format=sarif&environment=staging").get_json()
        props = sarif["runs"][0]["results"][0]["properties"]
        self.assertEqual(props["environment"], "staging")
        self.assertEqual(props["release"], "v2.2.0-rc1")

    def test_v9_database_migrates_to_v10_cleanly(self):
        from iast_server import store
        from iast_server.app import create_app

        v9_path = os.path.join(self.tmp, "v9.db")
        conn = sqlite3.connect(v9_path)
        # Simulate a v9 schema without environment/release columns or policies table.
        legacy_schema = (
            store._SCHEMA
            .replace("    environment TEXT,\n", "")
            .replace("    release TEXT,\n", "")
            .split("CREATE TABLE IF NOT EXISTS policies")[0]
        )
        conn.executescript(legacy_schema)
        conn.execute(
            "INSERT INTO findings (fingerprint, service, rule, kind, severity, first_seen, last_seen, language) "
            "VALUES ('fp1', 'legacy-app', 'sql-injection', 'exploit', 'critical', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 'python')"
        )
        conn.execute("PRAGMA user_version = 9")
        conn.commit()
        conn.close()

        migrated_client = create_app(v9_path, token="pol-secret").test_client()
        check = sqlite3.connect(v9_path)
        self.addCleanup(check.close)
        self.assertGreaterEqual(check.execute("PRAGMA user_version").fetchone()[0], 10)
        f_cols = {c[1] for c in check.execute("PRAGMA table_info(findings)")}
        r_cols = {c[1] for c in check.execute("PRAGMA table_info(routes)")}
        self.assertTrue({"environment", "release"}.issubset(f_cols))
        self.assertTrue({"environment", "release"}.issubset(r_cols))

        # Existing finding is intact and policies table works immediately.
        [legacy] = migrated_client.get("/api/findings?status=").get_json()
        self.assertEqual(legacy["service"], "legacy-app")
        self.assertIsNone(legacy["environment"])
        put = migrated_client.put("/api/policy/legacy-app", json={"mode": "block", "unblock_rules": ["open-redirect"]})
        self.assertEqual(put.status_code, 200)


if __name__ == "__main__":
    unittest.main()
