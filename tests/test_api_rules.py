"""End-to-end tests for cors-misconfiguration and insecure-jwt (report mode, RASP block mode, and redaction)."""

import base64
import hashlib
import hmac
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

try:
    import flask  # noqa: F401

    HAS_FLASK = True
except Exception:
    HAS_FLASK = False

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt(header: dict, payload: dict, secret=None) -> str:
    h = _b64u(json.dumps(header, separators=(",", ":")).encode())
    p = _b64u(json.dumps(payload, separators=(",", ":")).encode())
    if secret is None:
        return f"{h}.{p}."
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64u(sig)}"


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class ApiSecurityEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kova_api_rules_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_flask_probe(self, mode: str, unblock_rules: str = "") -> dict:
        out_path = os.path.join(self.tmp, f"findings-{mode}-{unblock_rules}.jsonl")
        alg_none = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "u1", "email": "alice@example.com"}, None)
        weak_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "u1", "email": "alice@example.com"}, "secret")
        strong_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "u1"}, "a-very-strong-random-key-9f8e7d6c5b4a3210")

        script = f"""
import json, flask
app = flask.Flask(__name__)

@app.get("/api/cors-reflect")
def cors_reflect():
    resp = flask.make_response({{"ok": True}})
    origin = flask.request.headers.get("Origin", "")
    if origin:
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp

@app.get("/api/cors-public")
def cors_public():
    resp = flask.make_response({{"ok": True}})
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp

@app.get("/api/profile")
def profile():
    return {{"user": "alice"}}

@app.get("/api/protected-reject")
def protected_reject():
    return {{"error": "unauthorized"}}, 401

client = app.test_client()
results = {{
    "cors_evil": client.get("/api/cors-reflect", headers={{"Host": "api.app.example", "Origin": "https://evil.example"}}).status_code,
    "cors_samesite": client.get("/api/cors-reflect", headers={{"Host": "api.app.example", "Origin": "https://web.app.example"}}).status_code,
    "cors_public": client.get("/api/cors-public", headers={{"Host": "api.app.example", "Origin": "https://evil.example"}}).status_code,
    "jwt_none": client.get("/api/profile", headers={{"Authorization": "Bearer {alg_none}"}}).status_code,
    "jwt_none_rejected": client.get("/api/protected-reject", headers={{"Authorization": "Bearer {alg_none}"}}).status_code,
    "jwt_weak": client.get("/api/profile", headers={{"Authorization": "Bearer {weak_jwt}"}}).status_code,
    "jwt_strong": client.get("/api/profile", headers={{"Authorization": "Bearer {strong_jwt}"}}).status_code,
}}
print(json.dumps(results))
"""
        env = os.environ.copy()
        bootstrap = os.path.join(REPO_ROOT, "iast_agent", "bootstrap")
        env["PYTHONPATH"] = bootstrap + os.pathsep + REPO_ROOT
        env["IAST_MODE"] = mode
        env["IAST_OUTPUT"] = out_path
        env["IAST_QUIET"] = "1"
        env["IAST_SERVICE"] = "api-demo"
        if unblock_rules:
            env["IAST_UNBLOCK_RULES"] = unblock_rules
        else:
            env.pop("IAST_UNBLOCK_RULES", None)

        proc = subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
        statuses = json.loads(proc.stdout.strip().splitlines()[-1])
        findings = []
        if os.path.exists(out_path):
            with open(out_path, encoding="utf-8") as fh:
                findings = [json.loads(line) for line in fh if line.strip()]
        return {"statuses": statuses, "findings": findings, "raw_jwt_none": alg_none, "raw_jwt_weak": weak_jwt}

    def test_flask_report_mode_detects_cors_and_jwt_and_redacts_tokens(self):
        res = self._run_flask_probe(mode="report")
        st = res["statuses"]
        self.assertEqual(st["cors_evil"], 200)
        self.assertEqual(st["cors_samesite"], 200)
        self.assertEqual(st["cors_public"], 200)
        self.assertEqual(st["jwt_none"], 200)
        self.assertEqual(st["jwt_none_rejected"], 401)
        self.assertEqual(st["jwt_weak"], 200)
        self.assertEqual(st["jwt_strong"], 200)

        findings = res["findings"]
        by_rule_kind = [(f["rule"], f["kind"], f["blocked"]) for f in findings]
        self.assertIn(("cors-misconfiguration", "exploit", False), by_rule_kind)
        self.assertIn(("insecure-jwt", "exploit", False), by_rule_kind)
        self.assertIn(("insecure-jwt", "vulnerable", False), by_rule_kind)
        # Exactly 3 findings: evil CORS reflection, alg:none JWT, weak HMAC JWT.
        # Zero findings for same-site CORS, public wildcard CORS, rejected 401 JWT, or strong HS256 JWT!
        self.assertEqual(len(findings), 3, findings)

        # Raw JWT tokens & PII claims must NEVER leak into finding telemetry!
        dumped = json.dumps(findings)
        self.assertNotIn(res["raw_jwt_none"], dumped)
        self.assertNotIn(res["raw_jwt_weak"], dumped)
        self.assertNotIn("alice@example.com", dumped)

    def test_flask_block_mode_blocks_cors_and_jwt_exploits_and_respects_unblock(self):
        res = self._run_flask_probe(mode="block")
        st = res["statuses"]
        # Exploits blocked with HTTP 403; weak-secret JWT (vulnerable, not exploit) & safe requests stay 200.
        self.assertEqual(st["cors_evil"], 403)
        self.assertEqual(st["jwt_none"], 403)
        self.assertEqual(st["jwt_weak"], 200)
        self.assertEqual(st["cors_samesite"], 200)
        self.assertEqual(st["cors_public"], 200)

        # Removing cors-misconfiguration via IAST_UNBLOCK_RULES downgrades it to report-only while jwt_none stays 403!
        res_unblocked = self._run_flask_probe(mode="block", unblock_rules="cors-misconfiguration")
        st2 = res_unblocked["statuses"]
        self.assertEqual(st2["cors_evil"], 200)
        self.assertEqual(st2["jwt_none"], 403)


if __name__ == "__main__":
    unittest.main()
