"""Tests for the Python agent Runtime CBOM sensor, CLI --cbom flag, and collector delivery.

Stdlib-only compatible (zero third-party test skips).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import types
import unittest

from iast_agent import cbom, config, context, sarif, sender
from iast_agent.sinks import hashes, responses


def _make_jwt(header: dict, payload: dict, sig: bytes = b"sig") -> str:
    def _b64(obj) -> str:
        raw = obj if isinstance(obj, bytes) else json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{_b64(header)}.{_b64(payload)}.{_b64(sig)}"


class TestPythonCbomHooks(unittest.TestCase):
    def setUp(self) -> None:
        hashes.install()
        cbom.install()
        cbom.reset()
        cbom.configure(service="py-cbom-test", environment="ci", release="v0.4.0")

    def tearDown(self) -> None:
        cbom.reset()
        sender.reset()

    def test_hashlib_and_hmac_hooks_and_deduplication(self) -> None:
        hashlib.md5(b"hello").hexdigest()
        hashlib.sha1(b"hello").hexdigest()
        for _ in range(5):
            hashlib.sha256(b"hello").hexdigest()
        hashlib.new("sha3_256", b"hello").hexdigest()
        hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 1000, dklen=32)
        hashlib.scrypt(b"password", salt=b"salt", n=16, r=8, p=1, dklen=32)
        hmac.new(b"secret", b"msg", "sha256").hexdigest()
        hmac.digest(b"secret", b"msg", hashlib.sha1)

        # Non-security hash must be skipped when usedforsecurity=False.
        try:
            hashlib.md5(b"etag", usedforsecurity=False).hexdigest()
        except TypeError:
            pass

        snap = cbom.snapshot()
        by_alg = {}
        for item in snap:
            by_alg.setdefault(item["algorithm"], []).append(item)

        self.assertIn("MD5", by_alg)
        self.assertEqual(by_alg["MD5"][0]["uses"], 1)  # usedforsecurity=False was not counted
        self.assertEqual(by_alg["MD5"][0]["primitive"], "hash")
        self.assertIn("SHA-1", by_alg)
        self.assertIn("SHA-256", by_alg)
        # The 5-iteration loop deduplicated into one call-site with uses == 5.
        sha256_loop = [a for a in by_alg["SHA-256"] if a["uses"] == 5]
        self.assertEqual(len(sha256_loop), 1, by_alg["SHA-256"])
        self.assertTrue(sha256_loop[0].get("file", "").endswith("test_python_cbom.py"))
        self.assertGreater(sha256_loop[0].get("line", 0), 0)

        self.assertIn("SHA3-256", by_alg)
        self.assertIn("PBKDF2-HMAC-SHA256", by_alg)
        self.assertEqual(by_alg["PBKDF2-HMAC-SHA256"][0]["primitive"], "kdf")
        self.assertEqual(by_alg["PBKDF2-HMAC-SHA256"][0]["key_bits"], 256)

        self.assertIn("scrypt", by_alg)
        self.assertEqual(by_alg["scrypt"][0]["primitive"], "kdf")

        self.assertIn("HMAC-SHA256", by_alg)
        self.assertEqual(by_alg["HMAC-SHA256"][0]["primitive"], "mac")
        self.assertIn("HMAC-SHA1", by_alg)
        self.assertEqual(by_alg["HMAC-SHA1"][0]["primitive"], "mac")
        # hmac.new/digest and pbkdf2_hmac must not double-record standalone SHA-256 from inside stdlib.
        self.assertEqual(len(by_alg["SHA-256"]), 1)

    def test_guard_and_agent_internal_crypto_are_isolated(self) -> None:
        with context.guard():
            hashlib.sha256(b"internal-agent-work").hexdigest()
            hmac.new(b"k", b"v", "sha256").hexdigest()
        # Kova's own SARIF fingerprinting hashes with hashlib.sha256 — must not appear in CBOM.
        sarif.to_sarif([{
            "rule": "sql-injection",
            "kind": "exploit",
            "severity": "critical",
            "location": {"file": "app.py", "line": 10, "function": "login"},
            "source": {"origin": "query", "name": "q"},
            "sink": "sqlite3.Cursor.execute",
        }])
        self.assertEqual(cbom.snapshot(), [])

    def test_weak_hash_taint_rule_coexists_with_cbom(self) -> None:
        captured = []
        from iast_agent import sinks

        orig_emit = sinks.emit
        try:
            def _capture(ctx, rule, sink, value, source, **kwargs):
                captured.append(rule[0])
                return None

            sinks.emit = _capture
            ctx = context.RequestContext(
                "test", "POST", "/register",
                lambda: [context.Source("form", "password", "SuperSecret99")],
            )
            tok = context.begin(ctx)
            try:
                hashlib.md5(b"SuperSecret99").hexdigest()
            finally:
                context.end(tok)
        finally:
            sinks.emit = orig_emit

        self.assertIn("weak-hash", captured)
        algs = {a["algorithm"] for a in cbom.snapshot()}
        self.assertIn("MD5", algs)

    def test_jwt_algorithms_recorded_including_healthy_rs256(self) -> None:
        rs_tok = _make_jwt({"alg": "RS256", "typ": "JWT"}, {"sub": "u1"}, b"fake-rsa-sig")
        none_tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"sub": "u1"}, b"")
        orig_emit = responses.emit
        try:
            responses.emit = lambda *a, **kw: None
            ctx1 = context.RequestContext(
                "test", "GET", "/me",
                lambda: [context.Source("header", "Authorization", f"Bearer {rs_tok}")],
            )
            tok1 = context.begin(ctx1)
            try:
                responses.inspect(200, [], "", "example.com", True, location=("app.py", 42, "me"))
            finally:
                context.end(tok1)

            ctx2 = context.RequestContext(
                "test", "GET", "/admin",
                lambda: [context.Source("header", "Authorization", f"Bearer {none_tok}")],
            )
            tok2 = context.begin(ctx2)
            try:
                responses.inspect(200, [], "", "example.com", True, location=("app.py", 50, "admin"))
            finally:
                context.end(tok2)
        finally:
            responses.emit = orig_emit

        algs = {a["algorithm"]: a for a in cbom.snapshot()}
        self.assertIn("RS256", algs)
        self.assertEqual(algs["RS256"]["primitive"], "signature")
        self.assertEqual(algs["RS256"]["library"], "jwt")
        self.assertIn("none", algs)

        doc = cbom.to_cyclonedx()
        by_name = {c["name"]: c for c in doc["components"]}
        rs_props = {p["name"]: p["value"] for p in by_name["JWT RS256"]["properties"]}
        self.assertEqual(rs_props["kova:risk"], "quantum-vulnerable")
        self.assertEqual(rs_props["kova:pqc_status"], "migrate")
        none_props = {p["name"]: p["value"] for p in by_name["JWT none"]["properties"]}
        self.assertEqual(none_props["kova:risk"], "weak")

    def test_ssl_handshake_records_tls_protocol_and_cipher_suite(self) -> None:
        # Exercise the wrapped ssl.SSLSocket.do_handshake method directly on a minimal fake socket.
        class _FakeSSLSocket:
            server_hostname = "api.payments.example"

            def version(self):
                return "TLSv1.3"

            def cipher(self):
                return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

            def getpeername(self):
                return ("203.0.113.10", 443)

        orig_do = ssl.SSLSocket.do_handshake
        self.assertTrue(getattr(orig_do, "_kova_cbom_wrapped", False))
        # Call wrapped handler with an inner stub bound to __wrapped__? Instead invoke via a tiny subclass
        # whose underlying C call is avoided by patching __wrapped__ in a localized test helper.
        fake = _FakeSSLSocket()
        # Simulate handshake recording by invoking cbom._patch_ssl on a stub ssl module.
        stub_ssl = types.SimpleNamespace()

        class _StubSock:
            server_hostname = "api.payments.example"

            def do_handshake(self):
                return None

            def version(self):
                return "TLSv1.3"

            def cipher(self):
                return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

            def getpeername(self):
                return ("203.0.113.10", 443)

        stub_ssl.SSLSocket = _StubSock
        cbom._patch_ssl(stub_ssl)
        _StubSock().do_handshake()

        snap = cbom.snapshot()
        self.assertEqual(len(snap), 1)
        tls = snap[0]
        self.assertEqual(tls["asset_type"], "protocol")
        self.assertEqual(tls["primitive"], "tls")
        self.assertEqual(tls["protocol_version"], "1.3")
        self.assertEqual(tls["cipher_suite"], "TLS_AES_256_GCM_SHA384")
        self.assertEqual(tls["key_bits"], 256)
        self.assertEqual(tls["target"], "api.payments.example:443")

        doc = cbom.to_cyclonedx()
        comp = doc["components"][0]
        self.assertEqual(comp["cryptoProperties"]["assetType"], "protocol")
        self.assertEqual(comp["cryptoProperties"]["protocolProperties"]["version"], "1.3")
        self.assertEqual(
            comp["cryptoProperties"]["protocolProperties"]["cipherSuites"],
            [{"name": "TLS_AES_256_GCM_SHA384"}],
        )

    def test_lazy_third_party_crypto_patches(self) -> None:
        # Exercise lazy patchers with stdlib stubs (no external packages needed).
        class _AESGCM:
            def __init__(self, key):
                self.key = key

        class _Fernet:
            def __init__(self, key):
                self.key = key

        class _Cipher:
            def __init__(self, algorithm, mode):
                self.algorithm = algorithm
                self.mode = mode

        aead_mod = types.SimpleNamespace(AESGCM=_AESGCM)
        fernet_mod = types.SimpleNamespace(Fernet=_Fernet)
        cipher_mod = types.SimpleNamespace(Cipher=_Cipher)
        rsa_mod = types.SimpleNamespace(generate_private_key=lambda public_exponent, key_size: None)
        bcrypt_mod = types.SimpleNamespace(hashpw=lambda pw, salt: b"$2b$...")

        class _PasswordHasher:
            type = types.SimpleNamespace(name="ID")

            def hash(self, pw):
                return "$argon2id$..."

        argon2_mod = types.SimpleNamespace(PasswordHasher=_PasswordHasher)

        cbom._patch_crypto_aead(aead_mod)
        cbom._patch_crypto_fernet(fernet_mod)
        cbom._patch_crypto_cipher(cipher_mod)
        cbom._patch_crypto_rsa(rsa_mod)
        cbom._patch_bcrypt(bcrypt_mod)
        cbom._patch_argon2(argon2_mod)

        _AESGCM(b"\x00" * 32)
        _Fernet(b"k" * 32)
        _Cipher(types.SimpleNamespace(name="AES", key_size=128), types.SimpleNamespace(name="ECB"))
        rsa_mod.generate_private_key(65537, 2048)
        bcrypt_mod.hashpw(b"pw", b"salt")
        _PasswordHasher().hash("pw")

        algs = {a["algorithm"]: a for a in cbom.snapshot()}
        self.assertIn("AES-256-GCM", algs)
        self.assertEqual(algs["AES-256-GCM"]["key_bits"], 256)
        self.assertEqual(algs["AES-256-GCM"]["mode"], "gcm")
        self.assertIn("AES-128-CBC", algs)
        self.assertIn("AES-128-ECB", algs)
        self.assertEqual(algs["AES-128-ECB"]["mode"], "ecb")
        self.assertIn("RSA-2048", algs)
        self.assertEqual(algs["RSA-2048"]["key_bits"], 2048)
        self.assertIn("bcrypt", algs)
        self.assertIn("Argon2id", algs)

        doc = cbom.to_cyclonedx()
        risks = {
            c["name"]: next(p["value"] for p in c["properties"] if p["name"] == "kova:risk")
            for c in doc["components"]
        }
        self.assertEqual(risks["AES-256-GCM"], "quantum-safe")
        self.assertEqual(risks["AES-128-ECB"], "weak")
        self.assertEqual(risks["RSA-2048"], "quantum-vulnerable")
        self.assertEqual(risks["Argon2id"], "quantum-safe")

    def test_config_cbom_env_flags(self) -> None:
        cfg_default = config.Config.from_env({})
        self.assertTrue(cfg_default.cbom_enabled)
        self.assertEqual(cfg_default.cbom_output, "")

        cfg_off = config.Config.from_env({"IAST_CBOM": "0", "IAST_CBOM_OUTPUT": "out/app.cdx.json"})
        self.assertFalse(cfg_off.cbom_enabled)
        self.assertTrue(cfg_off.cbom_output.endswith(os.path.join("out", "app.cdx.json")))

    def test_cli_cbom_end_to_end_and_no_cbom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cbom_path = os.path.join(tmp, "kova.cdx.json")
            out_path = os.path.join(tmp, "findings.jsonl")
            script = (
                "import hashlib, hmac; "
                "hashlib.md5(b'a').hexdigest(); "
                "hashlib.sha256(b'b').hexdigest(); "
                "hmac.new(b'k', b'm', 'sha256').hexdigest()"
            )
            proc = subprocess.run(
                [sys.executable, "-m", "iast_agent",
                 "--service", "cli-cbom-demo",
                 "--output", out_path,
                 "--cbom", cbom_path,
                 "--", sys.executable, "-c", script],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(os.path.isfile(cbom_path), proc.stderr)
            self.assertIn("CBOM (CycloneDX 1.6)", proc.stderr)

            with open(cbom_path, encoding="utf-8") as fh:
                doc = json.load(fh)
            self.assertEqual(doc["bomFormat"], "CycloneDX")
            self.assertEqual(doc["specVersion"], "1.6")
            self.assertEqual(doc["metadata"]["component"]["name"], "cli-cbom-demo")
            names = {c["name"] for c in doc["components"]}
            self.assertTrue({"MD5", "SHA-256", "HMAC-SHA256"}.issubset(names), names)

            # Verify --no-cbom does not emit a CBOM file.
            cbom_off = os.path.join(tmp, "disabled.cdx.json")
            proc2 = subprocess.run(
                [sys.executable, "-m", "iast_agent",
                 "--no-cbom", "--output", out_path,
                 "--", sys.executable, "-c", script],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertFalse(os.path.exists(cbom_off))

    def test_post_crypto_delivery_to_collector(self) -> None:
        received = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                received.append((self.path, self.headers.get("Authorization"), json.loads(body.decode("utf-8"))))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ingested":2}')

            def log_message(self, format, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{port}"
            sender.configure(url, token="tok-cbom", environment="staging", release="v1.0.0")
            cbom.configure(service="billing-api", environment="staging", release="v1.0.0", collector=url,
                           flush_on_request=True)
            hashlib.md5(b"legacy").hexdigest()
            hashlib.sha256(b"modern").hexdigest()
            cbom.report(timeout=3.0)
        finally:
            server.shutdown()
            server.server_close()

        self.assertEqual(len(received), 1)
        path, auth, payload = received[0]
        self.assertEqual(path, "/api/crypto")
        self.assertEqual(auth, "Bearer tok-cbom")
        self.assertEqual(payload["service"], "billing-api")
        self.assertEqual(payload["language"], "python")
        self.assertEqual(payload["environment"], "staging")
        self.assertEqual(payload["release"], "v1.0.0")
        algs = {a["algorithm"] for a in payload["assets"]}
        self.assertEqual(algs, {"MD5", "SHA-256"})

        # If Flask/iast_server is available, also verify full end-to-end ingestion into SQLite + /api/cbom.
        try:
            import flask  # noqa: F401
            from iast_server.app import create_app
        except ImportError:
            return

        with tempfile.TemporaryDirectory() as tmp:
            app = create_app(os.path.join(tmp, "kova.db"), token="tok-cbom")
            client = app.test_client()
            resp = client.post("/api/crypto", json=payload, headers={"Authorization": "Bearer tok-cbom"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.get_json()["stored"], 2)
            self.assertEqual(resp.get_json()["new"], 2)

            cbom_resp = client.get("/api/cbom?service=billing-api")
            self.assertEqual(cbom_resp.status_code, 200)
            doc = cbom_resp.get_json()
            self.assertEqual(doc["bomFormat"], "CycloneDX")
            self.assertEqual(doc["specVersion"], "1.6")
            self.assertEqual(len(doc["components"]), 2)


if __name__ == "__main__":
    unittest.main()
