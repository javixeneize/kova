"""Tests for Runtime CBOM: PQC classifier, CycloneDX 1.6 exporter, SQLite v13 migration, and collector APIs."""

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

from iast_server import cbom

AUTH = {"Authorization": "Bearer cbom-tok"}


class CbomClassifierUnitTests(unittest.TestCase):
    """Stdlib-only unit tests for cryptographic classification and CycloneDX 1.6 CBOM generation."""

    def test_pqc_and_weak_classification_matrix(self):
        cases = [
            # Broken / weak today
            ("algorithm", "md5", "hash", None, None, None, None, "weak", 0),
            ("algorithm", "SHA-1", "hash", None, None, None, None, "weak", 0),
            ("algorithm", "AES-256-ECB", "block-cipher", "ecb", 256, None, None, "weak", 0),
            ("algorithm", "DESede", "block-cipher", "cbc", 168, None, None, "weak", 0),
            ("algorithm", "RC4", "stream-cipher", None, 128, None, None, "weak", 0),
            ("algorithm", "RSA", "pke", None, 1024, None, None, "weak", 0),
            ("algorithm", "none", "signature", None, None, None, None, "weak", 0),
            ("protocol", "TLSv1.0", "tls", None, None, "1.0", "TLS_RSA_WITH_AES_128_CBC_SHA", "weak", 0),
            ("protocol", "TLSv1.2", "tls", None, None, "1.2", "TLS_RSA_WITH_RC4_128_SHA", "weak", 0),
            # Quantum-vulnerable (Shor's algorithm)
            ("algorithm", "RSA-2048", "pke", None, 2048, None, None, "quantum-vulnerable", 0),
            ("algorithm", "ECDSA", "signature", None, 256, None, None, "quantum-vulnerable", 0),
            ("algorithm", "Ed25519", "signature", None, 256, None, None, "quantum-vulnerable", 0),
            ("algorithm", "RS256", "signature", None, 2048, None, None, "quantum-vulnerable", 0),
            ("protocol", "TLSv1.3", "tls", None, 256, "1.3", "TLS_AES_256_GCM_SHA384", "quantum-vulnerable", 0),
            # Quantum-safe
            ("algorithm", "AES-256-GCM", "ae", "gcm", 256, None, None, "quantum-safe", 5),
            ("algorithm", "ChaCha20-Poly1305", "ae", None, 256, None, None, "quantum-safe", 5),
            ("algorithm", "SHA-256", "hash", None, 256, None, None, "quantum-safe", 2),
            ("algorithm", "SHA-384", "hash", None, 384, None, None, "quantum-safe", 3),
            ("algorithm", "SHA-512", "hash", None, 512, None, None, "quantum-safe", 5),
            ("algorithm", "ML-KEM-768", "key-agree", None, 768, None, None, "quantum-safe", 3),
            ("algorithm", "ML-DSA-87", "signature", None, 256, None, None, "quantum-safe", 5),
            ("protocol", "TLSv1.3", "tls", None, 256, "1.3", "X25519MLKEM768_TLS_AES_256_GCM_SHA384", "quantum-safe", 3),
        ]
        for atype, alg, prim, mode, bits, pver, suite, exp_risk, exp_lvl in cases:
            with self.subTest(alg=alg, pver=pver, suite=suite):
                res = cbom.classify_crypto(atype, alg, prim, mode=mode, key_bits=bits,
                                           protocol_version=pver, cipher_suite=suite)
                self.assertEqual(res["risk"], exp_risk, res)
                self.assertEqual(res["nist_level"], exp_lvl, res)
                self.assertTrue(res["reason"])

    def test_cyclonedx_1_6_output_structure(self):
        assets = [
            {
                "service": "pay-api",
                "language": "python",
                "environment": "production",
                "release": "v0.4.0",
                "asset_type": "algorithm",
                "name": "AES-256-GCM",
                "algorithm": "AES-256-GCM",
                "primitive": "ae",
                "mode": "gcm",
                "key_bits": 256,
                "library": "cryptography",
                "api": "AESGCM",
                "file": "app/vault.py",
                "line": 27,
                "function": "seal",
                "risk": "quantum-safe",
                "pqc_status": "ready",
                "nist_level": 5,
                "classical_bits": 256,
                "reason": "Strong AEAD",
                "uses": 14,
            },
            {
                "service": "pay-api",
                "language": "python",
                "asset_type": "protocol",
                "name": "TLSv1.3",
                "algorithm": "TLS_AES_256_GCM_SHA384",
                "primitive": "tls",
                "protocol_version": "1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "target": "api.bank.example:443",
                "risk": "quantum-vulnerable",
                "pqc_status": "migrate",
                "nist_level": 0,
                "classical_bits": 256,
                "reason": "Classical KEX",
                "uses": 3,
            },
        ]
        doc = cbom.to_cyclonedx_cbom(assets, scope="pay-api")
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.6")
        self.assertEqual(doc["metadata"]["component"]["name"], "pay-api")
        self.assertEqual(len(doc["components"]), 2)

        aes = doc["components"][0]
        self.assertEqual(aes["type"], "cryptographic-asset")
        self.assertEqual(aes["cryptoProperties"]["assetType"], "algorithm")
        self.assertEqual(aes["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.1.46")
        self.assertEqual(aes["cryptoProperties"]["algorithmProperties"]["primitive"], "ae")
        self.assertEqual(aes["cryptoProperties"]["algorithmProperties"]["mode"], "gcm")
        self.assertEqual(aes["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"], "256")
        self.assertEqual(aes["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 5)
        self.assertEqual(aes["evidence"]["occurrences"][0]["location"], "app/vault.py")
        self.assertEqual(aes["evidence"]["occurrences"][0]["line"], 27)

        tls = doc["components"][1]
        self.assertEqual(tls["cryptoProperties"]["assetType"], "protocol")
        self.assertEqual(tls["cryptoProperties"]["protocolProperties"]["type"], "tls")
        self.assertEqual(tls["cryptoProperties"]["protocolProperties"]["version"], "1.3")
        self.assertEqual(tls["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]["name"], "TLS_AES_256_GCM_SHA384")


@unittest.skipUnless(HAS_FLASK, "flask not installed")
class CbomCollectorIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="kova_cbom_")
        self.db_path = os.path.join(self.tmp, "iast.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_v12_database_migrates_to_v13_cleanly(self):
        from iast_server import store
        from iast_server.app import create_app

        v12_path = os.path.join(self.tmp, "v12.db")
        conn = sqlite3.connect(v12_path)
        v12_schema = store._SCHEMA.split("CREATE TABLE IF NOT EXISTS crypto_assets")[0]
        conn.executescript(v12_schema)
        conn.execute("PRAGMA user_version = 12")
        conn.commit()
        conn.close()

        app = create_app(v12_path, token="cbom-tok")
        self.addCleanup(app.extensions["iast_webhooks"].stop)

        check = sqlite3.connect(v12_path)
        self.addCleanup(check.close)
        self.assertGreaterEqual(check.execute("PRAGMA user_version").fetchone()[0], 13)
        tables = {r[0] for r in check.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("crypto_assets", tables)

    def test_ingest_deduplicate_filter_export_cbom_and_purge(self):
        from iast_server.app import create_app

        app = create_app(self.db_path, token="cbom-tok", auth_password="pw")
        self.addCleanup(app.extensions["iast_webhooks"].stop)
        client = app.test_client()

        # Agent POST /api/crypto works with Bearer token ONLY (even with dashboard login enabled!)
        self.assertEqual(client.post("/api/crypto", json={"service": "pay", "assets": []}).status_code, 401)
        batch = {
            "service": "pay-api",
            "language": "python",
            "environment": "production",
            "release": "v0.4.0",
            "assets": [
                {"algorithm": "md5", "library": "hashlib", "file": "legacy.py", "line": 12, "function": "etag", "uses": 3},
                {"algorithm": "RSA", "primitive": "signature", "key_bits": 2048, "library": "cryptography", "file": "auth.py", "line": 44, "uses": 2},
                {"algorithm": "aes-256-gcm", "library": "cryptography", "file": "vault.py", "line": 19, "uses": 5},
                {"asset_type": "protocol", "protocol_version": "1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384",
                 "algorithm": "TLS_AES_256_GCM_SHA384", "target": "api.stripe.com:443", "library": "ssl", "uses": 4},
            ],
        }
        r1 = client.post("/api/crypto", headers=AUTH, json=batch)
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json(), {"stored": 4, "new": 4, "updated": 0, "rejected": 0})

        # Second identical batch deduplicates cleanly and accumulates uses!
        r2 = client.post("/api/crypto", headers=AUTH, json=batch)
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.get_json(), {"stored": 4, "new": 0, "updated": 4, "rejected": 0})

        # Dashboard endpoints require login when auth_password is set
        self.assertEqual(client.get("/api/crypto").status_code, 401)
        self.assertEqual(client.get("/api/cbom").status_code, 401)

        # Log in to dashboard
        login = client.post("/api/auth/login", json={"username": "admin", "password": "pw"})
        self.assertEqual(login.status_code, 200)
        csrf = login.get_json()["csrf_token"]

        listing = client.get("/api/crypto?service=pay-api").get_json()
        self.assertEqual(listing["summary"]["total"], 4)
        self.assertEqual(listing["summary"]["weak"], 1)
        self.assertEqual(listing["summary"]["quantum_vulnerable"], 2)
        self.assertEqual(listing["summary"]["quantum_safe"], 1)
        self.assertEqual(listing["summary"]["pqc_ready_pct"], 25)
        # Weakest sorted first (MD5 with 6 accumulated uses!)
        self.assertEqual(listing["assets"][0]["algorithm"], "MD5")
        self.assertEqual(listing["assets"][0]["uses"], 6)

        # Risk filter
        weak_only = client.get("/api/crypto?risk=weak").get_json()
        self.assertEqual(len(weak_only["assets"]), 1)
        self.assertEqual(weak_only["assets"][0]["algorithm"], "MD5")

        # CycloneDX 1.6 CBOM export download
        cbom_res = client.get("/api/cbom?service=pay-api")
        self.assertEqual(cbom_res.status_code, 200)
        self.assertEqual(cbom_res.mimetype, "application/vnd.cyclonedx+json")
        self.assertIn('kova-cbom-pay-api.cdx.json', cbom_res.headers.get("Content-Disposition", ""))
        doc = json.loads(cbom_res.data.decode("utf-8"))
        self.assertEqual(doc["bomFormat"], "CycloneDX")
        self.assertEqual(doc["specVersion"], "1.6")
        self.assertEqual(len(doc["components"]), 4)

        # Deleting the service purges its crypto_assets too
        purged = client.delete("/api/services/pay-api", headers={"X-Kova-CSRF": csrf}).get_json()
        self.assertEqual(purged["crypto_deleted"], 4)
        self.assertEqual(client.get("/api/crypto?service=pay-api").get_json()["summary"]["total"], 0)


if __name__ == "__main__":
    unittest.main()
