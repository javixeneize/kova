# 🔐 Runtime CBOM (Cryptography Bill of Materials)

Kova automatically builds a **Runtime Cryptography Bill of Materials (CBOM)** in standard
**CycloneDX 1.6** format (`application/vnd.cyclonedx+json`) from inside the running process — across
**Python, Node.js, Java, and Go**, with zero code changes and zero third-party agent dependencies.

**On this page:**
[Why runtime CBOM?](#why-runtime-cbom) ·
[Post-Quantum (PQC) risk classification](#pqc-classification) ·
[What each agent captures](#what-each-agent-captures) ·
[Exporting CycloneDX 1.6 CBOMs](#exporting-cboms) ·
[Dashboard & collector APIs](#dashboard-and-apis) ·
[Configuration & performance](#configuration)

---

<a id="why-runtime-cbom"></a>
## ⚡ Why runtime CBOM instead of static scanning?

Static CBOM scanners grep source code and lockfiles, which leaves large blind spots:

| Question | Static scanner | Kova Runtime CBOM |
|---|---|---|
| Which **TLS version & cipher suite** were actually negotiated with payment/DB peers? | Cannot tell (OS/OpenSSL/JDK policy decides at handshake) | ✅ Captures exact negotiated protocol (`TLSv1.3`/`TLSv1.2`/`TLSv1.0`), cipher suite, and `host:port` |
| What **RSA / AES key size** is loaded from secrets/KMS at runtime? | Often a dynamic variable or env var | ✅ Observes exact key bit length (`AES-256-GCM`, `RSA-2048`, `RSA-1024`) |
| Which **JWT signing algorithms** are live traffic endpoints actually accepting? | Misses external IdP / multi-key tokens | ✅ Records every accepted JWT `header.alg` (`RS256`, `ES256`, `EdDSA`, `HS256`, `none`) |
| Which crypto inside **third-party libraries** is actually reachable and executed? | High noise from unused transitive dependencies | ✅ Reports only cryptographic code paths actually executed, attributed to file, line & function |

This directly supports **NIST Post-Quantum Cryptography (PQC) / CNSA 2.0** migration planning and
cryptographic inventory mandates such as **EU DORA** and **NIS2**.

---

<a id="pqc-classification"></a>
## 🧬 Post-Quantum (PQC) risk classification

Every observed runtime cryptographic asset is normalized, mapped to its NIST/ISO OID when known,
and classified into one of three posture tiers:

| Risk tier | `kova:pqc_status` | `nistQuantumSecurityLevel` | Examples |
|---|---|---|---|
| 🔴 **Weak / Broken** (`weak`) | `broken` | `0` | `MD5`, `SHA-1`, `HMAC-MD5`, `HMAC-SHA1`, `PBKDF2-HMAC-SHA1`, `DES`, `3DES`, `RC4`, `AES-*-ECB` (including bare Java `Cipher.getInstance("AES")`), `RSA < 2048`, `DSA`, `TLS 1.0` / `1.1`, weak TLS cipher suites (`RC4`, `3DES`, `NULL`, `EXPORT`), JWT `alg: none` |
| 🟠 **Quantum-vulnerable** (`quantum-vulnerable`) | `migrate` | `0` | Classically strong public-key primitives vulnerable to Shor's algorithm / harvest-now-decrypt-later: `RSA >= 2048`, `ECDSA`, `Ed25519`, `Ed448`, `ECDH` / `X25519`, `RS256`/`ES256`/`EdDSA` JWTs, classical `TLS 1.2` / `TLS 1.3` without hybrid PQC KEM |
| 🟢 **Quantum-safe** (`quantum-safe`) | `ready` | `1`–`5` | `AES-128/192/256` (`GCM`/`CBC`/`CTR`), `ChaCha20-Poly1305`, `SHA-256/384/512`, `SHA3-*`, `BLAKE2b`/`BLAKE2s`, `HMAC-SHA256+`, `PBKDF2-HMAC-SHA256+`, `scrypt`, `bcrypt`, `Argon2id`, NIST PQC algorithms (`ML-KEM`, `ML-DSA`, `SLH-DSA`), hybrid PQC TLS |

The collector computes a live **PQC Readiness Score** (`% quantum-safe` across distinct observed
assets) per application, per environment (`IAST_ENV`), and across the entire fleet.

---

<a id="what-each-agent-captures"></a>
## 🔎 What each agent captures

All four agents remain **strictly zero third-party runtime dependencies**, deduplicate repeated
invocations in memory by call-site (counting `uses`), and exclude Kova's own internal hashing and
collector HTTPS traffic (`guard()` / agent-frame isolation):

| Agent | Captured runtime cryptographic APIs |
|---|---|
| 🐍 **Python** (`iast_agent`) | Stdlib `hashlib` (`md5`, `sha1`, `sha256`, `sha384`, `sha512`, `sha3_*`, `blake2*`, `new`, `pbkdf2_hmac`, `scrypt`, skipping `usedforsecurity=False`), `hmac` (`new`, `digest`), negotiated `ssl.SSLSocket.do_handshake` (version, cipher suite, `host:port`), accepted JWT `header.alg`, plus optional lazy hooks for `cryptography` (`AESGCM`, `ChaCha20Poly1305`, `Cipher`, `Fernet`, `rsa`, `ec`, `ed25519`), `bcrypt`, and `argon2` |
| 🟩 **Node.js** (`@kova/agent`) | Built-in `node:crypto` (`createHash`, `createHmac`, `createCipheriv`, `createDecipheriv`, `createSign`, `createVerify`, `pbkdf2`/`pbkdf2Sync`, `scrypt`/`scryptSync`, `generateKeyPair`/`generateKeyPairSync`), `node:tls` (`tls.connect` negotiated protocol & cipher suite), and accepted JWT `header.alg` |
| ☕ **Java** (`kova-agent.jar`) | ByteBuddy JCA/JSSE instrumentation on `MessageDigest.getInstance`, `Cipher.getInstance` (flags bare `"AES"` JCA ECB default while avoiding false positives on `"RSA/ECB/..."`), `Mac.getInstance`, `Signature.getInstance`, `SecretKeyFactory.getInstance`, `KeyPairGenerator.initialize(int)` (exact bit size), `sun.security.ssl.SSLSocketImpl.startHandshake`, and accepted JWT `header.alg` |
| 🐹 **Go** (`kova-go`) | Compile-time `-toolexec` AST hooks on `crypto/md5`, `crypto/sha1`, `crypto/sha256`, `crypto/sha512`, `crypto/hmac`, `crypto/aes` (exact key bits), `crypto/cipher` (`NewGCM`, `NewCBCEncrypter`/`Decrypter`), `crypto/des` (`DES`/`3DES`), `crypto/rc4`, `crypto/rsa` (`GenerateKey` bits), `crypto/ecdsa`, `crypto/ed25519`, `crypto/tls` (`Dial`/`DialWithDialer` + `RecordTLSConnectionState`), and accepted JWT `header.alg` |

---

<a id="exporting-cboms"></a>
## 📦 Exporting CycloneDX 1.6 CBOMs

### Standalone local export (CI / no collector required)

Every agent can write a self-contained **CycloneDX 1.6** `.cdx.json` file directly on exit:

```sh
# Python
kova --cbom kova.cdx.json -- python -m pytest tests/integration

# Node.js
kova-node --cbom kova.cdx.json -- node server.js

# Java (-javaagent option or IAST_CBOM_OUTPUT env var)
java -javaagent:kova-agent.jar=cbom=kova.cdx.json -jar myapp.jar

# Go (compiled with `kova-go build`)
IAST_CBOM_OUTPUT=kova.cdx.json ./myapp   # written on kova.Shutdown() (or call kova.WriteCBOM("kova.cdx.json"))
```

### Fleet-wide export from `kova-server`

When agents report to `kova-server` (`IAST_COLLECTOR`), CBOM batches stream automatically to
`POST /api/crypto` every 10 seconds, on exit, and before FaaS freeze (`IAST_FLUSH_ON_REQUEST=1`).
Download a live CycloneDX 1.6 CBOM at any time:

```sh
# Whole fleet
curl -o fleet.cdx.json "http://localhost:8800/api/cbom"

# Scoped to one app and/or environment or risk tier
curl -o payments-prod.cdx.json "http://localhost:8800/api/cbom?service=payments&environment=production"
curl -o weak-only.cdx.json "http://localhost:8800/api/cbom?risk=weak"
```

---

<a id="dashboard-and-apis"></a>
## 📊 Dashboard & collector APIs

Open the **Crypto** tab in the Kova dashboard (both fleet-wide under **All applications** and
inside any single app) to inspect:

![Runtime CBOM and PQC readiness in the Kova dashboard](images/cbom.png)

- **PQC Readiness score** & breakdown cards (*Weak / Broken*, *Quantum-vulnerable*, *Quantum-safe*, *TLS protocols*)
- **Filterable runtime inventory** by risk tier, asset type (`algorithm` / `protocol`), primitive family (`hash`, `ae`, `block-cipher`, `mac`, `kdf`, `pke`, `signature`, `tls`), and free-text search across algorithms, cipher suites, peer targets, libraries, and source paths
- **One-click CycloneDX 1.6 download** (`Export CycloneDX 1.6 CBOM`) respecting your active service/environment/risk filters

Collector endpoints (schema: [`spec/protocol/crypto.schema.json`](../spec/protocol/crypto.schema.json),
protocol details: [docs/protocol.md](protocol.md)):

| Endpoint | Description |
|---|---|
| `POST /api/crypto` | Agent telemetry ingestion (honors `--token` Bearer auth) |
| `GET /api/crypto` | JSON inventory + PQC readiness summary (`service`, `environment`, `risk`, `asset_type`, `primitive`, `q`, `limit`) |
| `GET /api/cbom` | CycloneDX 1.6 CBOM JSON download (`application/vnd.cyclonedx+json`, same query filters) |

---

<a id="configuration"></a>
## ⚙️ Configuration & performance

| Variable | Default | Meaning |
|---|---|---|
| `IAST_CBOM` | `1` *(enabled)* | Set to `0` (or pass `--no-cbom` in `kova` / `kova-node`) to disable runtime CBOM hooks |
| `IAST_CBOM_OUTPUT` | *(empty)* | Optional path to write a standalone CycloneDX 1.6 `.cdx.json` file on exit/shutdown |

Because assets are deduplicated per `(algorithm, primitive, mode, key_bits, protocol, suite, target, call-site)`
in a bounded in-memory map (`max 1000` distinct entries) and flushed asynchronously in batches,
repeated cryptographic operations add negligible runtime overhead (a single counter increment per
hit after first observation).
