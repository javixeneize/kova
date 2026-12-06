# Changelog

All notable changes to **Kova** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-06

### Added
- **Runtime CBOM (Cryptography Bill of Materials — CycloneDX 1.6) & Post-Quantum (PQC) readiness across all 4 agents, collector, and dashboard**:
  - **Collector & Dashboard (`kova-server`)**: canonical `POST /api/crypto` protocol schema (`spec/protocol/crypto.schema.json`), pure-stdlib PQC & weak-crypto classifier (`weak` / `quantum-vulnerable` / `quantum-safe`, NIST quantum security level `0`–`5`, NIST/ISO OIDs), SQLite schema v13 `crypto_assets` persistence with fingerprint deduplication, `GET /api/crypto` & `GET /api/cbom` (`application/vnd.cyclonedx+json`) endpoints, and a new **Crypto** tab in the Vue 3 dashboard with PQC readiness KPIs, risk/primitive/type filters, source attribution, and one-click CycloneDX 1.6 download.
  - **Python agent (`iast_agent`)**: zero-dependency stdlib hooks for `hashlib` (hashes, `pbkdf2_hmac`, `scrypt`), `hmac`, negotiated `ssl.SSLSocket.do_handshake` TLS versions/cipher suites, accepted JWT `header.alg`, plus lazy optional hooks for `cryptography`, `bcrypt`, and `argon2`; adds `--cbom` / `--no-cbom` CLI flags (`IAST_CBOM`, `IAST_CBOM_OUTPUT`) and `iast_agent.write_cbom()`.
  - **Node.js agent (`@kova/agent`)**: zero-dependency hooks for `node:crypto` (hashes, HMAC, ciphers, sign/verify, PBKDF2, scrypt, keypair generation), `node:tls` (`tls.connect` protocol & cipher suite), and JWT `header.alg`; adds `--cbom` / `--no-cbom` to `kova-node` and `writeCbom()`.
  - **Java agent (`kova-agent.jar`)**: bootstrap-safe ByteBuddy JCA/JSSE hooks on `MessageDigest`, `Cipher` (including bare-`"AES"` ECB detection and `"RSA/ECB/..."` disambiguation), `Mac`, `Signature`, `SecretKeyFactory`, `KeyPairGenerator.initialize(int)`, `SSLSocketImpl.startHandshake`, and JWT `header.alg`, with SnapStart/CRaC lifecycle support and `-javaagent:...=cbom=<path>` export.
  - **Go agent (`kova-go`)**: zero-dependency `-toolexec` AST hooks for `crypto/md5`, `crypto/sha1`, `crypto/sha256`, `crypto/sha512`, `crypto/hmac`, `crypto/aes`, `crypto/cipher`, `crypto/des`, `crypto/rc4`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ed25519`, and `crypto/tls`, plus `RecordTLSConnectionState`, JWT `header.alg`, `IAST_CBOM_OUTPUT` on `Shutdown()`, and `WriteCBOM()`.
  - **Documentation**: added [docs/cbom.md](docs/cbom.md) and updated `docs/protocol.md`, `docs/dashboard.md`, and `README.md`.

## [0.3.0] - 2026-12-04

### Added
- **Modern API security rules across all 4 agents (`cors-misconfiguration` & `insecure-jwt`)**:
  - **`cors-misconfiguration` (CWE-942, `high`, blockable)**: detects untrusted cross-site `Origin` reflection or `'null'` origin paired with `Access-Control-Allow-Credentials: true` (`exploit`), plus wildcard `*` + credentials (`vulnerable`), while avoiding false positives on same-site SPA origins, localhost dev, and public `*` APIs without credentials.
  - **`insecure-jwt` (CWE-347, `critical`, blockable)**: library-agnostic runtime detection on accepted (`2xx`/`3xx`) responses for `alg: "none"`, empty signatures, attacker-controlled `jwk`/`jku`/`x5u`/`kid` headers (`exploit`), and cryptographically verified weak HMAC secrets (`vulnerable`), with zero third-party deps and automatic raw-token redaction.
  - Added 22 shared cross-language conformance vectors (`spec/vectors/cors-misconfiguration.json` & `spec/vectors/insecure-jwt.json`), collector rule metadata, and remediation guides for Python, Node.js, Java, and Go in the dashboard.
- **Optional built-in dashboard authentication (`IAST_SERVER_PASSWORD` / `--password`)**:
  - Disabled by default for zero-friction local dev; when enabled, protects all dashboard read, triage, policy, webhook, export, and SSE stream endpoints while keeping agent endpoints (`POST /api/findings`, `POST /api/routes`, `POST /api/hits`, `GET /api/policy`) independently authenticated via `--token`.
  - Opaque 256-bit session tokens stored only as SHA-256 hashes in SQLite (schema v12) with instant server-side revocation on logout and automatic invalidation on password rotation, `HttpOnly`/`SameSite=Lax` cookies (auto-`Secure` behind HTTPS), per-session `X-Kova-CSRF` tokens, `pbkdf2:sha256` hash support (`kova-server --hash-password`), sliding-window `429` brute-force rate limiting, and a frosted-glass **Sign in** screen + **Sign out** control in the dashboard.
- **Real-time webhooks in `kova-server` & Dashboard Alerts UI**:
  - Native **Slack** (Block Kit), **Discord** (Embeds), **Microsoft Teams** (Adaptive Cards v1.4), and **Generic JSON** webhooks signed with **HMAC-SHA256** (`X-Kova-Signature-256`, `X-Kova-Event`, `X-Kova-Delivery`, `X-Kova-Timestamp`; schema in `spec/protocol/webhook.schema.json`).
  - Trigger filtering (`finding.new`, `attack.exploited`, `attack.blocked`), minimum severity (`critical`/`high`/`medium`/`low`), app & environment (`IAST_ENV`) scoping, per-finding anti-spam cooldowns, async non-blocking delivery queue with 5xx retry, delivery history log, and live **Test** ping from the new Dashboard **Alerts** tab.
  - Hardened by default: SSRF & DNS-rebinding defense (blocks loopback/private/link-local/cloud-metadata IPs unless `--allow-private-webhooks` / `IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS=1`), no HTTP redirects, mention/markdown sanitization for untrusted payloads, secret & URL token redaction in API responses, plus CLI/env seeding (`IAST_SERVER_WEBHOOK_URL`, `IAST_SERVER_PUBLIC_URL`).
- **Production controls & live hot-reload policies (all 4 agents + collector + dashboard)**:
  - **Granular per-rule RASP blocking (`IAST_UNBLOCK_RULES` & `IAST_BLOCK_RULES`)**: all blockable exploit rules default to blocked in `block` mode; remove individual rules from blocking via env or live policy while keeping detection & reporting active.
  - **Path exclusions (`IAST_EXCLUDE_PATHS`)**: linear-time ReDoS-safe wildcard (`*`) glob patterns (e.g. `/health,/metrics,/static/*`) skip request instrumentation completely across Python, Node.js, Java, and Go (including AWS Lambda).
  - **Deployment tags (`IAST_ENV`, `IAST_RELEASE`)**: attached to findings and discovered routes, persisted in SQLite (schema v10), filterable in `/api/findings`, `/api/summary`, `/api/export` (SARIF/CSV/JSON), and surfaced across the Vue 3 dashboard.
  - **Live hot-reload policies (`GET /api/policy`, `PUT`/`DELETE /api/policy/<service>`, Dashboard **Protection** tab)**: global (`*`) and per-app overrides with `ETag` / `304 Not Modified`, Bearer token auth, fail-open background polling (`IAST_POLICY_POLL_SECONDS`, default `30`s / `0` in FaaS), and CRaC/SnapStart lifecycle support in Java.
- **README performance documentation**: added **Low latency & overhead** section detailing design principles and per-request latency estimates across Python, Node.js, Java, and Go.

## [0.2.0] - 2026-12-02

### Added
- **Multi-language foundation (Phase 0)**:
  - Language-agnostic collector telemetry protocol & JSON Schemas (`spec/`), `language` attribution in SQLite/API (`#1`).
  - Multi-language dashboard filters, language/framework badges, and language-aware remediation guides (`#2`, `#17`).
  - Shared cross-language detection conformance suite (`spec/vectors/*.json`, 114 vectors across 16 rules) (`#3`, `#18`).
- **Node.js / TypeScript agent (Phase 1 — `@kova/agent`)**:
  - Zero-dependency runtime bootstrap (`kova-node`, CJS `--require`, ESM `--import`), `AsyncLocalStorage` context propagation, SARIF 2.1.0 export, and async collector telemetry (`#4`, `#19`).
  - Express (v4/v5), Fastify, Koa, NestJS, and `node:http` integrations with route discovery and response checks (`#5`, `#20`).
  - Core sinks & detectors including SQL, NoSQL, LDAP, commands, files, SSRF (with redirect hops), templates, ReDoS, XML, deserialization, and Prototype Pollution (`#6`, `#21`).
  - Express & Fastify demo apps, E2E suite in report/block modes, CI Node 20/22 matrix, and `docs/agent-node.md` (`#7`, `#22`).
- **Java / JVM agent (Phase 2 — `kova-agent.jar`)**:
  - Single shaded `-javaagent` JAR (Java 11+, relocated ByteBuddy, self-contained JSON), `ThreadLocal` + async `Snapshot` propagation, SARIF 2.1.0, and CI JDK 17/21 matrix (`#8`, `#23`).
  - Jakarta & Javax Servlet, Spring Boot/MVC (`DispatcherServlet`, `RequestMappingHandlerMapping`), Spring WebFlux, JAX-RS, and Micronaut hooks (`#9`, `#24`).
  - Core detectors & ByteBuddy sink transformers (JDBC/JPA, `JdbcTemplate`, `ProcessBuilder`, `Files`, `URL`/`HttpRequest`, `ObjectInputStream`, SnakeYAML, JNDI/LDAP, SpEL, XXE, `MessageDigest`) passing all applicable conformance vectors (`#10`, `#25`).
  - Unmodified Spring Boot 3 demo app, live `-javaagent` E2E verification in CI, bootstrap classloader hardening, and `docs/agent-java.md` (`#11`, `#26`).
- **Serverless & AWS Lambda support (Phase 3)**:
  - Freeze-safe synchronous telemetry flush (`IAST_FLUSH_ON_REQUEST`, `IAST_FLUSH_TIMEOUT_MS`), automatic FaaS detection (AWS Lambda, Cloud Run, Cloud Functions, Azure Functions), auto-service naming, and `/tmp` output defaults across Python, Node.js, Java, and Go (`#27`, `#35`).
  - Zero-code AWS Lambda HTTP adapters for Python & Node.js (API Gateway v1/v2, Function URLs, ALB, `kova-lambda-wrapper`) (`#28`, `#36`) and Java (`RequestHandler` ByteBuddy hook + CRaC/SnapStart lifecycle hooks) (`#29`, `#37`).
  - Reproducible Lambda Layer ZIP builder (`serverless/build-layers.py`), SAM/Terraform/CDK IaC examples, CI Layer E2E suite, and `docs/serverless.md` (`#30`, `#38`).
- **Go agent (Phase 4 — `kova-go`)**:
  - Zero-dependency Go 1.22+ runtime SDK and compile-time `-toolexec` AST instrumentation CLI (`kova-go build`/`run`/`test`/`sarif`) with `//line` preservation and `GOOS=linux GOARCH=amd64 CGO_ENABLED=0` cross-compilation (`#12`, `#39`).
  - `net/http` (Go 1.22+ patterns), Gin, Echo, Chi, Fiber, and AWS Lambda Go (`aws-lambda-go` / `provided.al2023`) integrations with route discovery and whole-response checks (reflected XSS incl. gzip, open redirect, insecure cookies) (`#13`, `#40`).
  - Go detectors & sinks (`database/sql/driver` wrapper, `os/exec`, `os` files, 3-layer SSRF + `DialContext` DNS-rebinding & IPv6 NAT64/6to4/Teredo defense, `text/template` & `html/template`, `crypto/md5`/`sha1`, `encoding/gob`, RE2-aware `regexp`, MongoDB BSON, LDAP, XXE) passing 104/104 applicable shared conformance vectors (`#14`, `#41`).
  - Runnable `net/http`, Gin, and AWS Lambda Go demo apps, CI Go 1.22/1.23 matrix, and `docs/agent-go.md` (`#15`, `#42`).
- **Distribution, Docker & Release automation**:
  - Official `Dockerfile` for `kova-server` (with `IAST_SERVER_HOST`, `IAST_SERVER_PORT`, and `IAST_SERVER_ALLOWED_HOSTS` env vars) and multi-language `docker-compose.yml` playground (`--profile demo`).
  - Automated GitHub Releases workflow (`.github/workflows/release.yml`) publishing `kova-agent.jar`, prebuilt `kova-go` binaries, Python/Node/Java AWS Lambda Layer ZIPs, Python wheel/sdist, `@kova/agent` tarball, GHCR `kova-server` container image, and `SHA256SUMS`.
- **Open-source governance & documentation**:
  - `LICENSE` (MIT), `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue/PR templates, and streamlined per-stack quick-start guides across Java, Node.js, Python, Go, and Serverless.

## [0.1.0] - Initial Python Release

### Added
- Zero-dependency Python IAST + RASP agent (`iast_agent/`) supporting Flask, Django (WSGI & ASGI), FastAPI/Starlette, and WSGI across 16 OWASP vulnerability classes.
- Self-contained collector & Vue 3 dashboard (`kova-server`) with SQLite persistence, twin-folding, triage propagation, endpoint coverage, interactive attack-surface SVG map, live SSE feed, and SARIF 2.1.0 / CSV / JSON exports.
