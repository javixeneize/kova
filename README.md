<p align="center">
  <img src="dashboard/public/kova-icon.png" alt="Kova" width="110" height="110">
</p>

<h1 align="center">Kova</h1>

<p align="center">
  <strong>Find the flaws. Stop the attacks.</strong><br>
  Zero-code runtime <strong>IAST + RASP + CBOM</strong> for Java, Node.js, Python, and Go web apps &amp; AWS Lambda — single-file collector, live dashboard, SARIF 2.1.0 &amp; CycloneDX 1.6 for CI.
</p>

<p align="center">
  <a href="https://github.com/javixeneize/kova/actions/workflows/ci.yml"><img src="https://github.com/javixeneize/kova/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0f766e" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/java-11%2B-ed8b00?logo=openjdk&logoColor=white" alt="Java 11+">
  <img src="https://img.shields.io/badge/node.js-18%2B-339933?logo=nodedotjs&logoColor=white" alt="Node.js 18+">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/go-1.22%2B-00add8?logo=go&logoColor=white" alt="Go 1.22+">
  <img src="https://img.shields.io/badge/rules-18%2B%20OWASP-be123c" alt="18+ OWASP rules">
  <img src="https://img.shields.io/badge/deps-zero%20runtime-22b8d9" alt="Zero runtime agent dependencies">
</p>

<p align="center">
  <a href="#iast-vs-rasp">IAST vs RASP</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#attach-agent">Attach an agent</a> ·
  <a href="#dashboard">Dashboard</a> ·
  <a href="#what-it-catches">Rules & CI</a> ·
  <a href="#performance">Low latency</a> ·
  <a href="#docs">Docs</a>
</p>

---

**Kova watches your web apps from inside the running process** — with zero code changes and zero third-party agent dependencies. It sees the actual SQL queries, shell commands, file paths, outgoing URLs, templates, and HTTP responses your code executes, scrubs secrets before sending telemetry, and fails open so it never crashes your app.

> *Kova* means *hard, resilient* in Finnish — hardening web apps from the inside so attacks break against them instead of breaking in.

<p align="center">
  <img src="docs/images/applications.png" alt="Kova's home: every app, its open vulnerabilities and the attacks on it" width="900">
</p>

<a id="iast-vs-rasp"></a>
## ⚖️ Vulnerabilities (IAST) vs. Attacks (RASP)

One agent handles two distinct jobs, separated cleanly in the dashboard:

| Capability | What it detects | Where it shines | Blocking behavior |
|---|---|---|---|
| 🔍 **Vulnerabilities (IAST)** | Unsafe data flows reached by **normal traffic or tests** (e.g. `GET /users?name=alice` interpolated into SQL, or a missing `HttpOnly` cookie) — no attack payloads needed. | Local dev, QA, staging, CI (`--fail-on`, SARIF 2.1.0) | **Never blocks** benign traffic or posture rules (`weak-hash`, `insecure-cookie`). |
| 🛡️ **Attacks (RASP)** | Active **exploit payloads** that alter syntax or target (`' OR '1'='1`, `../../etc/passwd`, `;id`, cloud metadata SSRF, SpEL/SSTI, reflected XSS, open redirects). | Staging & runtime protection | Controlled by `IAST_MODE` below. |
| 🔐 **Runtime CBOM (CycloneDX 1.6)** | Actual **cryptographic algorithms, key sizes, modes, JWT `alg`s, and negotiated TLS cipher suites** executed at runtime, classified for **Post-Quantum (PQC)** readiness (`weak` / `quantum-vulnerable` / `quantum-safe`). | Crypto inventory, PQC migration, DORA / NIS2 compliance (`--cbom`, Dashboard **Crypto** tab) | Passive observation only (**never blocks**). |

| `IAST_MODE` | Behavior on a confirmed exploit | HTTP response | Dashboard (**Attacks** tab) |
|---|---|---|---|
| `report` *(default)* | Observes and reports only | App's normal response (`200`/`302`/…) | Recorded as **Exploited** |
| `block` *(RASP)* | Aborts the dangerous call **before** execution | `403 Forbidden by Kova RASP` | Recorded in green as **Blocked** |

> **Live policies without restarting:** In `block` mode, **all blockable exploit rules are enabled by default**, and you can toggle individual rules off (`unblock_rules`), switch modes, exclude noisy paths (`/health`, `/metrics`, `/static/*`), or flip the kill-switch live from the dashboard **Protection** tab (polled automatically every 30 s across Python, Node.js, Java, and Go). Deep dive: **[docs/how-it-works.md](docs/how-it-works.md)** & **[docs/dashboard.md](docs/dashboard.md)**.

<a id="quick-start"></a>
## ⚡ Quick start

### Option A — 1-command Docker playground *(all 4 stacks)*

```sh
# Collector + dashboard on http://localhost:8800, populated with Python, Node.js, Go & Java demos:
docker compose --profile demo up

# Or start only the collector & dashboard (persisting to a Docker volume):
docker compose up -d
```

### Option B — Local Python install

Requires **Python 3.9+** for the collector (`kova-server`):

```sh
# 1. Install and start the collector + dashboard on http://localhost:8800 (persists to ./iast.db)
pip install -e ".[server]"
kova-server

# 2. In another terminal, run a demo app (benign request + path traversal attack)
kova --collector http://localhost:8800 --service rules-demo -- \
  python tests/fixtures/rules_app.py "GET /file?name=hello.txt" "GET /file?name=../secret.txt"

# 3. Re-run with RASP blocking enabled (attack gets HTTP 403 and turns green as Blocked)
kova --mode block --collector http://localhost:8800 --service rules-demo -- \
  python tests/fixtures/rules_app.py "GET /file?name=../secret.txt"
```

Open **`http://localhost:8800`** to inspect the vulnerability, attack history, endpoint coverage, and attack-surface map. Prebuilt artifacts (`kova-agent.jar`, `kova-go` binaries, AWS Lambda Layer ZIPs, and container images) are published on **[GitHub Releases](https://github.com/javixeneize/kova/releases)**.

> 👉 Full hands-on demos for **Java (Spring Boot)**, **Node.js (Express/Fastify)**, **Python**, and **Go (`net/http`/Gin/Lambda)** + live `curl` examples: **[docs/testing.md](docs/testing.md)**.

<a id="attach-agent"></a>
## 🔌 Attach Kova to your app

Set one environment variable (or compile with `kova-go build` for Go) and run your app completely normally — no code changes required:

| Stack | Attach / build | Start normally | Guide |
|---|---|---|---|
| ☕ **Java / JVM** | `JAVA_TOOL_OPTIONS="-javaagent:/opt/kova/kova-agent.jar"` | `java -jar myapp.jar` *(Spring Boot, WebFlux, Servlet, JAX-RS, Micronaut)* | **[Java guide →](docs/agent-java.md)** |
| 🟩 **Node.js / TS** | `NODE_OPTIONS="--require /opt/kova/agents/node/register.cjs"` *(or `--import .../register.mjs`)* | `npm start`, `yarn`, `pnpm`, `node`, `pm2` *(Express, Fastify, Koa, NestJS)* | **[Node.js guide →](docs/agent-node.md)** |
| 🐍 **Python** | `PYTHONPATH="/opt/kova/iast_agent/bootstrap"` | `gunicorn`, `uvicorn`, `python app.py` *(Flask, FastAPI, Django, WSGI)* | **[Python guide →](docs/agent.md)** |
| 🐹 **Go** | `kova-go build -o myapp .` *(compile-time `-toolexec`, zero `go.mod` edits)* | `./myapp` *(`net/http`, Gin, Echo, Chi, Fiber, `aws-lambda-go`)* | **[Go guide →](docs/agent-go.md)** |

Shared agent environment variables:

```sh
export IAST_COLLECTOR="http://localhost:8800"   # collector URL
export IAST_SERVICE="myapp"                     # app name in the dashboard
export IAST_MODE="report"                       # "report" (IAST) or "block" (IAST + RASP)
# export IAST_ENV="production"                  # deployment environment tag (filterable in dashboard)
# export IAST_RELEASE="v1.4.2"                  # deployed version or commit SHA
# export IAST_UNBLOCK_RULES="reflected-xss"     # remove specific rules from blocking (all blocked by default)
# export IAST_EXCLUDE_PATHS="/health,/static/*" # skip noisy or latency-critical endpoints completely
# export IAST_ENABLED="0"                       # instant kill-switch without redeploying
```

> **Serverless / AWS Lambda?** Attach Kova's zero-dependency Lambda Layers (Python, Node.js, Java + SnapStart), cross-compile Go (`provided.al2023`) with `kova-go build`, or run on Cloud Run / Cloud Functions with automatic freeze-safe flush: **[Serverless & AWS Lambda guide →](docs/serverless.md)**.
>
> **Scope:** Kova instruments backend services, server-side SSR/BFF layers, and FaaS handlers across Java, Node.js, Python, and Go (client-side browser DOM/SPA is out of scope).

<a id="dashboard"></a>
## 🖼️ Dashboard

<table>
  <tr>
    <td width="50%"><img src="docs/images/overview.png" alt="An app's overview"><br><sub><b>App overview:</b> open vulnerabilities by severity, attack timeline, and top priorities.</sub></td>
    <td width="50%"><img src="docs/images/vulnerability.png" alt="A vulnerability's detail"><br><sub><b>Vulnerability detail:</b> source → code → sink flow, remediation guide, triage, and stack trace.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/endpoints.png" alt="Endpoint coverage table"><br><sub><b>Endpoint coverage:</b> discovered routes, hit counts, and unexercised blind spots.</sub></td>
    <td width="50%"><img src="docs/images/map.png" alt="Attack surface map"><br><sub><b>Attack surface map:</b> interactive endpoint-to-sink graph with SVG export.</sub></td>
  </tr>
  <tr>
    <td colspan="2" align="center"><img src="docs/images/cbom.png" alt="Runtime CBOM and Post-Quantum Cryptography (PQC) readiness dashboard" width="900"><br><sub><b>Runtime CBOM (CycloneDX 1.6):</b> live algorithms, key sizes, JWT algs, negotiated TLS cipher suites, and PQC readiness across Java, Node.js, Python &amp; Go.</sub></td>
  </tr>
</table>

Views, **Runtime CBOM (CycloneDX 1.6)** & PQC readiness, live hot-reload policies, **real-time webhooks** (Slack, Discord, Microsoft Teams, HMAC-SHA256 generic), exports (CSV/JSON/SARIF/CBOM), security hardening, and REST/SSE API: **[docs/dashboard.md](docs/dashboard.md)** & **[docs/cbom.md](docs/cbom.md)**.

<a id="what-it-catches"></a>
## 🛡️ Rules & CI

Kova ships with **18+ built-in OWASP rules** validated across all agents against a shared cross-language conformance suite ([`spec/vectors/`](spec/vectors)):

- **Injection:** SQL · NoSQL (MongoDB) · LDAP / JNDI · OS command & argument · Code (`eval`/`vm`) · Template (Jinja2, SpEL, EJS/Pug/Handlebars/Nunjucks)
- **Server-side & files:** Path traversal · SSRF (with redirect & IPv6 bypass checks) · XXE
- **Data & runtime:** Insecure deserialization (`pickle`, `ObjectInputStream`, unsafe YAML) · ReDoS · Prototype pollution (Node.js)
- **HTTP responses, APIs & crypto:** Reflected XSS (incl. gzip/deflate HTML) · Open redirect · **CORS misconfiguration** (reflected cross-site/`null` + credentials) · **Insecure JWT** (`alg: none`, unsigned, `jwk`/`jku`/`kid`, weak HMAC secrets) · Weak hashing (`md5`/`sha1`) · Insecure cookies

Run your integration tests in CI with `--fail-on`, upload **SARIF 2.1.0** straight to GitHub Code Scanning, and export a live **CycloneDX 1.6 CBOM**:

```sh
kova --fail-on high --sarif kova.sarif --cbom kova.cdx.json -- python -m pytest tests/integration
```

See the full rule matrix in **[docs/agent.md#what-it-detects](docs/agent.md#what-it-detects)** and GitHub Actions / Docker / Kubernetes examples in each agent guide.

<a id="performance"></a>
## 🚀 Low latency & overhead

Kova is built for **sub-millisecond overhead** in live traffic — lazy source extraction, substring fast-paths before tokenizing, linear-time `O(n)` regexes (tested against 50 KB hostile inputs), bounded body caps (256 KB request / 512 KB response), in-memory finding deduplication, and non-blocking async telemetry batching with strict fail-open guarantees.

| Scenario | Typical added latency | Notes |
|---|---|---|
| **Standard API request** *(JSON, no triggered sinks)* | **~0.01 – 0.1 ms** | Context binding only; sources stay lazy until a sink runs. |
| **Parameterized SQL query** (`?` / `$1`) | **~0.06 µs / query** | Fast-path skips tokenization when request input is absent from the SQL string. |
| **Concatenated SQL / sink inspection** | **~0.01 – 0.5 ms** | Linear lexical tokenization; stack-trace capture runs only once per unique finding. |
| **RASP `block` mode on HTML / gzip responses** | **~0.5 – 3 ms** | Buffers `text/html` up to 512 KB (decompressing `gzip`) to swap XSS for `403`. JSON, binaries, and streams pass unbuffered. |
| **AWS Lambda / FaaS** (`IAST_FLUSH_ON_REQUEST=1`) | **1 VPC RTT (~3 – 15 ms)** | Synchronous freeze-safe flush when sending new hits/findings; strictly capped by `IAST_FLUSH_TIMEOUT_MS` (fail-open). |
| **Process startup *(cold start only)*** | **Go ~0 ms · Py/Node ~20–80 ms · Java ~0.3–1 s** | Go rewrites at compile time (`kova-go build`); Java transforms classes once at JVM startup. |

> For lowest latency in production, keep `kova-server` in the same region/VPC and set `IAST_OUTPUT=/dev/null` to avoid local JSONL disk writes.

<a id="docs"></a>
## 📚 Documentation

| Guide | Topics |
|---|---|
| 🧠 [How it works](docs/how-it-works.md) | Architecture, request context, sink analysis, IAST vs. RASP, triage, and route coverage |
| ☕ [Java / JVM agent](docs/agent-java.md) | `JAVA_TOOL_OPTIONS`, `-javaagent`, Spring Boot / WebFlux / Servlet, Maven/Gradle, Docker/K8s, CI |
| 🟩 [Node.js / TS agent](docs/agent-node.md) | `NODE_OPTIONS` (CJS & ESM), `kova-node`, Express/Fastify/Koa/NestJS, source maps, Docker/K8s, CI |
| 🐍 [Python agent](docs/agent.md) | `PYTHONPATH`, `kova` CLI, Flask/FastAPI/Django/WSGI, 16-rule matrix, Docker/K8s, CI |
| 🐹 [Go agent](docs/agent-go.md) | `kova-go build` (`-toolexec`), `net/http`/Gin/Echo/Chi/Fiber, AWS Lambda Go, Docker/K8s, CI |
| ⚡ [Serverless & AWS Lambda](docs/serverless.md) | Lambda Layers (Python, Node.js, Java + SnapStart), Go `provided.al2023`, API Gateway v1/v2, ALB, Cloud Run, SAM/Terraform/CDK |
| 🔐 [Runtime CBOM (CycloneDX 1.6)](docs/cbom.md) | Live cryptographic inventory, PQC readiness (`weak` / `quantum-vulnerable` / `quantum-safe`), TLS cipher suites, `--cbom` export across all 4 agents |
| 📊 [Collector & dashboard](docs/dashboard.md) | `kova-server`, persistence (`iast.db`), auth & reverse proxy, views, exports, REST/SSE API |
| 🧪 [Testing & demos](docs/testing.md) | End-to-end Java, Node.js, Python, and Go demos, live `curl` commands, and test suites |
| 🛰️ [Agent protocol](docs/protocol.md) | Language-agnostic telemetry API & JSON Schemas (`spec/protocol/`) |
| 🎯 [Conformance suite](docs/conformance.md) | Cross-language detection vectors (`spec/vectors/`) |

## 📄 License & Community

- **License:** [MIT](LICENSE) (third-party attributions in [NOTICE](NOTICE)).
- **Security:** report vulnerabilities in Kova privately via [SECURITY.md](SECURITY.md).
- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md) (includes project layout & dev setup), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [CHANGELOG.md](CHANGELOG.md).
