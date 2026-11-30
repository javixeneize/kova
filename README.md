<p align="center">
  <img src="dashboard/public/kova-icon.png" alt="Kova" width="120" height="120">
</p>

<h1 align="center">Kova</h1>

<p align="center">
  <strong>Find the flaws. Stop the attacks.</strong><br>
  Runtime IAST + RASP for web applications — zero code changes, single-file collector, SARIF 2.1.0 for CI.
</p>

<p align="center">
  <a href="https://github.com/javixeneize/kova/actions/workflows/ci.yml"><img src="https://github.com/javixeneize/kova/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0f766e" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?logo=python&logoColor=white" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/node.js-18%2B-339933?logo=nodedotjs&logoColor=white" alt="Node.js 18+">
  <img src="https://img.shields.io/badge/java-11%2B-ed8b00?logo=openjdk&logoColor=white" alt="Java 11+">
  <img src="https://img.shields.io/badge/mode-IAST%20%2B%20RASP-4f3fe8" alt="IAST + RASP">
  <img src="https://img.shields.io/badge/rules-16%2B%20OWASP%20classes-be123c" alt="16+ vulnerability classes">
  <img src="https://img.shields.io/badge/export-SARIF%202.1.0%20%7C%20CSV%20%7C%20JSON-047857" alt="SARIF CSV JSON">
  <img src="https://img.shields.io/badge/dependencies-zero%20runtime%20deps-22b8d9" alt="Zero runtime agent dependencies">
</p>

<p align="center">
  <a href="#iast-vs-rasp">IAST vs RASP</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#attach-agent">Attach to your app</a> ·
  <a href="#dashboard">Dashboard</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#what-it-catches">Detection rules</a> ·
  <a href="#ci">CI / SARIF</a> ·
  <a href="#docs">Docs</a>
</p>

---

**Kova is a security tool for web apps that works from the inside.** Its agent runs in your app's own
process, with no code changes and zero third-party agent dependencies, and watches every request the app serves. It does two jobs:

- 🔍 **It finds vulnerabilities (IAST).** When a request's value reaches a dangerous call (an SQL query, a shell command, a file path, an outgoing URL, a template...), Kova checks whether the code lets that value change what runs, and tells you where the flaw is and how to fix it.
- 🛡️ **It stops attacks (RASP).** When a request carries a payload that would change what runs, the agent blocks it before the call executes, and the request gets a `403`.

A self-contained collector and dashboard bring it all together: every app, its open vulnerabilities, the attacks on it, the endpoints your tests really exercised, an attack-surface map, and a live stream.

> **About the name:** *Kova* comes from **Finnish**, where it means *hard, tough, solid, resilient* — the goal of hardening web applications from the inside so runtime attacks break against them instead of breaking in.

<p align="center">
  <img src="docs/images/applications.png" alt="Kova's home: every app, its open vulnerabilities and the attacks on it" width="900">
</p>

## ✨ Why Kova

- 🔍 **It sees what really runs.** No guessing from static source code: Kova inspects the actual SQL, command, file path, XML, pickle, or URL your app is about to execute, with the request's values already in it.
- 🎯 **Flaw or attack, told apart.** A harmless value reaching unsafe code is a *vulnerability* to fix. A malicious payload that alters syntax or target is an *attack* — and in `block` mode it never gets to run.
- 🧩 **Zero code changes.** Set one environment variable (`JAVA_TOOL_OPTIONS`, `NODE_OPTIONS`, or `PYTHONPATH`) and start your app normally — or pass the runtime flag / CLI wrapper in local dev and CI.
- 📊 **Everything in one place.** Multi-app overview, vulnerability triage with notes, attack history, route execution coverage, interactive endpoint-to-sink SVG map, and live SSE feed.
- 🧹 **Numbers you can trust.** A vulnerability counts once (with its attacks folded in), attacks keep a 30-day history, and triage decisions on code apply consistently to its attacks.
- 🔒 **Safe by design.** Sensitive headers, cookies, password/token parameters, and inline `Bearer`/`Basic` tokens are scrubbed before leaving the process; agent errors never crash your app.

<a id="iast-vs-rasp"></a>
## ⚖️ Vulnerabilities (IAST) vs. Attacks (RASP)

Kova covers two distinct jobs using the same in-process agent, and the dashboard separates them into
its **Vulnerabilities** and **Attacks** views.

### 🔍 Vulnerabilities — IAST (finding flaws in your code)

- **What it detects:** unsafe data flows where request input reaches a dangerous sink without proper
  parameterization or validation (for example, `GET /users?name=alice` concatenated into an SQL string,
  or a cookie set without `HttpOnly`). You do **not** need attack payloads — normal browsing or your
  existing integration tests are enough.
- **Where to use it:** local development, QA, staging, and CI pipelines (with SARIF 2.1.0 and
  `--fail-on`).
- **In the dashboard:** the **Vulnerabilities** tab shows one folded row per code flaw (even if both
  benign and malicious requests hit it), with remediation guides, triage (*Open / Fixed / False
  positive / Accepted risk*), endpoint coverage, and the attack-surface map.
- **Zero disruption:** benign traffic and posture findings (`weak-hash`, `insecure-cookie`,
  `vulnerable` code paths) are **never blocked**, even in `block` mode.

### 🛡️ Attacks — RASP (detecting & stopping exploits at runtime)

- **What it detects:** requests carrying an **active exploit payload** that alters syntax or target
  (`' OR '1'='1`, `../../etc/passwd`, `;id`, SSRF to cloud metadata IPs, SpEL/SSTI, reflected XSS,
  off-site open redirects).
- **Agent modes (`IAST_MODE`):**

| Mode | What the agent does on an exploit | HTTP response | Dashboard (**Attacks** tab) |
|---|---|---|---|
| `IAST_MODE=report` *(default)* | Observes and reports only — does **not** alter execution | App's normal response (`200`/`302`/…) | Recorded as **Exploited** (got through) |
| `IAST_MODE=block` *(RASP)* | Aborts the dangerous call **before** it executes | `403 Forbidden by Kova RASP` | Recorded in green as **Blocked** |

- **Operational notes:**
  - Agents read `IAST_MODE` at startup — restart your app process after switching between `report` and
    `block`.
  - If an attack previously ran under `report` mode and is later blocked under `block` mode, Kova
    keeps both counts so you see how many attempts got through versus how many were stopped.

<a id="quick-start"></a>
## ⚡ Quick start

Two minutes, from this repository (requires **Python 3.9+**):

```sh
pip install -e ".[server]"     # 1. install Kova (agent + collector)
kova-server                    # 2. start the collector on http://localhost:8800 (persists to ./iast.db)
```

**3.** Run a demo app under the agent. It sends two requests: one picks a harmless filename, the other tries path traversal:

```sh
kova --collector http://localhost:8800 --service rules-demo -- \
  python tests/fixtures/rules_app.py "GET /file?name=hello.txt" "GET /file?name=../secret.txt"
```

```text
[kova] 2 finding(s). SARIF: iast-findings.sarif
  HIGH     path-traversal (vulnerable) at tests/fixtures/rules_app.py:36: query 'name' reached open
  HIGH     path-traversal (attack) at tests/fixtures/rules_app.py:36: query 'name' reached open
```

**4.** Open `http://localhost:8800`: `rules-demo` shows one open path traversal in `GET /file` and one attack that got through. 💥

**5.** Enable RASP blocking (`--mode block`) and try again. The attack now returns `403`, and the dashboard records it as **Blocked** 🛡️:

```sh
kova --mode block --collector http://localhost:8800 --service rules-demo -- \
  python tests/fixtures/rules_app.py "GET /file?name=../secret.txt"
```

**Your own app?** Put `kova` in front of whatever starts it, then use the app, run your integration tests, or point a scanner at it:

```sh
kova --collector http://localhost:8800 --service shop -- python -m uvicorn main:app --port 8000
```

> 👉 [docs/testing.md](docs/testing.md) has copy-pasteable walkthroughs for Python, Node.js, and Java demos, live `curl` examples, and the full test suite.

<a id="attach-agent"></a>
## 🔌 Attach Kova to your app

**No code changes, and no need to change how you start your app.** Start the collector once
(`kova-server` on `http://localhost:8800`), set one environment variable for your runtime, and run
your application completely normally.

| Stack | Set this environment variable | Start your app normally |
|---|---|---|
| ☕ **Java / JVM** | `JAVA_TOOL_OPTIONS="-javaagent:/opt/kova/kova-agent.jar"` | `java -jar myapp.jar` *(or Spring Boot, Tomcat, Gradle)* |
| 🟩 **Node.js / TS** | `NODE_OPTIONS="--require /opt/kova/agents/node/register.cjs"` *(or `--import .../register.mjs` for ESM)* | `npm start`, `yarn start`, `pnpm start` *(or `node`, `pm2`, `tsx`)* |
| 🐍 **Python** | `PYTHONPATH="/opt/kova/iast_agent/bootstrap"` | `python app.py` *(or `uvicorn`, `gunicorn`, `flask`)* |

Shared settings across all agents:
- `IAST_COLLECTOR=http://localhost:8800` — collector URL for findings, routes, and hits
- `IAST_SERVICE=myapp` — application name shown in the dashboard
- `IAST_MODE=report` *(default)* or `block` *(RASP HTTP `403` on confirmed exploits)*
- `IAST_ENABLED=0` — instant kill-switch to turn Kova off without changing your deployment

### ☕ Java / JVM (Spring Boot / MVC, WebFlux, Servlet, Tomcat, Jetty)

Build the single shaded JAR once (`mvn -f agents/java/pom.xml package` → `agents/java/target/kova-agent.jar`),
set `JAVA_TOOL_OPTIONS`, and start your app normally:

```sh
export JAVA_TOOL_OPTIONS="-javaagent:/opt/kova/kova-agent.jar"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="myapp"
export IAST_MODE="report"   # or "block"

java -jar myapp.jar
```

*(If you already use `JAVA_TOOL_OPTIONS`, append to it: `JAVA_TOOL_OPTIONS="$JAVA_TOOL_OPTIONS -javaagent:/opt/kova/kova-agent.jar"`. Prefer a one-liner? Pass `-javaagent` **before** `-jar`: `java -javaagent:/opt/kova/kova-agent.jar=collector=http://localhost:8800,service=myapp -jar myapp.jar`.)*

Full Java guide (Spring Boot, Maven/Gradle test integration, Docker/K8s, CI): [docs/agent-java.md](docs/agent-java.md).

### 🟩 Node.js / TypeScript (Express, Fastify, Koa, NestJS, SSR servers)

Set `NODE_OPTIONS` pointing at `agents/node/` (zero runtime dependencies) and start your app with
`npm`, `yarn`, `pnpm`, `node`, `pm2`, or `tsx`:

```sh
# CommonJS (for native ESM use: --import /opt/kova/agents/node/register.mjs)
export NODE_OPTIONS="--require /opt/kova/agents/node/register.cjs"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="myapp"
export IAST_MODE="report"   # or "block"

npm start                   # or yarn start / pnpm start / node server.js
```

*(If you already set `NODE_OPTIONS`, append to it. Prefer an explicit flag or CI launcher? Run `node --require /opt/kova/agents/node/register.cjs server.js`, or `kova-node --fail-on high --sarif kova.sarif -- node server.js` in CI.)*

Full Node.js guide (Express/Fastify/Koa/NestJS, TypeScript source maps, Docker/K8s, CI): [docs/agent-node.md](docs/agent-node.md).

### 🐍 Python (Flask, FastAPI / Starlette, Django, Gunicorn)

Point `PYTHONPATH` at `iast_agent/bootstrap` so Python loads Kova automatically via `sitecustomize.py`,
and start your app normally:

```sh
export PYTHONPATH="/opt/kova/iast_agent/bootstrap"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="myapp"
export IAST_MODE="report"   # or "block"

gunicorn -w 4 app:app       # or python app.py / uvicorn main:app / python manage.py runserver
```

*(For local runs or CI with `--fail-on` and automatic SARIF export, you can also use the optional CLI launcher after `pip install -e .`: `kova --collector http://localhost:8800 --service myapp -- python -m uvicorn main:app`.)*

Full Python guide (settings, WSGI, Docker/K8s, CI): [docs/agent.md](docs/agent.md).

> **Scope note:** Kova instruments **backend services and server-side SSR / BFF layers** (Express, Fastify, Spring Boot, Django, FastAPI, Next.js/Nuxt server routes, etc.). Client-side browser SPA / DOM execution (DOM XSS, `innerHTML`, `localStorage`) is out of scope. **Go** (Phase 3) and native **Serverless / AWS Lambda & Cloud Functions** (Phase 4) are tracked in the [multi-language roadmap](https://github.com/javixeneize/kova/issues/16).

<a id="dashboard"></a>
## 🖼️ A look around

<table>
  <tr>
    <td width="50%"><img src="docs/images/overview.png" alt="An app's overview"><br><sub><b>App overview:</b> open vulnerabilities by severity, attack history over time, and top issues to fix first.</sub></td>
    <td width="50%"><img src="docs/images/vulnerability.png" alt="A vulnerability's detail"><br><sub><b>Vulnerability detail:</b> input → code → sink flow, highlighted evidence, remediation guide, triage, and call stack.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/images/endpoints.png" alt="Endpoint coverage table"><br><sub><b>Endpoint coverage:</b> every discovered route, request counts, open vulnerabilities, attacks, and unexercised routes.</sub></td>
    <td width="50%"><img src="docs/images/map.png" alt="Attack surface map"><br><sub><b>Attack surface map:</b> interactive endpoint-to-sink graph with state coloring and portable SVG export.</sub></td>
  </tr>
</table>

See every page, filter, keyboard shortcut, and REST endpoint in [docs/dashboard.md](docs/dashboard.md).

<a id="how-it-works"></a>
## 🧠 How it works, in 30 seconds

```text
 request ──▶ your app + agent ──▶ db.execute("… WHERE name = 'alice'")         ⚠️ vulnerable: fix it
                              ──▶ db.execute("… WHERE name = '' OR '1'='1'")  🚫 attack: blocked, 403
                    │
                    └── findings · attacks · routes · request counts ──▶ collector ──▶ dashboard
```

1. **Injection**: `kova` puts `iast_agent/bootstrap` first on `PYTHONPATH`; Python runs `sitecustomize.py` automatically before your app imports anything.
2. **Request context**: framework hooks (Flask, Django, Starlette/FastAPI, or WSGI) record query params, path params, form/multipart fields, uploaded filenames, JSON, XML, cookies, and headers — without eagerly consuming the body stream.
3. **Sink inspection**: right before a dangerous call runs, Kova checks whether any request value reached it and whether it altered syntax or destination. In `block` mode, exploits raise before execution and return `403`.
4. **Telemetry**: findings, discovered routes, and per-route request counts stream asynchronously to `kova-server` (SQLite + live SSE dashboard) and optionally to JSONL + SARIF 2.1.0.

Read the complete architecture, twin-folding model, and triage lifecycle in [docs/how-it-works.md](docs/how-it-works.md).

<a id="what-it-catches"></a>
## 🛡️ What it catches

Kova ships with **16 built-in rules** covering major OWASP Top 10 injection, server-side, deserialization, and response flaws:

| Category | Rules |
|---|---|
| **Injection** | SQL injection (SQLite, PostgreSQL, MySQL/MariaDB) · NoSQL injection (MongoDB) · LDAP injection (`ldap3`) · OS command & argument injection (`subprocess`, `os.system`, `asyncio`) · Code injection (`eval`/`exec`) · Template injection (Jinja2 SSTI) |
| **Server-side & files** | Path traversal (`open`, `pathlib`, `os.remove`/`unlink`, `send_file`) · SSRF (`urllib`, `http.client`/`requests`, `httpx`, `aiohttp` + redirect & IPv6 NAT64/6to4/Teredo checks) · XML external entities (`lxml`, `xml.sax`) |
| **Data & DoS** | Insecure deserialization (`pickle.loads`/`load`, unsafe `yaml.load`) · Regex injection / ReDoS (`re`) |
| **Responses & crypto** | Reflected XSS (including gzip/deflate HTML responses) · Open redirect · Weak hashing (`md5`/`sha1`) · Insecure cookies (`HttpOnly`, `SameSite`, `Secure`) |

Full table of sinks, CWE IDs, attack vs. vulnerable criteria, and known limits: [docs/agent.md#what-it-detects](docs/agent.md#what-it-detects).

<a id="ci"></a>
## 🤖 CI & GitHub Code Scanning

Run your existing integration test suite through `kova` to fail builds on serious runtime vulnerabilities and upload **SARIF 2.1.0** alerts straight to GitHub's Security tab:

```sh
kova --fail-on high --sarif kova.sarif -- python -m pytest tests/integration
```

A ready-to-use GitHub Actions workflow snippet, Docker/Kubernetes setup, and pre-fork (`gunicorn`) notes are in [docs/agent.md](docs/agent.md#in-ci).

## 🔌 Agents & stack coverage

Kova's collector API is language-agnostic — all agents stream findings, routes, and hits to the same dashboard and validate against the same conformance test suite (`spec/vectors/`):

| Agent | Startup (zero code changes) | Frameworks & runtime coverage |
|---|---|---|
| ☕ **[Java / JVM](docs/agent-java.md)** (`agents/java/`) | `JAVA_TOOL_OPTIONS="-javaagent:kova-agent.jar"` *(or `-javaagent` flag)* | Spring Boot / MVC, Spring WebFlux, Jakarta & Javax Servlet (Tomcat/Jetty/Undertow), JAX-RS, Micronaut · JDBC, `JdbcTemplate`, JPA/Hibernate, `ProcessBuilder`, `Files`, `HttpClient`, `ObjectInputStream`, SnakeYAML, JNDI/LDAP, SpEL, XXE, `MessageDigest` |
| 🟩 **[Node.js / TypeScript](docs/agent-node.md)** (`agents/node/`) | `NODE_OPTIONS="--require .../register.cjs"` *(or `--import` ESM / `kova-node`)* | Express (v4/v5), Fastify, Koa (`@koa/router`), NestJS, `node:http`/`https` · `pg`, `mysql2`, `sqlite3`, `better-sqlite3`, `mssql`, Sequelize, TypeORM, Prisma raw, `mongodb`, Mongoose, `ldapjs`, `child_process`, `fs`, `fetch`/`axios`/`got`, `vm`, `ejs`/`pug`/`handlebars`/`nunjucks`, `js-yaml`, `lodash` (+ Prototype Pollution) |
| 🐍 **[Python](docs/agent.md)** (`iast_agent/`) | `PYTHONPATH=.../iast_agent/bootstrap` *(or `kova -- ...` CLI)* | Flask, Django (WSGI & ASGI), FastAPI, Starlette, WSGI · `sqlite3`, `psycopg`, `psycopg2`, `asyncpg`, `PyMySQL`, `mysqlclient`, `mysql-connector-python`, `aiomysql`, `pymongo`, `ldap3`, `requests`/`httpx`/`aiohttp`, `lxml`/`xml.sax`, `Jinja2`, `pickle`, `PyYAML` |

<a id="docs"></a>
## 📚 Docs

| Guide | What you'll find |
|---|---|
| 🧠 [How it works](docs/how-it-works.md) | Architecture, request context, sink analysis, vulnerability vs. attack counting, triage lifecycle, and route coverage |
| 🐍 [The Python agent](docs/agent.md) | Every startup mode (CLI, Docker, Kubernetes, CI/GitHub Actions, WSGI), settings, supported libraries, 16-rule matrix, and known limits |
| 🟩 [The Node.js agent](docs/agent-node.md) | `kova-node`, `NODE_OPTIONS` (CJS & ESM), Docker/Kubernetes, Express/Fastify/Koa/NestJS coverage, Prototype Pollution, and GitHub Actions SARIF |
| ☕ [The Java agent](docs/agent-java.md) | `-javaagent`, `JAVA_TOOL_OPTIONS`, Docker/Kubernetes, Maven/Gradle, Spring Boot/Servlet/WebFlux coverage, JNDI/SpEL/deserialization, and GitHub Actions SARIF |
| 📊 [The collector & dashboard](docs/dashboard.md) | Running `kova-server`, reverse-proxy & security hardening, every dashboard view, export formats, and complete REST/SSE API reference |
| 🧪 [Testing & demos](docs/testing.md) | Hands-on demo apps for every rule, live `curl` walkthroughs, running the test suite, and troubleshooting |
| 🛰️ [The agent protocol](docs/protocol.md) | How every agent, in any language, reports findings, routes and request counts to the collector, with JSON Schemas |
| 🎯 [Conformance vectors](docs/conformance.md) | Shared cross-language detection test suite (`spec/vectors/`) every Kova agent validates against |

## 🗂️ Project layout

```text
kova/
├── iast_agent/        Python IAST + RASP agent (zero third-party dependencies)
│   ├── bootstrap/     sitecustomize.py loaded automatically via PYTHONPATH
│   ├── detection/     Syntax & safety classifiers (SQL, shell, path, URL, regex, XXE, pickle, NoSQL, LDAP, SSTI)
│   ├── sinks/         Runtime hooks on dangerous calls (DB, HTTP, files, commands, XML, deserialize, templates, hashes)
│   └── frameworks/    Flask, Django, Starlette/FastAPI integrations & body/response helpers
├── agents/
│   ├── node/          Node.js / TypeScript IAST + RASP agent (@kova/agent, zero runtime dependencies)
│   └── java/          Java / JVM IAST + RASP agent (shaded kova-agent.jar + Spring Boot 3 demo)
├── iast_server/       Collector & dashboard server (Flask + SQLite)
│   └── static/        Pre-built dashboard bundle (runs without Node)
├── dashboard/         Dashboard source (Vue 3, Vite, Tailwind CSS)
├── spec/              Language-agnostic protocol JSON Schemas & shared conformance test vectors
├── tests/             Automated test suite + vulnerable fixture apps
├── docs/              Guides and dashboard screenshots
└── examples/          Helper script for driving the iast-demo Flask app
```

The CLI commands are `kova`, `kova-node`, and `kova-server`; the Python packages keep their module names `iast_agent` and `iast_server`.

## 📄 License & Community

- **License**: [MIT](LICENSE) (third-party attributions, including shaded Apache-2.0 ByteBuddy in `kova-agent.jar`, are listed in [NOTICE](NOTICE)).
- **Security**: please report vulnerabilities in Kova itself privately via [SECURITY.md](SECURITY.md).
- **Contributing**: see [CONTRIBUTING.md](CONTRIBUTING.md), our [Code of Conduct](CODE_OF_CONDUCT.md), and the [Changelog](CHANGELOG.md).
