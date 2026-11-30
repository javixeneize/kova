# 🧪 Testing & attaching Kova

Three things on this page: how to **attach Kova to your own app** (Python, Node.js, Java, or Go), how to
**exercise the bundled demo apps** by hand, and how to **run the automated test suites**. 🥊

**On this page:**
[Attach to your own app](#attach-your-app) ·
[Try it by hand](#try-it-by-hand) ·
[The test suite](#the-test-suite) ·
[Building the dashboard](#the-dashboard) ·
[Troubleshooting](#troubleshooting)

---

<a id="attach-your-app"></a>
## 🔌 Attach to your own app

Kova requires **no code changes and no changes to your start command**. Start the collector once in
one terminal:

```sh
pip install -e ".[server]"
kova-server                    # dashboard & collector on http://localhost:8800
```

Then set one environment variable for your stack (`JAVA_TOOL_OPTIONS`, `NODE_OPTIONS`, or `PYTHONPATH`)
plus `IAST_COLLECTOR` / `IAST_SERVICE`, and run your app completely normally.

> **IAST (`report`) vs. RASP (`block`):**
> - `IAST_MODE=report` *(default)* — **IAST only**: reports vulnerabilities and attacks without
>   blocking requests (attacks appear as **Exploited** in the dashboard).
> - `IAST_MODE=block` — **IAST + RASP**: blocks confirmed exploits before the sink runs, returns
>   HTTP `403`, and marks them as **Blocked**. Harmless values and posture rules (`weak-hash`,
>   `insecure-cookie`) are never blocked. Restart your app after changing `IAST_MODE`.
> - `IAST_ENABLED=0` — disables Kova instantly without changing your deployment.

### ☕ Java / JVM (Spring Boot / MVC, WebFlux, Jakarta/Javax Servlet)

Build the single shaded agent JAR once:

```sh
mvn -B -f /path/to/kova/agents/java/pom.xml package
# Produces /path/to/kova/agents/java/target/kova-agent.jar
```

Set `JAVA_TOOL_OPTIONS` and start your app normally:

```sh
export JAVA_TOOL_OPTIONS="-javaagent:/path/to/kova/agents/java/target/kova-agent.jar"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="myapp"
export IAST_MODE="report"   # or "block"

java -jar myapp.jar         # or mvn spring-boot:run / ./gradlew bootRun / Tomcat
```

*(Inline alternative — pass `-javaagent` **before** `-jar`: `java -javaagent:/path/to/kova-agent.jar=collector=http://localhost:8800,service=myapp -jar myapp.jar`.)*

See [docs/agent-java.md](agent-java.md) for Maven/Gradle integration, Spring Boot/WebFlux notes, and CI setup.

### 🟩 Node.js / TypeScript (Express, Fastify, Koa, NestJS, SSR servers)

Set `NODE_OPTIONS` pointing at `agents/node/` (zero runtime dependencies) and start your app with
`npm`, `yarn`, `pnpm`, `node`, `pm2`, or `tsx`:

```sh
# CommonJS (for native ESM use: --import /path/to/kova/agents/node/register.mjs)
export NODE_OPTIONS="--require /path/to/kova/agents/node/register.cjs"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="myapp"
export IAST_MODE="report"   # or "block"

npm start                   # or yarn start / pnpm start / node server.js
```

*(Flag / CI alternative: `node --require /path/to/kova/agents/node/register.cjs server.js`, or `node /path/to/kova/agents/node/bin/kova-node.js --fail-on high --sarif kova.sarif -- node server.js`.)*

See [docs/agent-node.md](agent-node.md) for TypeScript source maps, Express/Fastify/Koa/NestJS details, and CI setup.

### 🐍 Python (Flask, FastAPI / Starlette, Django, Gunicorn)

Set `PYTHONPATH` so Python loads Kova automatically via `sitecustomize.py`, then start your app normally:

```sh
export PYTHONPATH="/path/to/kova/iast_agent/bootstrap"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="myapp"
export IAST_MODE="report"   # or "block"

gunicorn -w 4 app:app       # or python app.py / uvicorn main:app / python manage.py runserver
```

*(Optional CLI wrapper for local runs or CI with `--fail-on` and SARIF export, after `pip install -e .`: `kova --collector http://localhost:8800 --service myapp -- python -m uvicorn main:app --port 8000`.)*

See [docs/agent.md](agent.md) for all Python options, Django/WSGI notes, and CI SARIF setup.

### 🐹 Go (`net/http`, Gin, Echo, Chi, Fiber, AWS Lambda)

Build the `kova-go` CLI once and compile your Go service with `kova-go build` (zero changes to your
`go.mod` or source code):

```sh
go build -C /path/to/kova/agents/go -o /usr/local/bin/kova-go ./cmd/kova-go
kova-go build -o myapp .

export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="myapp"
export IAST_MODE="report"   # or "block"
./myapp
```

See [docs/agent-go.md](agent-go.md) for Gin/Echo/Chi/Fiber wrappers, multi-stage Dockerfiles, AWS
Lambda Go (`provided.al2023`), and CI SARIF setup.

> **Scope note:** Kova instruments backend services, **server-side SSR / BFF layers**, and **FaaS /
> AWS Lambda handlers** across Java, Node.js, Python, and Go (see [docs/serverless.md](serverless.md)).
> Client-side browser SPA / DOM code is out of scope.

---

<a id="try-it-by-hand"></a>
## 🕹️ Try it by hand

### 1️⃣ Start a collector

```sh
kova-server                    # persists SQLite data in ./iast.db (gitignored)
```

*(Without installing the CLI, run `python3 -m iast_server` from the repository root.)*

Open `http://localhost:8800`. All findings, triage notes, routes, and attack history persist across
restarts in `iast.db` (override with `--db /path/to/kova.db` or `IAST_SERVER_DB`). To test against
a throwaway database instead:

```sh
kova-server --db /tmp/kova-try.db
```

### 2️⃣ Run the demo apps through the agent

`tests/fixtures/` includes small vulnerable apps covering every rule and framework. Most drive
requests through the framework's test client, so they need no open port:

| App | Framework | Bugs covered | Dependencies |
|---|---|---|---|
| `rules_app.py` | Flask | Path traversal, SSRF, `eval`, SSTI, `pickle`, weak hashes, ReDoS, open redirect, reflected XSS, insecure cookies | `flask` |
| `data_app.py` | Flask | MongoDB NoSQLi, LDAP injection, XXE (safe and unsafe variants) | `flask`, `pymongo`, `ldap3`, `lxml` |
| `fastapi_app.py` | FastAPI | SQL injection (query, path, JSON body) and command injection | `fastapi` (`uvicorn` for live server) |
| `django_app.py` | Django | SQL injection and command injection (sync & ASGI) | `django` (`uvicorn` for live server) |
| `wsgi_app.py` | Plain WSGI | SQL and command injection via `IastMiddleware` | Standard library only |
| `db_app.py` | Flask | PostgreSQL & MariaDB across all supported drivers | DB drivers + local DB binaries |

Exercise each core rule — first with a benign value, then with an attack:

```sh
kova --collector http://localhost:8800 --service rules-demo -- python tests/fixtures/rules_app.py \
  'GET /file?name=hello.txt' 'GET /file?name=../secret.txt' \
  'GET /fetch?url=http://example.invalid/' 'GET /fetch?url=http://127.0.0.1:9/' \
  'GET /calc?expr=12345' "GET /calc?expr=__import__('os').getcwd()" \
  'GET /greet?name=bob' 'GET /greet?name={{7*7}}' \
  'GET /search?pattern=text' 'GET /search?pattern=(a%2B)%2B$' \
  'GET /go?next=/dashboard' 'GET /go?next=https://evil.example/' \
  'GET /hello?name=<script>alert(1)</script>' 'GET /hash?password=hunter2' 'GET /login'
```

All payloads are safe locally: files live in a temporary directory, SSRF targets a closed loopback
port, and `eval` only runs `os.getcwd()`.

Try MongoDB, LDAP, and XML (nothing leaves your machine: MongoDB points at a closed port because Kova
inspects before connecting, and LDAP uses `ldap3`'s in-memory mock server):

```sh
kova --collector http://localhost:8800 --service data-demo -- python tests/fixtures/data_app.py \
  '{"method": "GET", "path": "/ldap/login?user=alice&pw=wonderland"}' \
  '{"method": "GET", "path": "/ldap/login?user=*&pw=*"}' \
  '{"method": "GET", "path": "/mongo/where?name=alice"}' \
  '{"method": "POST", "path": "/mongo/login", "json": {"user": "admin", "password": {"$ne": null}}}'
```

### 3️⃣ Or run a live server with `curl`

Start the FastAPI demo under Kova:

```sh
kova --collector http://localhost:8800 --service fastapi-demo -- \
  python -m uvicorn tests.fixtures.fastapi_app:app --port 8000
```

Send requests from another terminal:

```sh
curl 'http://localhost:8000/user?name=alice'                              # vulnerable
curl -G 'http://localhost:8000/user' --data-urlencode "name=' OR '1'='1"  # attack: dumps all rows
curl 'http://localhost:8000/echo?msg=hello'                               # vulnerable
curl -G 'http://localhost:8000/echo' --data-urlencode 'msg=hi; id'        # attack
```

The Django ASGI demo runs the same way with `python -m uvicorn tests.fixtures.django_app:application`.

### 4️⃣ Try the Node.js, Java, and Go demos too

With `kova-server` running on `http://localhost:8800`, you can send multi-language traffic into the
exact same dashboard:

**Node.js (Express & Fastify):**

```sh
cd agents/node
npm install   # devDependencies only (Express/Fastify for the demos)

node bin/kova-node.js --collector http://localhost:8800 --service express-demo -- \
  node examples/express-demo.js \
  "GET /file?name=hello.txt" "GET /file?name=../secret.txt" \
  "GET /ping?host=localhost;id" "GET /redirect?next=https://evil.example/"

# Re-run in RASP block mode (attacks get HTTP 403)
node bin/kova-node.js --mode block --collector http://localhost:8800 --service express-demo -- \
  node examples/express-demo.js "GET /file?name=../secret.txt" "GET /ping?host=localhost;id"
```

**Java (Spring Boot 3):**

```sh
mvn -B -f agents/java/pom.xml package
mvn -B -f agents/java/examples/spring-boot-demo/pom.xml package -DskipTests

IAST_COLLECTOR=http://localhost:8800 IAST_SERVICE=spring-demo IAST_MODE=report \
java -javaagent:agents/java/target/kova-agent.jar \
  -jar agents/java/examples/spring-boot-demo/target/spring-boot-demo.jar \
  "GET /users/42" "GET /users/safe?name=%27%20OR%20%271%27=%271" \
  "GET /users?name=%27%20OR%20%271%27=%271" "GET /file?name=../../etc/passwd" \
  "GET /ping?host=localhost;id" "GET /spel?expr=T(java.lang.Runtime).getRuntime()"

# Or run the full automated Spring Boot report + block + SARIF E2E script:
python3 agents/java/examples/spring-boot-demo/verify-e2e.py
```

**Go (`net/http`, Gin & AWS Lambda Go):**

```sh
go build -C agents/go -o /tmp/kova-go ./cmd/kova-go
KOVA_GO_AGENT_DIR="$PWD/agents/go" /tmp/kova-go build -o /tmp/nethttp-demo ./agents/go/examples/nethttp-demo

IAST_COLLECTOR=http://localhost:8800 IAST_SERVICE=go-nethttp-demo IAST_MODE=report \
  /tmp/nethttp-demo \
  "GET /users?name=alice" "GET /users?name=%27%20OR%20%271%27=%271" \
  "GET /file?name=../../etc/passwd" "GET /ping?host=localhost%3Bid"

# Or run the full automated Go E2E script (net/http + Gin + AWS Lambda Go + SARIF 2.1.0):
python3 agents/go/examples/verify-e2e.py
```

### 5️⃣ Block attacks in RASP mode (Python)

Add `--mode block` and repeat: benign requests still get `200`, while exploit payloads receive `403`
and appear as **Blocked** in the dashboard:

```sh
kova --mode block --collector http://localhost:8800 --service rules-demo -- python tests/fixtures/rules_app.py \
  'GET /file?name=hello.txt' 'GET /file?name=../secret.txt'
```

### 6️⃣ What to verify in the dashboard

- **Applications**: one card per demo app with severity breakdown and attack outcome counts.
- **Vulnerabilities**: one folded row per flaw (benign + attack requests merge into one vulnerability
  showing its attack count).
- **Attacks**: every attack vector tried, split by Blocked vs. Exploited.
- **Endpoints & Map**: discovered routes, hit counts, unexercised routes (**Not executed**), and
  exact drilldown from any endpoint or sink into Vulnerabilities.
- **Triage**: marking a vulnerability as **False positive** removes its attacks from Attacks and all
  totals.

### 🎁 Bonus: `iast-demo`

[iast-demo](https://github.com/javixeneize/iast-demo) is a standalone vulnerable Flask app. From its
directory, run:

```sh
kova --collector http://localhost:8800 --service iast-demo -- python /path/to/kova/examples/drive_demo.py
```

<a id="the-test-suite"></a>
## ✅ The test suite

Every push and pull request runs the full suite automatically in GitHub Actions
([`.github/workflows/ci.yml`](../.github/workflows/ci.yml)):

- **Stdlib-only agent**: Python 3.9 & 3.13 with `--no-deps` (proving zero third-party agent dependencies).
- **Python matrix**: Python 3.9, 3.11, 3.12, and 3.13 with Flask, Django, FastAPI, MongoDB, LDAP, XML, YAML, HTTP clients, and the shared `spec/vectors/` conformance suite.
- **SQL drivers (zero skips)**: throwaway PostgreSQL and MariaDB servers exercising all 7 supported drivers (`psycopg`, `psycopg2`, `asyncpg`, `PyMySQL`, `mysqlclient`, `mysql-connector-python`, `aiomysql`).
- **Node.js agent (Node 20 & 22)**: core unit tests, framework integrations (Express, Fastify, Koa, `node:http`), shared conformance vectors (`104/104`), and `kova-node` E2E tests in report and block mode (`125` tests).
- **Java agent (JDK 17 & 21)**: shaded `kova-agent.jar` build, JUnit + Jetty Servlet + shared conformance vectors (`117` tests), plus live Spring Boot 3 `-javaagent` E2E (`verify-e2e.py`) and Java AWS Lambda `RequestHandler` E2E (`verify-lambda-e2e.py`).
- **Go agent (Go 1.22 & 1.23)**: zero-dep check on `agents/go/go.mod`, `go vet ./...`, `go test -race -v ./...` (104/104 shared conformance vectors + `-toolexec` tests), and live `net/http` + Gin + AWS Lambda Go E2E (`agents/go/examples/verify-e2e.py`).
- **Serverless Lambda Layers E2E**: reproducible Python, Node.js, and Java Layer ZIP packaging & live E2E (`serverless/verify-layers-e2e.py`).
- **Dashboard build**: Node 22 `npm ci && npm run build` verifying the Vue 3 bundle.
- **Docs & SARIF smoke check**: verifies all Markdown links/anchors across `README.md`, governance files, and `docs/*.md`, plus SARIF 2.1.0 CLI output.

Run each stack's test suite locally from the repository root:

```sh
# Python agent, collector & conformance suite
python -m unittest discover -s tests -t .

# Node.js agent, conformance suite & Express/Fastify E2E
(cd agents/node && npm install && npm test)

# Java agent, conformance suite & live Spring Boot 3 -javaagent E2E
mvn -B -f agents/java/pom.xml package
mvn -B -f agents/java/examples/spring-boot-demo/pom.xml package -DskipTests
python3 agents/java/examples/spring-boot-demo/verify-e2e.py

# Go agent, 104 conformance vectors & net/http + Gin + Lambda E2E
(cd agents/go && go vet ./... && go test -race -v ./...)
python3 agents/go/examples/verify-e2e.py
```

Run a single test file or individual test case:

```sh
python -m unittest tests.test_server -v
python -m unittest tests.test_audit_fixes -v
python -m unittest tests.test_server.Collector.test_an_attack_follows_its_vulnerability
```

Tests whose optional libraries are not installed skip cleanly:

- Collector tests require `flask`.
- Framework tests require `django` and `fastapi`.
- Data-layer tests require `pymongo`, `ldap3`, `lxml`, and optionally `PyYAML`.
- Database integration tests require the respective drivers (`psycopg`, `psycopg2`, `asyncpg`,
  `PyMySQL`, etc.) and local PostgreSQL/MariaDB binaries (`initdb`, `pg_ctl`, `mariadb-install-db`,
  `mariadbd`), spinning up isolated throwaway instances over Unix sockets in temp folders.

| File | What it tests |
|---|---|
| `test_rule_detection.py`, `test_sql.py`, `test_shell.py` | Unit verdicts per detector: attack, vulnerable, or safe |
| `test_rules_end_to_end.py`, `test_data_rules.py` | End-to-end rules through fixture apps run via `kova` |
| `test_end_to_end.py`, `test_frameworks.py` | WSGI, Django, and FastAPI integrations in report and block mode |
| `test_drivers.py` | Every SQL driver against live throwaway PostgreSQL and MariaDB servers |
| `test_launcher.py` | `kova` CLI: signal forwarding, summaries, SARIF output, collector uploads |
| `test_coverage.py` | Route discovery and per-route request hit counting |
| `test_fingerprints.py` | Stable finding fingerprints across line shifts |
| `test_agent_safety.py` | Performance bounds, fail-open safety, and zero false positives on safe code |
| `test_server.py` | Collector REST/SSE API, twin folding, triage propagation, backlog, and DB migrations |
| `test_regressions.py` | Historical bug fixes across detectors, frameworks, sinks, and server concurrency |
| `test_audit_fixes.py` | Security bypasses and edge cases (redirect/IPv6 SSRF, ReDoS, SSTI, MySQL `@@`, pickle/YAML, asyncio subshells, secret scrubbing, streaming, API validation, exact path/sink filtering, CSV/SARIF hardening) |

<a id="the-dashboard"></a>
## 🖥️ The dashboard

Before committing frontend edits in `dashboard/`:

```sh
cd dashboard
npm run build
```

Verify the build succeeds with zero errors, then inspect the running collector (`kova-server`) in
both **Light** and **Dark** themes and narrow viewports.

<a id="troubleshooting"></a>
## 🩺 Troubleshooting

- **No findings appearing**: run with `IAST_DEBUG=1` to see any agent or collector warnings on stderr,
  and verify the target app actually served requests hitting instrumented sinks.
- **Collector port already in use**: start `kova-server --port 8801` and pass
  `--collector http://localhost:8801` to `kova`.
- **App installed inside `site-packages`**: if your app code is installed as a wheel and Kova skips
  frames as third-party library code, set `IAST_APP_PACKAGES=my_app_pkg` (comma-separated).
- **Offline SARIF / late upload**: generate SARIF directly with `python -m iast_agent.sarif iast-findings.jsonl`
  or upload a saved JSONL file later with `python -m iast_agent.upload iast-findings.jsonl --collector http://localhost:8800`.
