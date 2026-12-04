# 🔌 The Python agent

Kova reaches your apps through language agents, and this is the one for Python. It runs inside your
app's process with **no code changes** and **zero third-party dependencies** (standard library only).
It supports Flask, Django (WSGI & ASGI), Starlette, and FastAPI out of the box, plus any WSGI app
through middleware. 🐍

**On this page:**
[Starting it](#starting-it) ·
[Report & block mode](#report-and-block-mode) ·
[In CI & GitHub Actions](#in-ci) ·
[Settings](#settings) ·
[What it covers](#what-it-covers) ·
[What it detects](#what-it-detects) ·
[Known limits](#known-limits)

---

<a id="starting-it"></a>
## 🚀 Starting it

### Attach via `PYTHONPATH` (recommended — zero command changes)

Put `iast_agent/bootstrap` first on `PYTHONPATH` and start your app completely normally. Python
imports `sitecustomize.py` automatically at startup — works cleanly with Flask, FastAPI/Uvicorn,
Django, and pre-fork servers like Gunicorn or uWSGI (`os.register_at_fork` resets background
threads and locks in child workers):

```sh
export PYTHONPATH="/path/to/kova/iast_agent/bootstrap"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="shop"
export IAST_MODE="report"   # or "block"

gunicorn -w 4 app:app       # or python app.py / uvicorn main:app / python manage.py runserver
```

Set `IAST_ENABLED=0` to disable Kova without changing your deployment. In a **Dockerfile**:

```dockerfile
COPY kova /opt/kova
ENV PYTHONPATH=/opt/kova/iast_agent/bootstrap \
    IAST_COLLECTOR=http://kova-collector:8800 \
    IAST_SERVICE=shop \
    IAST_MODE=block \
    IAST_OUTPUT=/dev/null
```

### Optional CLI launcher (`kova`) for local dev & CI

Install Kova (`pip install -e .` from this repository; add `[server]` to install the collector too),
then prefix your start command with `kova` when you want convenient CLI flags, `--fail-on` exit
codes, or automatic SARIF 2.1.0 generation on exit:

```sh
kova --collector http://localhost:8800 --service shop -- python app.py
kova --collector http://localhost:8800 --service shop -- flask --app app run
kova --collector http://localhost:8800 --service shop -- python -m uvicorn main:app --port 8000
kova --collector http://localhost:8800 --service shop -- gunicorn -w 4 app:app
kova --collector http://localhost:8800 --service shop -- python manage.py runserver
```

| Option | Default | Meaning |
|---|---|---|
| `--collector URL` | `IAST_COLLECTOR` | Collector base URL (`http://` or `https://`), e.g. `http://localhost:8800` |
| `--service NAME` | `IAST_SERVICE`, else script name | Application name shown in the dashboard |
| `--token TOKEN` | `IAST_TOKEN` | Bearer token when `kova-server` was started with `--token` |
| `--mode report\|block` | `report` | `block` stops exploits before execution and returns HTTP `403` |
| `--env NAME` | `IAST_ENV` | Deployment environment tag (e.g. `production`, `staging`, `ci`) |
| `--release TAG` | `IAST_RELEASE` | Deployed version or commit SHA (e.g. `v1.4.2`) |
| `--block-rules LIST` | `IAST_BLOCK_RULES` | Optional comma-separated allowlist of rules to block in `block` mode |
| `--unblock-rules LIST` | `IAST_UNBLOCK_RULES` | Comma-separated rules removed from blocking (still detected & reported) |
| `--exclude-paths LIST` | `IAST_EXCLUDE_PATHS` | Comma-separated glob patterns to skip completely (e.g. `/health,/static/*`) |
| `--output FILE` | `iast-findings.jsonl` | JSON lines file where findings are appended |
| `--sarif FILE` | Next to `--output` | SARIF 2.1.0 file generated when the command exits |
| `--fail-on SEVERITY` | None | Exit with code `1` if any finding is at least this severe (`critical`, `high`, `medium`, `low`) |
| `--append` | Off | Keep findings from earlier runs instead of overwriting `--output` |

When the wrapped command exits, `kova` writes the SARIF file and prints a summary to stderr.
Signals (`SIGTERM`, `SIGHUP`) are forwarded cleanly to the child process, and signal exit codes are
mapped to standard POSIX `128 + signal`.

### Without installing

From a repository checkout, run the launcher module with the repo on `PYTHONPATH`:

```sh
PYTHONPATH=/path/to/kova python -m iast_agent --collector http://localhost:8800 --service shop -- python app.py
```

In a **Kubernetes** Deployment:

```yaml
env:
  - name: PYTHONPATH
    value: /opt/kova/iast_agent/bootstrap
  - name: IAST_COLLECTOR
    value: http://kova-collector.security.svc:8800
  - name: IAST_SERVICE
    value: checkout-api
  - name: IAST_MODE
    value: block
  - name: IAST_TOKEN
    valueFrom:
      secretKeyRef:
        name: kova-agent
        key: token
```

Without the launcher, findings are still written to `IAST_OUTPUT` (unless `/dev/null`). Convert a
JSONL file to SARIF 2.1.0 anytime with:

```sh
python -m iast_agent.sarif iast-findings.jsonl -o iast-findings.sarif
```

### From the app's code

Python ignores `PYTHONPATH` when launched with `-I` or `-E`. In those environments, start the agent
at the very top of your entrypoint before importing web frameworks or database drivers:

```python
import iast_agent
iast_agent.start()
```

### Other WSGI apps

If your app uses a WSGI framework without a dedicated integration, wrap the WSGI callable directly:

```python
from iast_agent.wsgi import IastMiddleware
app = IastMiddleware(app)
```

> Response-level checks (open redirects, insecure cookies, reflected XSS) require Flask, Django, or
> Starlette/FastAPI.

<a id="report-and-block-mode"></a>
## 🛡️ Report and block mode

- **Report mode** (`report`, default): observes and reports vulnerabilities and attacks without
  altering request execution.
- **Block mode** (`block`, RASP): raises `IastBlocked` right before an **attack** reaches the
  dangerous call, returning HTTP `403` (empty body on `HEAD`) in Flask, Django, Starlette, and FastAPI.
  - Harmless values reaching vulnerable code are **never** blocked — only confirmed exploit payloads.
  - Even if a view has a broad `except Exception:` handler that swallows `IastBlocked`, the dangerous
    call was already prevented from running (and Flask's own error handler hook still surfaces `403`).

<a id="in-ci"></a>
## 🤖 In CI

Run your integration or end-to-end tests through `kova` to catch real runtime vulnerabilities before
they ship:

```sh
kova --fail-on high --sarif kova.sarif -- python -m pytest tests/integration
```

The generated SARIF 2.1.0 file works directly with **GitHub Code Scanning**. Its fingerprints exclude
line numbers and checkout paths so alerts stay stable when code shifts.

### Example GitHub Actions job

```yaml
name: Runtime security (Kova IAST)
on: [push, pull_request]

jobs:
  iast:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install -r requirements.txt
      - run: pip install git+https://github.com/javixeneize/kova.git
      - name: Run integration tests with Kova
        run: kova --fail-on high --sarif kova.sarif -- python -m pytest tests/integration
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: kova.sarif
```

To upload an offline JSONL report to a collector afterwards:

```sh
python -m iast_agent.upload iast-findings.jsonl --collector http://localhost:8800 --token "$IAST_TOKEN"
```

<a id="settings"></a>
## ⚙️ Settings

Launcher flags populate these environment variables; when running without `kova`, set them directly.

| Variable | Default | Meaning |
|---|---|---|
| `IAST_COLLECTOR` | None | Collector base URL (`http://` or `https://`); telemetry streams asynchronously |
| `IAST_SERVICE` | Script name | Application name recorded in findings, routes, and hits |
| `IAST_TOKEN` | None | Bearer token for `kova-server` (`Authorization: Bearer <token>`) |
| `IAST_MODE` | `report` | `report` (IAST only) or `block` (IAST + RASP blocking; all blockable rules enabled by default) |
| `IAST_BLOCK_RULES` | None *(all blockable)* | Optional comma-separated allowlist of rule IDs to block when `IAST_MODE=block` |
| `IAST_UNBLOCK_RULES` | None | Comma-separated rule IDs removed from blocking (still detected & reported; overrides `IAST_BLOCK_RULES` and block-all default) |
| `IAST_EXCLUDE_PATHS` | None | Comma-separated path glob patterns (`*` wildcard) skipped completely (e.g. `/health,/metrics,/static/*`) |
| `IAST_ENV` | None | Deployment environment tag (e.g. `production`, `staging`, `ci`, stored lowercase) |
| `IAST_RELEASE` | None | Deployed release version or commit SHA (e.g. `v1.4.2`) |
| `IAST_POLICY_POLL_SECONDS` | `30` *(`0` in FaaS)* | Live hot-reload policy poll interval against `GET /api/policy` (`0` disables polling; editable in dashboard **Protection** tab) |
| `IAST_OUTPUT` | `iast-findings.jsonl` | Path for JSON lines output; set `/dev/null` when only using the collector |
| `IAST_MIN_LENGTH` | `3` | Shorter request values are ignored unless they carry attack syntax or break parsing |
| `IAST_DISABLE` | None | Comma-separated rule IDs to suppress, e.g. `regex-injection,insecure-cookie` |
| `IAST_APP_PACKAGES` | None | Comma-separated top-level package names inside `site-packages` to treat as your own app code (useful when your app is installed as a wheel) |
| `IAST_QUIET` | Off | Suppress per-finding lines on stderr (`1`/`true`) |
| `IAST_DEBUG` | Off | Log internal agent errors and shadowed `sitecustomize` failures to stderr (`1`/`true`) |
| `IAST_FLUSH_ON_REQUEST` | Auto *(on in FaaS)* | Deterministically flush routes, findings, and hits before each request ends (auto-enabled on AWS Lambda, Cloud Functions, Cloud Run, and Azure Functions) |
| `IAST_FLUSH_TIMEOUT_MS` | `1500` | Strict fail-open timeout in milliseconds (`50`–`10000`) for per-request flush |
| `IAST_ENABLED` | On | Set `0`/`false` to disable instrumentation without changing startup commands |

<a id="what-it-covers"></a>
## 🧩 What it covers

- **Web frameworks**: Flask, Django (WSGI and ASGI), Starlette and FastAPI (plus route discovery and
  per-route request counting), any WSGI app via `IastMiddleware`, and native **AWS Lambda** HTTP triggers
  (API Gateway v1/v2, ALB, Function URLs — see [docs/serverless.md](serverless.md)).
- **SQL databases**: `sqlite3`; PostgreSQL via `psycopg` (v3), `psycopg2`, and `asyncpg`;
  MySQL/MariaDB via `PyMySQL`, `mysqlclient`, `mysql-connector-python`, and `aiomysql`; plus ORMs
  running on top of them (SQLAlchemy, Django ORM, etc.).
- **NoSQL, LDAP & XML**: `pymongo` (sync & async), `ldap3`, `lxml.etree` (`fromstring`, `XML`,
  `parse`, `iterparse`), and `xml.sax`.
- **HTTP clients**: `urllib.request`, `http.client` (covering `requests` and `urllib3`, including
  pooled connections), `httpx`, and `aiohttp` — including redirect-hop SSRF inspection.
- **Commands, files, code, templates & crypto**: `subprocess.Popen` (covering `run`, `call`,
  `check_output`), `asyncio.create_subprocess_shell` / `create_subprocess_exec`, `os.system`,
  `os.popen`, `open`/`io.open`/`pathlib`, `os.remove`, `os.unlink`, Flask `send_file`, `eval`, `exec`,
  `Jinja2`, `pickle.loads`/`load`, `PyYAML` (`yaml.load`/`unsafe_load`/`full_load`), `hashlib`, `re`.

## What it detects

| Rule | Severity | Sinks | Attack (blocked in `block` mode) | Vulnerable (reported, never blocked) |
|---|---|---|---|---|
| `sql-injection` (CWE-89) | critical | SQL drivers above | Input leaves its literal, breaks quoting, injects SQL keywords/clauses, or accesses MySQL `@@` system variables | Input sits inside a string literal, number, or identifier |
| `nosql-injection` (CWE-943) | critical | `pymongo` `Collection` methods | Request supplies an object with query operators (`{"$ne": null}`, including merged dicts), chooses an operator key, or alters `$where`/`$function` JS | Input sits inside `$where`/`$function` JavaScript |
| `ldap-injection` (CWE-90) | critical | `ldap3` search filters, base DNs, and DN arguments | Input opens/closes a filter, adds `&`, `\|` or `!`, injects a `*` wildcard, or splits a DN | Input reaches a filter or DN unescaped |
| `command-injection` (CWE-78) | critical | `os.system`, `os.popen`, `subprocess`, `asyncio.create_subprocess_*` | Input adds `;`, `\|`, `&`, `$(`, backtick, newline, or breaks quoting (including explicit subshells like `["sh", "-c", ...]` with `shell=False`) | Input is an argument word of a shell command or chooses the executable |
| `argument-injection` (CWE-88) | medium | `subprocess` (`shell=False`), `asyncio.create_subprocess_exec`, shell commands | Input starts with `-` (flag injection) | Input contains spaces inside a shell command |
| `path-traversal` (CWE-22) | high | `open`/`pathlib`, `os.remove`, `os.unlink`, Flask `send_file` | Input contains `..` or NUL, or targets sensitive system paths/secrets (`/etc`, `/proc`, `.ssh`, `C:\Windows`, UNC shares...) | Input chooses a file/folder name or non-sensitive path |
| `ssrf` (CWE-918) | critical | `urllib.request`, `http.client`, `httpx`, `aiohttp` (+ redirect hops) | Host resolves to internal space (loopback, private, link-local, CGNAT/cloud metadata, IPv6 NAT64/6to4/Teredo) or non-`http(s)` scheme | Input controls the destination host |
| `code-injection` (CWE-94) | critical | `eval`, `exec` | Input introduces Python syntax/expressions | Input is a single string, number, or identifier |
| `ssti` (CWE-1336) | critical | Jinja2 `Environment.from_string` (`render_template_string`), `Template()` | Input introduces `{{`/`{{-`, `{%`/`{%-`, or `{#` template syntax | Input is concatenated as plain text into template source |
| `insecure-deserialization` (CWE-502) | critical | `pickle.loads`, `pickle.load` (raw, base64, hex), unsafe `yaml.load`/`unsafe_load`/`full_load` | Pickle imports dangerous code-execution gadgets (`os`, `subprocess`, `builtins`, `logging`, `venv`, `zipimport`...) or YAML invokes unsafe Python object tags | Any request data unpickled or passed to unsafe YAML loaders |
| `xxe` (CWE-611) | critical | `lxml.etree` (`resolve_entities=True` / DTD loading, including `iterparse`), `xml.sax` with external entities enabled | Request XML (raw or wrapped) declares external entities (`<!ENTITY ... SYSTEM/PUBLIC>`) | Request XML reaches an entity-resolving parser |
| `regex-injection` (CWE-1333) | high | `re` module | Nested quantifiers (`(a+)+`), repeated quantifiers (`(a+){50}`), or overlapping alternations (`(a\|a)+`, `(\w\|a)+`) | Input is compiled as a regular expression |
| `reflected-xss` (CWE-79) | high | HTML responses (plain, `gzip`, or `deflate`) | Request input containing HTML/event markup returns unescaped in HTML (blocked in Flask and Django) | — |
| `open-redirect` (CWE-601) | medium | Response `Location` header | Input sends the browser off-site (including backslash/whitespace tricks like `https://evil.com\@host`) or to `javascript:`/`data:`/`vbscript:` | Input controls an on-site redirect target |
| `weak-hash` (CWE-328) | medium | `hashlib.md5`, `hashlib.sha1`, `hashlib.new` | — | Request input hashed with MD5/SHA-1 (value redacted) |
| `insecure-cookie` (CWE-1004) | medium | Response `Set-Cookie` headers | — | Cookie missing `HttpOnly`, `SameSite`, or `Secure` over HTTPS (deletion cookies with `Max-Age=0` are ignored) |
| `cors-misconfiguration` (CWE-942) | high | Response CORS headers (`Access-Control-Allow-Origin` + `Credentials: true`) | Untrusted cross-site `Origin` reflected or `'null'` allowed with `Access-Control-Allow-Credentials: true` (same-site SPAs & public `*` without credentials are safe) | Wildcard `*` combined with `Access-Control-Allow-Credentials: true` |
| `insecure-jwt` (CWE-347) | critical | `Authorization: Bearer` & cookie JWTs on accepted (`2xx`/`3xx`) responses | App accepts an `alg: "none"` or unsigned JWT, embedded `jwk`, remote `jku`/`x5u`, or path-traversal/SQLi `kid` (rejected `401`/`403` tokens are safe; raw tokens are redacted) | App accepts an `HS256`/`HS384`/`HS512` JWT signed with a mathematically verified well-known weak secret |

### Detection & safety details

- **Dialect-aware SQL parsing**: MySQL/MariaDB treats `\` as an escape inside strings; PostgreSQL
  understands `$$` dollar-quoted and `E''` escape strings; parameterized queries built by drivers
  (`mogrify`, `executemany`, `execute_values`, `sql.Literal`) are checked as authored so safe
  parameterized code produces zero alerts.
- **Short inputs**: values shorter than `IAST_MIN_LENGTH` (like a scanner's lone `'`) still trigger
  when they leave SQL, shell, or LDAP syntax broken.
- **Data-only filters & escaping**: plain values in MongoDB filters and LDAP values escaped via
  `ldap3` helpers are recognized as safe.
- **Secret scrubbing**: cookies, sensitive headers (`Authorization`, `Proxy-Authorization`, `X-Api-Key`,
  etc.), sensitive parameter names (`password`, `secret`, `token`, `api_key`, etc.), and inline
  `Bearer`/`Basic` credentials are redacted to `<redacted>` before findings are written or sent.
- **Transport hardening**: the collector client only talks `http://`/`https://` and refuses redirects
  so `IAST_TOKEN` can never leak across origins.

<a id="known-limits"></a>
## 🚧 Known limits

- **No byte-level taint tracking**: values heavily transformed by app code (custom decoding,
  splitting, hashing) are not tracked, except base64/hex-encoded pickles; sanitizers like
  `shlex.quote` are not recognized for harmless values.
- **Specific drivers**: `motor` executes `pymongo` in worker threads without request context;
  `python-ldap` is not covered (use `ldap3`).
- **Non-seekable XML/pickle streams**: standard-library `ElementTree`, `minidom`, and `pulldom` do
  not resolve external entities, so XXE hooks target `lxml` and `xml.sax`. Non-seekable streams passed
  directly to `lxml` or `pickle.load` are skipped so the agent never consumes the app's stream.
- **MySQL SQL modes**: statements are tokenized under default MySQL mode; non-default `ANSI_QUOTES`
  or `NO_BACKSLASH_ESCAPES` can affect edge cases.
- **Stored & DOM XSS**: stored XSS across database round-trips and browser client-side SPA/DOM XSS are outside
  the scope of a single-request backend agent.
- **Serverless / AWS Lambda**: native HTTP event adapters (API Gateway v1/v2, ALB, Function URLs),
  Lambda Layers, and freeze-safe synchronous telemetry flush are built in — see
  [docs/serverless.md](serverless.md).
- **Regex hook overhead**: the `re` hook inspects regex calls inside requests. For regex-heavy
  workloads, disable it with `IAST_DISABLE=regex-injection`.
