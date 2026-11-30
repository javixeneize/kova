# 🧠 How Kova works

Kova performs two jobs from inside your running web app: **IAST** discovers vulnerabilities in code
as requests exercise it, and **RASP** blocks active exploit payloads before dangerous calls execute.

It has three parts: **agents** inside your apps, a **collector** (`kova-server`) storing findings in
SQLite, and a **dashboard** on top. Here is everything that happens between an incoming HTTP request
and an alert appearing in your browser. 🔴

```mermaid
flowchart LR
    Req["HTTP Request"] --> App["Your App Process"]
    subgraph Proc["App Process (Zero Code Changes)"]
        App --> Ctx["Request Context\n(query, form, JSON, XML,\nfiles, headers, cookies)"]
        App --> Sink["Dangerous Sink\n(SQL, shell, file, URL,\ntemplate, pickle, XML...)"]
        Ctx -.->|"values"| Check{"Kova Agent\nInspect"}
        Sink --> Check
        Check -->|"Attack + block mode"| Block["HTTP 403\n(call prevented)"]
        Check -->|"Safe / report mode"| Exec["Original Call Runs"]
    end
    Check -->|"Background HTTP\n(findings, routes, hits)"| Collector["kova-server\n(Flask + SQLite)"]
    Collector -->|"REST + SSE (/api/stream)"| Dash["Kova Dashboard\n(Vue 3)"]
```

**On this page:**
[The agent](#the-agent) ·
[The collector](#the-collector) ·
[Vulnerabilities & attacks](#vulnerabilities-and-attacks) ·
[Triage](#triage) ·
[Severity](#severity) ·
[Coverage](#coverage) ·
[The dashboard](#the-dashboard)

---

<a id="the-agent"></a>
## 🔌 The agent

This describes the Python agent. Agents for other languages follow the same lifecycle and report to
the same collector API.

### 🚪 Getting in without changing the app

`kova` runs your command with `iast_agent/bootstrap` placed first on `PYTHONPATH`. Python imports
`sitecustomize` automatically on startup, so `iast_agent/bootstrap/sitecustomize.py` loads the agent
before your app runs and then chains to any shadowed `sitecustomize`. Nothing in your code or
dependencies changes.

An import hook (`sys.meta_path`) patches sinks lazily as your app imports each library (database
drivers, `pymongo`, `ldap3`, `lxml`, `subprocess`, `asyncio.subprocess`, `urllib`, `httpx`, `aiohttp`,
`pickle`, `PyYAML`, `Jinja2`, and web frameworks), while built-ins (`open`, `eval`, `exec`,
`os.system`) are patched immediately:

- Classes are wrapped in place (`Popen.__init__`, etc.) so `isinstance()` and subclasses continue to
  work; C-extension drivers (`sqlite3`, `psycopg2`) use lightweight subclasses.
- Fork-safety hooks (`os.register_at_fork`) cleanly reset locks and background threads in pre-fork
  servers such as Gunicorn or uWSGI.
- **Fail-open guarantee**: if anything inside the agent ever raises unexpectedly, the original app
  call proceeds untouched.

### 📨 A context per request

Framework hooks (Flask, Django WSGI/ASGI, Starlette/FastAPI, or `IastMiddleware`) open a per-request
`ContextVar` storing incoming sources: query parameters, path parameters, form/multipart fields,
uploaded filenames, JSON fields (bounded BFS walk), XML bodies, cookies, and headers.

The agent never consumes request streams behind the app's back: Flask bodies are inspected only after
the app reads/parses them, Django bodies once accessed, and Starlette/FastAPI tee body chunks while
the app reads them. Streaming responses keep their request context alive across chunks.

### 🎯 At each dangerous call: vulnerable or attack

Right before a sink executes, Kova checks whether request values appear in what is about to run and
classifies *how* they sit inside the syntax:

- **Attack**: the value alters the syntax, structure, or destination of the call. In `block` mode,
  the agent raises `IastBlocked` before execution and the framework returns `403`.
- **Vulnerable**: the value sits inside a single literal, word, or non-sensitive name — the code is
  unsafe, even though this particular request was benign.
- **Noise suppression**: string literals in calling code (`co_consts`) and internal library calls
  (such as a template engine loading its own templates) are ignored.

| Request value | What the app runs | Verdict |
|---|---|---|
| `alice` | `SELECT * FROM users WHERE name = 'alice'` | **Vulnerable**: value sits inside the literal |
| `' OR '1'='1` | `SELECT * FROM users WHERE name = '' OR '1'='1'` | **Attack**: value breaks out of the literal |
| `hello.txt` | `open("/srv/public/hello.txt")` | **Vulnerable**: request picks a filename |
| `../secret.txt` | `open("/srv/public/../secret.txt")` | **Attack**: traversal out of the folder |
| `/Users/me/video.mp4` | `open("/Users/me/video.mp4")` | **Vulnerable**: arbitrary file path, non-sensitive target |
| `/etc/passwd` | `open("/etc/passwd")` | **Attack**: path to a sensitive system file |

On outgoing responses, the agent also inspects `Location` redirects, `Set-Cookie` flags, and unescaped
markup reflected in HTML (including `gzip`/`deflate`-compressed HTML bodies).

### 📤 What the agent sends

All telemetry leaves from a background thread (strictly `http://`/`https://`, redirects disabled so
tokens cannot leak) after scrubbing cookies, auth headers, secret parameters, and inline `Bearer`/`Basic`
credentials:

- **Findings**: fingerprinted by rule, input source, sink, and function qualname (omitting line
  numbers so moving code keeps the same finding). Repeat hits increment `occurrences` and append an
  event recording timestamp and whether the attempt was blocked.
- **Routes**: discovered at startup for Flask, Django, Starlette, and FastAPI.
- **Request counts**: batched every 10 seconds and flushed on exit (with a cap on unmatched 404 paths
  so scanners cannot crowd out real routes).

Findings are also appended locally to `iast-findings.jsonl`, which `kova` converts to SARIF 2.1.0 on
exit.

<a id="the-collector"></a>
## 🗄️ The collector

`kova-server` is a Flask app backed by a single SQLite database (`iast.db` by default):

| Table | Purpose |
|---|---|
| `findings` | One row per unique finding, with latest evidence, occurrence & blocked counts, timestamps, and triage status |
| `events` | Monotonic per-report history (`AUTOINCREMENT`) feeding charts and 30-day attack counts |
| `routes` | Discovered endpoints per service with hit counts and last-hit timestamps |
| `notes` | User triage notes and automatic status-change audit log |

Older databases are migrated automatically on startup.

<a id="vulnerabilities-and-attacks"></a>
### ⚖️ Vulnerabilities (IAST) and attacks (RASP)

Kova separates **what is broken in code (IAST)** from **what attackers tried at runtime (RASP)**:

#### 🔍 Vulnerabilities (IAST)
A **vulnerability** is a code flaw: one input reaching one sink in one function. Even if Kova sees
it both with a benign request (`vulnerable`) and with a malicious payload (`exploit`), the
**Vulnerabilities** view folds them into **one row** with its attack totals attached. If only an
attack ever reached that code, the attack represents the vulnerability on its own. Benign requests
and posture rules (`weak-hash`, `insecure-cookie`) are never blocked.

#### 🛡️ Attacks (RASP) & agent modes
An **attack** is a runtime event where a malicious payload altered syntax or destination, summarized
over the last 30 days. Whether Kova lets it through or stops it depends on `IAST_MODE`:

| `IAST_MODE` | Behavior on confirmed exploit | Outcome recorded in **Attacks** |
|---|---|---|
| `report` *(default)* | Observes and reports only; the original call still runs | **Exploited** |
| `block` *(RASP)* | Aborts before the sink runs and returns HTTP `403` | **Blocked** |

| Metric | Meaning |
|---|---|
| **Attacks** | Total requests carrying a malicious payload |
| **Blocked** | Attempts stopped by the agent in `block` mode |
| **Exploited** | Attempts that executed with the payload (e.g. in `report` mode) |
| **Attack vectors** | Distinct `(rule, input, sink, function)` targets attacked |

### Triage

Every vulnerability has a status: **Open**, **Fixed**, **False positive**, or **Accepted risk**.
Decisions are made on the vulnerability and propagate cleanly to its attacks:

- **Fixed** or **Accepted risk**: attacks remain in the historical log because they did happen.
- **False positive**: removes its attacks from the attack history and all counts.
- **Regression detection**: if a **Fixed** vulnerability is reached again by any request, it reopens
  automatically (along with its twin).
- **Sticky decisions**: **Accepted risk** and **False positive** hold when new traffic hits the same
  spot.

Every status change appends an audit entry to the finding's notes.

<a id="severity"></a>
### 🌡️ Severity

Severity is determined by the rule class, regardless of whether an exploit has already been attempted:

| Severity | Rules |
|---|---|
| **Critical** | SQL, NoSQL, LDAP, and command injection · SSRF · code injection · SSTI · insecure deserialization · XXE |
| **High** | Path traversal · reflected XSS · regex injection (ReDoS) |
| **Medium** | Argument injection · open redirect · weak hash · insecure cookie |

<a id="coverage"></a>
### 🗺️ Coverage

Because IAST only analyzes code paths reached by traffic, Kova combines startup route discovery with
per-route request counts. Routes marked **Not executed** highlight endpoints that your tests or users
have not exercised yet — showing exact blind spots in runtime testing.

<a id="the-dashboard"></a>
## 📊 The dashboard

The Vue 3 dashboard served from `iast_server/static/` receives live batches over Server-Sent Events
(`/api/stream`) and falls back to 5-second polling if disconnected. See [dashboard.md](dashboard.md)
for a complete walkthrough of every view and API route.
