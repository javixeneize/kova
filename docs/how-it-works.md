# 🧠 How Kova works

Kova does two jobs at once: **IAST** finds the vulnerabilities in your running app, and **RASP** blocks
the attacks on them.

It has three parts: **agents** that live inside your apps, a **collector** that keeps what they
report, and a **dashboard** on top. This is everything that happens between a request coming in and a
red row showing up in the dashboard. 🔴

```text
┌──────────────────────────────┐         ┌──────────────────────────┐
│ your app's process           │         │ collector (kova-server)  │
│                              │  HTTP   │                          │
│  app code ──▶ dangerous call │ ──────▶ │  API ──▶ SQLite (iast.db)│
│        ▲          │          │         │   │                      │
│   request    agent checks    │         │   ▼                      │
│   values     the call        │         │  dashboard (browser)     │
└──────────────────────────────┘         └──────────────────────────┘
```

## 🔌 The agent

This is how the Python agent does it. An agent for any other stack follows the same steps and reports
to the same collector, through the same API.

### 🚪 Getting in without changing the app

`kova` runs your command with the agent's `bootstrap` folder first on `PYTHONPATH`. Python imports
any `sitecustomize` module it finds when it starts, so `iast_agent/bootstrap/sitecustomize.py` runs
before the app: it loads the agent, then runs any other `sitecustomize` that it hides. Nothing in the
app's code or its requirements changes.

From there, import hooks patch the dangerous calls (the **sinks**) when the app imports the
libraries that have them: database drivers, pymongo, ldap3, lxml, `subprocess`, `urllib`, `pickle`,
Jinja2 and more, and the web framework. `open`, `eval`, `exec` and `os.system` are patched right
away. Classes are wrapped rather than replaced (`Popen.__init__`, for example), so `isinstance` and
subclasses keep working; drivers written in C, such as `sqlite3` and psycopg2, get subclasses of their
connections and cursors instead.

If the agent itself fails, the original call goes ahead: the agent must never break the app.

### 📨 A context per request

The framework integration (Flask, Django, Starlette and FastAPI, plus a WSGI middleware for the
rest) opens a context for each request with its values: the query string, path parameters, form
fields, JSON, an XML body, cookies and headers. The agent never reads the body itself, so the app
behaves the same: Flask's body is used only if the app parsed it, Django's only if the app read it,
and Starlette and FastAPI give the agent a copy while the app reads it.

### 🎯 At each dangerous call: vulnerable or attack

When the app is about to run a sink, the agent looks for the request's values in what is about to
run (the SQL, the command, the path, the URL, the code, the template...) and checks how each sits
there:

- If the value changed the syntax or the target of the call, it is an **attack**. In block mode the
  agent raises before the call runs, and the request gets a 403.
- If the value only sits inside one literal, word or name, the code is **vulnerable**: a request
  chose part of the call, but this one was harmless.
- Strings that are literals in the calling code are skipped, and so are harmless values in calls
  that libraries make for their own work (a template engine opening its files, for instance).

| Request value | What the app runs | Verdict |
|---|---|---|
| `alice` | `SELECT * FROM users WHERE name = 'alice'` | vulnerable: the value sits inside the literal |
| `' OR '1'='1` | `SELECT * FROM users WHERE name = '' OR '1'='1'` | attack: the value left the literal |
| `hello.txt` | `open("/srv/public/hello.txt")` | vulnerable: the request picks a file name |
| `../secret.txt` | `open("/srv/public/../secret.txt")` | attack: the value climbs out of the folder |
| `/Users/me/video.mp4` | `open("/Users/me/video.mp4")` | vulnerable: the request picks any file, but goes nowhere sensitive |
| `/etc/passwd` | `open("/etc/passwd")` | attack: a whole path to a system file |

An attack is a request with a malicious payload. Reaching vulnerable code is not enough: an app whose
own frontend sends file paths is vulnerable, but those requests are no attack.

When the view has answered, the agent also checks the response: where a redirect goes, the cookies it
sets, and request input with markup that comes back unescaped in HTML.

### 📤 What the agent sends

Everything goes to the collector from a background thread, so the app never waits for it:

- **Findings**: one per rule, input and dangerous call in a function (methods and inner functions by
  their full name). The line is left out, so code that moves keeps its finding. Every time the agent
  sees it again, the finding counts one more occurrence and the collector records an event: when it
  happened, and whether it was an attack and was blocked.
- **Routes**: the app's routes, discovered when it starts (Flask, Django, Starlette and FastAPI).
- **Request counts**: how many requests each route served, every 10 seconds and when the app exits.

The agent also appends its findings to a JSON lines file (`iast-findings.jsonl` by default), and the
`kova` launcher turns it into SARIF when the command ends.

## 🗄️ The collector

`kova-server` is a Flask app that stores what agents send in one SQLite file (`iast.db` by default):

| Table | What it holds |
|---|---|
| `findings` | one row per finding, with its latest example, occurrences, first and last time seen, and status |
| `events` | one row per report, for the charts and the attack counts; kept for 30 days |
| `routes` | each app's discovered routes, with the requests they served |
| `notes` | triage notes, and a log of every status change |

A database from an older version is migrated when the collector starts.

### ⚖️ Vulnerabilities and attacks

The dashboard shows two things, counted differently.

A **vulnerability** is a weakness in the code: one input reaching one dangerous call in one function.
The agent can see it twice: as vulnerable code, when a harmless request reaches it, and as an attack,
when a payload does. Kova counts it once, with its attacks folded in. When no ordinary request ever
reached the code, the attack alone tells of the vulnerability.

An **attack** is something that happened: a request with a malicious payload. Attacks are a history,
counted over the last 30 days of events:

| Count | What it is |
|---|---|
| Attacks | the requests with a malicious payload |
| Blocked | those the agent stopped before the call ran |
| Exploited | those that ran with the payload in them |
| Attack vectors | the distinct attacks behind them: one rule, input and call |

### Triage

A vulnerability has a status: **Open**, **Fixed**, **False positive** or **Accepted risk**. You set it
on the vulnerability, and its attacks follow it:

- Fixed or accepted, the attacks still count: they happened.
- A false positive was no attack either: its attacks leave the history and every count.
- A fixed vulnerability that any request reaches again opens again, and so does its attack.
- A decision you took on the code, accepted or false positive, holds for a new attack on it.

Every status change is logged as a note on the finding, with the reason you give.

### 🌡️ Severity

A finding is as serious as its rule, whether an attack was seen or not:

| Severity | Rules |
|---|---|
| Critical | SQL, NoSQL, LDAP and command injection, SSRF, code injection, SSTI, insecure deserialization, XXE |
| High | path traversal, reflected XSS, regex injection |
| Medium | argument injection, open redirect, weak hash, insecure cookie |

### 🗺️ Coverage

The agent only checks code that a request reaches. The routes and their request counts tell which
endpoints requests have run and which never ran: those are code your tests have not exercised, and
Kova has not checked them yet.

## 📊 The dashboard

The dashboard is a Vue app that the collector serves from `iast_server/static`. It hears of new
reports through server-sent events (`/api/stream`) and updates as they happen; if the stream drops,
it reconnects by itself and polls every 5 seconds meanwhile. [dashboard.md](dashboard.md) describes
each page.
