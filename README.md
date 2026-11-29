# Kova

Kova finds vulnerabilities in Python web apps from inside the running app, and stops the attacks on
them. It is IAST and RASP that you inject from outside: the app's code does not change.

While the app serves requests (your tests, QA, a scanner), Kova's agent watches where each
request's values end up. When one reaches a dangerous call (an SQL, MongoDB or LDAP query, an OS
command, a file path, an outgoing URL, `eval`, a template, a pickle, an XML parser...), it tells you
which of two things happened:

- **Vulnerable**: the code put the request's value there unsafely, but this value was harmless.
- **Attack**: the value carried a payload that changed what runs. In block mode the agent stops it
  before the call runs, and the request gets a 403.

The agents report to a collector, whose dashboard shows every app, its open vulnerabilities, the
attacks on it, and which of its endpoints requests have run.

## The pieces

| | What it does | Code |
|---|---|---|
| **Agent** | Runs inside your app's Python process. It hooks the dangerous calls, checks each request's values against them, reports what it finds and, in block mode, stops attacks. | `iast_agent/` |
| **Collector** | A small Flask server. It keeps what the agents send in SQLite, and serves the API and the dashboard. | `iast_server/` |
| **Dashboard** | The web UI: applications, vulnerabilities, attacks, endpoints, a map of them and a live feed. | `dashboard/` (Vue), built into `iast_server/static` |

```text
your app + agent ── findings, attacks, routes, request counts ──▶ collector (SQLite) ──▶ dashboard
```

## Quick start

You need Python 3.9 or later. Node is only needed to work on the dashboard.

**1. Install** Kova with the collector, from this folder:

```sh
pip install -e ".[server]"
```

**2. Start the collector**, which also serves the dashboard:

```sh
kova-server
```

Open http://localhost:8800. It stays empty until an agent reports.

**3. Run an app with the agent.** Here, a demo app from the tests. It sends two requests through its
own test client: one that picks a file name, and one that climbs out of its folder.

```sh
kova --collector http://localhost:8800 --service rules-demo -- \
  python tests/fixtures/rules_app.py "GET /file?name=hello.txt" "GET /file?name=../secret.txt"
```

The agent prints each finding as it happens, and a summary when the app ends:

```text
[kova] 2 finding(s). SARIF: iast-findings.sarif
  HIGH     path-traversal (vulnerable) at tests/fixtures/rules_app.py:36: query 'name' reached open
  HIGH     path-traversal (attack) at tests/fixtures/rules_app.py:36: query 'name' reached open
```

**4. Open the dashboard.** `rules-demo` has one open vulnerability, a path traversal in `GET /file`,
and one attack on it that got through.

**5. Block the attack.** Run it again in block mode. The attack gets a 403, and the dashboard counts
it as blocked:

```sh
kova --mode block --collector http://localhost:8800 --service rules-demo -- \
  python tests/fixtures/rules_app.py "GET /file?name=../secret.txt"
```

For your own app, put `kova --collector http://localhost:8800 --service <name> --` in front of the
command that starts it, then use the app, or run your tests or a scanner against it:

```sh
kova --collector http://localhost:8800 --service shop -- python app.py
kova --collector http://localhost:8800 --service shop -- python -m uvicorn main:app --port 8000
kova --collector http://localhost:8800 --service shop --mode block -- gunicorn app:app
```

[docs/testing.md](docs/testing.md) has more demo apps and attacks to try.

## Documentation

- [How it works](docs/how-it-works.md): the agent, the collector, and how Kova counts
  vulnerabilities and attacks.
- [The agent](docs/agent.md): every way to start it, its settings, the frameworks and libraries it
  covers, what it detects, and its limits.
- [The collector and the dashboard](docs/dashboard.md): starting the collector, its options and
  security, what each page shows, triage, export, and the API.
- [Testing](docs/testing.md): trying Kova with the demo apps, running the test suite, and working on
  the dashboard.

## Project layout

```text
iast_agent/        the agent
  bootstrap/       sitecustomize.py, which loads the agent when Python starts
  detection/       how a value sits in SQL, a command, a path, a URL...: vulnerable or attack
  sinks/           the hooks on the dangerous calls
  frameworks/      the Flask, Django, Starlette and FastAPI integrations
iast_server/       the collector: Flask app, SQLite store and API
  static/          the built dashboard, committed so the collector runs without Node
dashboard/         the dashboard's source (Vue 3, Vite, Tailwind)
tests/             the test suite; tests/fixtures has the demo apps
examples/          a script that drives the iast-demo app
docs/              the documentation
```

The Python packages keep their first names, `iast_agent` and `iast_server`; the commands are `kova`
and `kova-server`.

## Status

Kova is meant for development, test and QA environments, not for production yet. The dashboard has
no users or login: on a shared server, put it behind your SSO proxy (see
[security](docs/dashboard.md#security)).

It grew out of [iast-demo](https://github.com/javixeneize/iast-demo) and keeps its idea: a context per
request, patched sinks, and matching the request's values instead of propagating taint.
