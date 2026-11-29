<p align="center">
  <img src="dashboard/public/kova-icon.png" alt="Kova" width="120" height="120">
</p>

<h1 align="center">Kova</h1>

<h3 align="center">Find the flaws. Stop the attacks.</h3>

**Kova is a security tool for web apps that works from the inside.** Its agent runs in your app's own
process, with no code changes, and watches every request the app serves. It does two jobs:

- 🔍 **It finds vulnerabilities (IAST).** When a request's value reaches a dangerous call (an SQL
  query, a shell command, a file path, an outgoing URL, a template...), Kova checks whether the code
  lets that value change what runs, and tells you where the flaw is and how to fix it.
- 🛡️ **It stops attacks (RASP).** When a request carries a payload that would change what runs, the
  agent blocks it before the call happens, and the request gets a 403.

A dashboard brings it all together: every app, its open vulnerabilities, the attacks on it, and the
endpoints your tests have run.

<p align="center">
  <img src="docs/images/applications.png" alt="Kova's home: every app, its open vulnerabilities and the attacks on it" width="900">
</p>

## ✨ Why Kova

- 🔍 **It sees what really runs.** No guessing from source code: Kova checks the actual SQL, command,
  file path or URL your app is about to run, with the request's values already in it.
- 🎯 **Flaw or attack, told apart.** A harmless value in unsafe code is a vulnerability to fix. A
  payload that changes what runs is an attack, and in block mode it never gets to run.
- 🧩 **Zero code changes.** Put `kova` in front of the command that starts your app. That's the whole
  setup.
- 📊 **Everything in one place.** Every app, its open vulnerabilities, the attacks on it, which
  endpoints your tests really ran, and a live feed of it all.
- 🧹 **Numbers you can trust.** A vulnerability counts once, attacks are a history, and the triage
  you do on the code applies to its attacks.

## ⚡ Quick start

Two minutes, from this folder (you need Python 3.9 or later):

```sh
pip install -e ".[server]"     # 1. install Kova
kova-server                    # 2. start the collector and its dashboard: http://localhost:8800
```

**3.** Run a demo app with the agent. It sends two requests: one picks a file, the other tries to
climb out of its folder.

```sh
kova --collector http://localhost:8800 --service rules-demo -- \
  python tests/fixtures/rules_app.py "GET /file?name=hello.txt" "GET /file?name=../secret.txt"
```

```text
[kova] 2 finding(s). SARIF: iast-findings.sarif
  HIGH     path-traversal (vulnerable) at tests/fixtures/rules_app.py:36: query 'name' reached open
  HIGH     path-traversal (attack) at tests/fixtures/rules_app.py:36: query 'name' reached open
```

**4.** Open the dashboard: `rules-demo` has a path traversal in `GET /file`, and an attack on it that
got through. 💥

**5.** Raise the shield and try again. The attack now gets a 403, and the dashboard counts it as
blocked. 🛡️

```sh
kova --mode block --collector http://localhost:8800 --service rules-demo -- \
  python tests/fixtures/rules_app.py "GET /file?name=../secret.txt"
```

**Your own app?** Same trick: `kova` in front of whatever starts it, then use the app, run your tests
or point a scanner at it.

```sh
kova --collector http://localhost:8800 --service shop -- python -m uvicorn main:app --port 8000
```

👉 [docs/testing.md](docs/testing.md) has every rule to try, a real server with `curl`, and more.

## 🖼️ A look around

<table>
  <tr>
    <td width="50%"><img src="docs/images/overview.png" alt="An app's overview"><br><sub><b>An app at a glance:</b> its open vulnerabilities, its attacks over time, and what to fix first.</sub></td>
    <td width="50%"><img src="docs/images/vulnerability.png" alt="A vulnerability's detail"><br><sub><b>One vulnerability:</b> the input, the code and the dangerous call, what reached it, and how to fix it.</sub></td>
  </tr>
</table>

More of the dashboard, page by page, in [docs/dashboard.md](docs/dashboard.md).

## 🧠 How it works, in 30 seconds

```text
 request ──▶ your app + agent ──▶ db.execute("… WHERE name = 'alice'")         ⚠️ vulnerable: fix it
                              ──▶ db.execute("… WHERE name = '' OR '1'='1'")  🚫 attack: blocked, 403
                    │
                    └── findings · attacks · routes · request counts ──▶ collector ──▶ dashboard
```

1. The **agent** gets into the app's process when it starts: no code changes.
2. For every request, it remembers the values that came in: query, form, JSON, headers, cookies...
3. Right before a dangerous call (SQL, MongoDB, LDAP, a command, a file, a URL, `eval`, a template, a
   pickle...), it looks for those values in what is about to run, and checks whether they changed it.
4. It reports to the **collector**, which keeps it all and serves the **dashboard**.

The full story is in [docs/how-it-works.md](docs/how-it-works.md).

## 🛡️ What it catches

SQL, NoSQL and LDAP injection · command and argument injection · path traversal · SSRF · code
injection · template injection (SSTI) · insecure deserialization · XXE · ReDoS · reflected XSS ·
open redirects · weak hashing · insecure cookies

Each one, with what counts as an attack: [docs/agent.md](docs/agent.md#what-it-detects).

## 🔌 Agents

Kova reaches your apps through agents, and they all talk to the same collector and dashboard. The
**Python agent** is ready today: Flask, Django, FastAPI and Starlette, any WSGI app, and the database,
LDAP, XML and HTTP libraries they use. [docs/agent.md](docs/agent.md) tells you how to start it
anywhere: a terminal, Docker, Kubernetes or CI.

## 📚 Docs

| | |
|---|---|
| 🧠 [How it works](docs/how-it-works.md) | the agent, the collector, and how vulnerabilities and attacks are counted |
| 🔌 [The agent](docs/agent.md) | every way to start it, its settings, what it covers and what it detects |
| 📊 [The dashboard](docs/dashboard.md) | starting the collector, every page, triage, export, and the API |
| 🧪 [Testing](docs/testing.md) | demo apps to attack, the test suite, and working on the dashboard |

## 🗂️ Project layout

```text
iast_agent/        the Python agent
  bootstrap/       sitecustomize.py, which loads the agent when Python starts
  detection/       how a value sits in SQL, a command, a path, a URL...: vulnerable or attack
  sinks/           the hooks on the dangerous calls
  frameworks/      the Flask, Django, Starlette and FastAPI integrations
iast_server/       the collector: Flask app, SQLite store and API
  static/          the built dashboard, so the collector runs without Node
dashboard/         the dashboard's source (Vue 3, Vite, Tailwind)
tests/             the test suite; tests/fixtures has the demo apps
docs/              the documentation and its screenshots
examples/          a script that drives the iast-demo app
```

The commands are `kova` and `kova-server`; the Python packages keep their first names, `iast_agent`
and `iast_server`.

