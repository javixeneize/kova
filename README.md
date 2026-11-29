<p align="center">
  <img src="dashboard/public/kova-icon.png" alt="Kova" width="120" height="120">
</p>

<h1 align="center">Kova</h1>

<p align="center">
  <strong>Find the flaws. Stop the attacks.</strong><br>
  Security that lives inside your app: it watches every request, points at the code an attacker
  could abuse, and shuts the door on the attacks that try.
</p>

<p align="center">
  <img alt="IAST: find the flaws" src="https://img.shields.io/badge/IAST-find%20the%20flaws-6b5bff?style=for-the-badge">
  <img alt="RASP: stop the attacks" src="https://img.shields.io/badge/RASP-stop%20the%20attacks-22d3ee?style=for-the-badge">
  <img alt="Code changes: zero" src="https://img.shields.io/badge/code%20changes-zero-34d399?style=for-the-badge">
</p>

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
    <td width="50%"><img src="docs/images/overview.png" alt="An app's overview"><br><sub><b>Overview.</b> An app at a glance: its open vulnerabilities, its attacks over time, and what to fix first.</sub></td>
    <td width="50%"><img src="docs/images/vulnerabilities.png" alt="The vulnerabilities table"><br><sub><b>Vulnerabilities.</b> One row per weakness, with the attacks on it, ready to triage.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/vulnerability.png" alt="A vulnerability's detail"><br><sub><b>The detail.</b> Input, code and dangerous call; what reached it, highlighted; and how to fix it.</sub></td>
    <td><img src="docs/images/attacks.png" alt="The attack history"><br><sub><b>Attacks.</b> The history: every attack vector, blocked or exploited.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/images/endpoints.png" alt="The endpoints table"><br><sub><b>Endpoints.</b> Every route, the requests it got, and the ones your tests never ran.</sub></td>
    <td><img src="docs/images/map.png" alt="The map of endpoints and dangerous calls"><br><sub><b>Map.</b> Which endpoints reach which dangerous calls, coloured by what happened.</sub></td>
  </tr>
</table>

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

---

<p align="center"><sub>Kova grew out of <a href="https://github.com/javixeneize/iast-demo">iast-demo</a>,
and kept its best idea: match the request's values at the dangerous call, instead of tracking taint
through the whole app.</sub></p>
