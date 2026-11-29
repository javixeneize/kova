# 🧪 Testing Kova

Two ways to kick the tyres: attack the demo apps yourself, or let the test suite do it. 🥊

## 🕹️ Try it by hand

### 1️⃣ Start a collector

```sh
kova-server
```

Open http://localhost:8800. To keep your trials apart from other data, give it a database of its own:
`kova-server --db /tmp/kova-try.db`.

### 2️⃣ Run the demo apps through the agent

`tests/fixtures` has small apps with bugs of each kind. Most send their requests through the
framework's test client, so they need no server and no port: each argument is one request, and the
app prints its status.

| App | Framework | Bugs | Needs |
|---|---|---|---|
| `rules_app.py` | Flask | one per rule: files, SSRF, `eval`, templates, pickle, weak hashes, regular expressions, redirects, XSS, cookies | Flask |
| `data_app.py` | Flask | MongoDB, LDAP and XML, safe and not | pymongo, ldap3, lxml |
| `fastapi_app.py` | FastAPI | SQL injection (query, path and JSON body) and command injection | FastAPI; uvicorn for a real server |
| `django_app.py` | Django | the same kinds as the FastAPI app | Django; uvicorn for a real server |
| `wsgi_app.py` | plain WSGI | SQL and command injection, through `IastMiddleware` | nothing |
| `db_app.py` | Flask | PostgreSQL and MariaDB with every driver | the drivers and running databases |

Each rule, first with a harmless value and then with an attack:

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

Every payload is harmless to your machine: the files live in a temporary folder, the SSRF goes to a
closed local port, and the code that runs is `os.getcwd()`.

MongoDB, LDAP and XML (nothing leaves the machine: MongoDB points at a closed port, since the agent
checks the call before pymongo connects, and LDAP is ldap3's in-memory directory):

```sh
kova --collector http://localhost:8800 --service data-demo -- python tests/fixtures/data_app.py \
  '{"method": "GET", "path": "/ldap/login?user=alice&pw=wonderland"}' \
  '{"method": "GET", "path": "/ldap/login?user=*&pw=*"}' \
  '{"method": "GET", "path": "/mongo/where?name=alice"}' \
  '{"method": "POST", "path": "/mongo/login", "json": {"user": "admin", "password": {"$ne": null}}}'
```

### 3️⃣ Or with a real server

Start the FastAPI demo with the agent:

```sh
kova --collector http://localhost:8800 --service fastapi-demo -- \
  python -m uvicorn tests.fixtures.fastapi_app:app --port 8000
```

and send it requests from another terminal:

```sh
curl 'http://localhost:8000/user?name=alice'                            # vulnerable
curl -G 'http://localhost:8000/user' --data-urlencode "name=' OR '1'='1"   # attack: every user comes back
curl 'http://localhost:8000/echo?msg=hello'                             # vulnerable
curl -G 'http://localhost:8000/echo' --data-urlencode 'msg=hi; id'      # attack
```

The Django demo runs the same way: `python -m uvicorn tests.fixtures.django_app:application`.

### 4️⃣ Block the attacks

Add `--mode block` and send the same requests: the harmless ones still get a 200, the attacks a 403.
In the dashboard, those attacks move from Exploited to Blocked.

```sh
kova --mode block --collector http://localhost:8800 --service rules-demo -- python tests/fixtures/rules_app.py \
  'GET /file?name=hello.txt' 'GET /file?name=../secret.txt'
```

### 5️⃣ What to look for in the dashboard

- **Applications**: one card per demo app, with its open vulnerabilities and its attacks.
- **Vulnerabilities**: one row per bug, with the attacks on it in the Attacks column. A bug you sent
  both requests to shows up once, attacked.
- **Attacks**: the attacks you sent, blocked or not.
- **Endpoints**: the demo's routes, with the requests each one served. The routes you sent nothing to
  are **Not executed**.
- **Triage**: mark a vulnerability as a false positive, and its attacks leave the Attacks page and
  every count.

### 🎁 Bonus: iast-demo

[iast-demo](https://github.com/javixeneize/iast-demo) is a vulnerable Flask app. From its folder,
`examples/drive_demo.py` sends it a few requests, harmless and not:

```sh
kova --collector http://localhost:8800 --service iast-demo -- python /path/to/kova/examples/drive_demo.py
```

## ✅ The test suite

```sh
python -m unittest discover -s tests -t .
```

One file, or one test:

```sh
python -m unittest tests.test_server
python -m unittest tests.test_server.Collector.test_an_attack_follows_its_vulnerability
```

The tests that need something not installed are skipped:

- the collector's tests need Flask;
- the framework tests need Django and FastAPI;
- the NoSQL, LDAP and XML tests need pymongo, ldap3 and lxml, and no server;
- the database tests need the drivers (psycopg 3, psycopg2, asyncpg, PyMySQL...) and the PostgreSQL
  and MariaDB programs (`initdb`, `pg_ctl`, `mariadb-install-db`, `mariadbd`). They start throwaway
  servers in a temporary folder, listening only on a Unix socket there, and delete them afterwards.

| File | What it checks |
|---|---|
| `test_rule_detection.py`, `test_sql.py`, `test_shell.py` | the verdicts, value by value: vulnerable, attack, or nothing |
| `test_rules_end_to_end.py`, `test_data_rules.py` | every rule through a demo app run by the launcher |
| `test_end_to_end.py`, `test_frameworks.py` | the launcher on the WSGI, Django and FastAPI demos, in report and block mode |
| `test_drivers.py` | each database driver against real PostgreSQL and MariaDB |
| `test_launcher.py` | the `kova` command: signals, the summary, SARIF, sending findings |
| `test_coverage.py` | the request counts per route |
| `test_fingerprints.py` | a finding stays the same finding when its code moves |
| `test_agent_safety.py` | the agent does not slow the app down, break it, or report what it does right |
| `test_server.py` | the collector: the API, the counts, triage, attacks and migrations |
| `test_regressions.py` | bugs that were fixed, so they stay fixed |

## 🖥️ The dashboard

The dashboard has no test suite of its own. Before committing a change to it:

```sh
cd dashboard
npm run build
```

It must build without errors. Then look at it with a collector that has data (the demo apps above):
in the light and dark themes, and in a narrow window.
