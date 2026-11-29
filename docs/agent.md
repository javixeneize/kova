# 🔌 The Python agent

Kova reaches your apps through agents, and this is the one for Python apps. It lives inside the app's
process, and you start it from the outside, so the app's code doesn't change a bit. It speaks Flask,
Django, Starlette and FastAPI out of the box, and any other WSGI app through a middleware. 🐍

## 🚀 Starting it

### The `kova` launcher

Install Kova (`pip install -e .` from this repository; add `[server]` to get the collector too), then
put `kova` in front of the command that starts your app. Everything after `--` is your command, run
as usual:

```sh
kova --collector http://localhost:8800 --service shop -- python app.py
kova --collector http://localhost:8800 --service shop -- flask --app app run
kova --collector http://localhost:8800 --service shop -- python -m uvicorn main:app --port 8000
kova --collector http://localhost:8800 --service shop -- gunicorn app:app
kova --collector http://localhost:8800 --service shop -- python manage.py runserver
```

| Option | Default | Meaning |
|---|---|---|
| `--collector URL` | `IAST_COLLECTOR` | the collector to send findings to, e.g. `http://localhost:8800` |
| `--service NAME` | `IAST_SERVICE`, else the script's name | the app's name in the dashboard |
| `--token TOKEN` | `IAST_TOKEN` | the token the collector asks for, if it was started with one |
| `--mode report\|block` | `report` | `block` also stops attacks, with a 403 |
| `--output FILE` | `iast-findings.jsonl` | the JSON lines file the findings are written to |
| `--sarif FILE` | next to `--output` | the SARIF file written when the command ends |
| `--fail-on SEVERITY` | none | exit with 1 when there is a finding this severe or worse (for CI) |
| `--append` | off | keep the findings file of earlier runs instead of starting it again |

When the command ends, `kova` writes the SARIF file and prints a summary of what it found.

### Without installing

From a checkout, run the launcher as a module with the repository on `PYTHONPATH`:

```sh
PYTHONPATH=/path/to/kova python -m iast_agent --collector http://localhost:8800 --service shop -- python app.py
```

### Without the launcher: Docker, Kubernetes, systemd

Put the agent's `bootstrap` folder on `PYTHONPATH` and set the agent's settings in the environment.
Python loads the agent when it starts:

```sh
PYTHONPATH=/path/to/kova/iast_agent/bootstrap \
IAST_COLLECTOR=http://kova-collector:8800 IAST_SERVICE=shop IAST_MODE=block \
gunicorn app:app
```

In a Dockerfile:

```dockerfile
COPY kova /opt/kova
ENV PYTHONPATH=/opt/kova/iast_agent/bootstrap \
    IAST_COLLECTOR=http://kova-collector:8800 \
    IAST_SERVICE=shop
```

Without the launcher there is no summary at the end. The findings are still written to
`IAST_OUTPUT`, and you can turn that file into SARIF yourself:

```sh
python -m iast_agent.sarif iast-findings.jsonl
```

### From the app's code

Python ignores `PYTHONPATH` when it starts with `-I` or `-E`. There, start the agent first thing in
the app, before it imports the libraries the agent hooks:

```python
import iast_agent
iast_agent.start()
```

### Other WSGI apps

Without an integration for your framework, wrap the WSGI app by hand:

```python
from iast_agent.wsgi import IastMiddleware
app = IastMiddleware(app)
```

The response checks (redirects, cookies, reflected XSS) need one of the four framework integrations.

## 🛡️ Report and block mode

In **report** mode, the default, the agent only reports: every request runs as it would without it.

In **block** mode it also stops attacks: it raises before the dangerous call runs, and the request
gets a 403 (in Flask, Django, Starlette and FastAPI). Vulnerable code reached by a harmless value is
never blocked. An app that catches every exception (`except Exception`) also catches the block; the
dangerous call still does not run.

## 🤖 In CI

Run your integration tests with the agent, and fail the build on serious findings:

```sh
kova --fail-on high -- python -m pytest tests/integration
```

The SARIF file (`iast-findings.sarif`) can go to GitHub code scanning. Its fingerprints leave out the
line and the checkout folder, so an alert stays one alert when code moves.

To send a findings file to a collector later:

```sh
python -m iast_agent.upload iast-findings.jsonl --collector http://localhost:8800 --token "$IAST_TOKEN"
```

## ⚙️ Settings

The launcher's options set these variables; without the launcher, set them yourself.

| Variable | Default | Meaning |
|---|---|---|
| `IAST_COLLECTOR` | none | URL of the collector; findings are sent there as they happen |
| `IAST_SERVICE` | the script's name | the app's name in the findings |
| `IAST_TOKEN` | none | token for the collector |
| `IAST_MODE` | `report` | `block` also stops attacks |
| `IAST_OUTPUT` | `iast-findings.jsonl` | where findings are appended; `/dev/null` keeps no file, when the collector is enough |
| `IAST_MIN_LENGTH` | `3` | shorter request values are ignored, unless they carry syntax |
| `IAST_DISABLE` | none | rules not to report, comma-separated, e.g. `regex-injection,insecure-cookie` |
| `IAST_QUIET` | off | do not print each finding |
| `IAST_DEBUG` | off | print the agent's own errors |
| `IAST_ENABLED` | on | `0` turns the agent off |

## 🧩 What it covers

- **Frameworks**: Flask, Django (WSGI and ASGI), Starlette and FastAPI, and any WSGI app through
  `IastMiddleware`.
- **SQL**: `sqlite3`; PostgreSQL through psycopg 3, psycopg2 and asyncpg; MySQL and MariaDB through
  PyMySQL, mysqlclient, mysql-connector and aiomysql; and the ORMs on top of them.
- **MongoDB** through pymongo, sync and async. **LDAP** through ldap3. **XML** through lxml and
  `xml.sax`.
- **The standard library**: `open` and pathlib, `os.remove`, `subprocess`, `os.system`, `os.popen`,
  `urllib.request`, `http.client` (and so requests and urllib3), `pickle`, `hashlib`, `re`, `eval`
  and `exec`; and Jinja2.

## What it detects

| Rule | Severity | Sinks | Attack | Vulnerable |
|---|---|---|---|---|
| `sql-injection` (CWE-89) | critical | the SQL drivers above | the value leaves its literal or adds SQL | the value sits inside a literal, a number or a name |
| `nosql-injection` (CWE-943) | critical | pymongo `Collection` methods | the request supplies an object with operators (`{"$ne": null}`), chooses an operator such as `$where`, or changes the JavaScript of `$where` or `$function` | the value sits inside that JavaScript |
| `ldap-injection` (CWE-90) | critical | ldap3 searches (filter and base) and the DN of other operations | the value opens or closes a filter, adds `&`, `\|` or `!`, brings a `*` wildcard, or splits a DN | the value is put into a filter or DN unescaped |
| `command-injection` (CWE-78) | critical | `os.system`, `os.popen`, `subprocess` with `shell=True` | the value adds `;`, `\|`, `&`, `$(`, a backtick or a newline, or breaks the quoting | the value is a word of the command, or chooses the program |
| `argument-injection` (CWE-88) | medium | `subprocess` without a shell, and shell commands | the value starts with `-` | the value has spaces inside a shell command |
| `path-traversal` (CWE-22) | high | `open` (and pathlib), `os.remove`, `os.unlink`, Flask's `send_file` | the value has `..` or a NUL byte, or is a whole path to system files or secrets (`/etc`, `/proc`, `.ssh`, `C:\Windows`, a network share...) | the value is a file or folder name, or a whole path anywhere else |
| `ssrf` (CWE-918) | critical | `urllib.request`, `http.client` | the host is internal (loopback, private, link-local, cloud metadata) or the scheme is not http(s) | the value chose the host |
| `code-injection` (CWE-94) | critical | `eval`, `exec` | the value adds Python syntax | the value is one string, number or name |
| `ssti` (CWE-1336) | critical | Jinja2 `Environment.from_string` (Flask's `render_template_string`), `Template()` | the value brings `{{`, `{%` or `{#` | the value is text in the template's source |
| `insecure-deserialization` (CWE-502) | critical | `pickle.loads` (the data raw, in base64 or in hex) | the pickle imports `os`, `subprocess`, `builtins`... | any request data unpickled |
| `xxe` (CWE-611) | critical | lxml with `resolve_entities=True` or DTD loading, `xml.sax` with external entities on | the request's XML declares external entities | the request's XML reaches such a parser |
| `regex-injection` (CWE-1333) | high | the `re` module | nested quantifiers, the shape of ReDoS | the value is used as a pattern |
| `reflected-xss` (CWE-79) | high | HTML responses | the value with markup comes back unescaped (blocked in Flask and Django) | |
| `open-redirect` (CWE-601) | medium | the response's `Location` | the value sends the browser to another site or to `javascript:` | the value chose the target on this site |
| `weak-hash` (CWE-328) | medium | `hashlib.md5`, `hashlib.sha1`, `hashlib.new` | | request input hashed with them (its value is redacted) |
| `insecure-cookie` (CWE-1004) | medium | `Set-Cookie` in responses | | a cookie without `HttpOnly`, `SameSite`, or `Secure` over HTTPS |

Some details:

- Each driver's SQL is read in its own dialect. In MySQL and MariaDB a backslash escapes a quote, so a
  value ending in `\` can carry a string past its end; PostgreSQL keeps it as text, and `$$` strings
  and `E''` strings are understood.
- Statements a driver builds from parameters (`mogrify`, `executemany`, `execute_values`,
  `sql.Literal`) are checked as the app wrote them, so parameterized code is not reported.
- A request value shorter than `IAST_MIN_LENGTH`, such as a lone `'` from a scanner, counts only if
  the statement it lands in is broken.
- A plain value in a MongoDB filter is data to MongoDB, so it is not reported; an object with
  operators where the app expected a value is. LDAP values escaped with ldap3's own helpers are not
  reported either.
- Values from cookies and from sensitive headers are redacted in what the agent sends.

## 🚧 Known limits

- No taint propagation: a value that the app transforms (decoding, splitting, hashing) is lost,
  apart from pickles in base64 or hex, and a sanitizer such as `shlex.quote` is not recognised for
  harmless values.
- Motor runs pymongo in worker threads, where the request is not known, so it is not covered.
  python-ldap is not covered either, only ldap3.
- ElementTree, minidom and pulldom do not resolve external entities, so XXE is checked in lxml and
  `xml.sax` only. A document that lxml parses straight from a stream that cannot seek (such as
  `request.stream`) is not looked at: reading it first would leave the app without it.
- MySQL statements are read as the default SQL mode reads them; with `ANSI_QUOTES` or
  `NO_BACKSLASH_ESCAPES` some verdicts can be off.
- Stored XSS is not followed through the database. DOM XSS happens in the browser, so the backend
  cannot see it.
- The `re` hook runs on every regular expression call during a request. If an app leans on them
  heavily, `IAST_DISABLE=regex-injection` leaves the hook out.
