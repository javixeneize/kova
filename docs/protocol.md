# 🔌 The agent protocol

Every Kova agent, whatever language it lives in, talks to the collector the same way: five JSON
endpoints. This page is that contract. The JSON Schemas in [`spec/protocol/`](../spec/protocol)
say the same thing for machines:

| Endpoint | Direction | Schema |
|---|---|---|
| `POST /api/findings` | agent → collector: a finding, every time it happens | [`finding.schema.json`](../spec/protocol/finding.schema.json) |
| `POST /api/routes` | agent → collector: the app's routes, when it starts | [`routes.schema.json`](../spec/protocol/routes.schema.json) |
| `POST /api/hits` | agent → collector: how many requests each route served | [`hits.schema.json`](../spec/protocol/hits.schema.json) |
| `POST /api/crypto` | agent → collector: runtime cryptographic assets (CBOM) | [`crypto.schema.json`](../spec/protocol/crypto.schema.json) |
| `GET /api/policy?service=<name>` | collector → agent: effective live protection policy (`ETag` / `304`) | [`policy.schema.json`](../spec/protocol/policy.schema.json) |

## 🧱 The basics

- **JSON over HTTP(S).** `POST` with `Content-Type: application/json`. The collector accepts JSON only.
- **Token.** When the collector runs with `--token`, every request needs
  `Authorization: Bearer <token>`; without it the answer is `401`.
- **Up to 1000 items per request.** Longer strings than the schema allows are cut, not rejected.
- **Unknown fields are ignored**, so an agent can send more than this page lists.
- **Fail open.** An agent sends from a background thread, never makes a request wait for the
  collector, does not follow redirects, and drops what it cannot send. The app comes first.

## 🪪 Who is reporting

Every finding and every route list says which agent sent it:

| Field | Example | Meaning |
|---|---|---|
| `language` | `python`, `nodejs`, `java`, `go` | the language the agent reports for |
| `agent_version` | `0.3.0` | the agent's version |
| `runtime` | `CPython 3.13.7`, `node v22.11.0` | what the app runs on |
| `environment` | `production`, `staging`, `ci` | optional deployment environment tag (`IAST_ENV`, stored lowercase) |
| `release` | `v1.4.2`, `a1b2c3d` | optional deployed version or commit SHA (`IAST_RELEASE`) |

The collector keeps `language` on every finding and route, and shows it in `/api/summary`
(each app's `language`), `/api/findings`, `/api/map` and the exports. Aliases are fine: `node`,
`node.js`, `javascript` and `typescript` are stored as `nodejs`; `golang` as `go`; `kotlin` as
`java`. An agent from before this protocol, which sends no `language`, is known by its framework
(`flask` → `python`, `express` → `nodejs`, `spring-boot` → `java`, `gin` → `go`).

## 🐞 `POST /api/findings`

The body is one finding, or an array of them. Send **every occurrence**, not just the first: the
collector counts them, draws the activity, and tells attacks that were blocked from the ones that
got through.

```json
{
  "rule": "sql-injection",
  "cwe": "CWE-89",
  "kind": "exploit",
  "severity": "critical",
  "confidence": "high",
  "message": "Request input changed the structure of an SQL query",
  "sink": "pg.Client.query",
  "sink_value": "SELECT * FROM users WHERE name = '' OR '1'='1'",
  "source": {"origin": "query", "name": "name", "value": "' OR '1'='1"},
  "request": {"method": "GET", "path": "/user", "framework": "express"},
  "location": {"relative": "src/users.js", "line": 24, "function": "UserController.find"},
  "stack": ["src/users.js:24 in UserController.find"],
  "service": "shop",
  "mode": "block",
  "blocked": true,
  "language": "nodejs",
  "agent_version": "0.1.0",
  "runtime": "node v22.11.0"
}
```

| Field | Required | Meaning |
|---|---|---|
| `rule` | ✅ | what kind of flaw: one of the [rules](#-rules-and-sinks), or a rule of the agent's own |
| `kind` | ✅ | `exploit` when the request's value changed what the dangerous call runs (an attack); `vulnerable` when it only sits inside one literal, word or name |
| `severity` | ✅ | `critical`, `high`, `medium` or `low`; for a known rule the collector uses the rule's own |
| `cwe`, `confidence`, `message` | | as shown |
| `sink` | | the dangerous call, as `<module>.<Class>.<method>` |
| `sink_value` | | what the call was about to run, with the request's value in it |
| `source` | | where the value came from: `origin` (`query`, `path`, `form`, `json`, `header`, `cookie`, `body`, `xml`...), `name` and `value`. Cookies and secret headers arrive as `<redacted>` |
| `request` | | the request's `method`, `path` and the app's `framework` |
| `location` | | `relative` (the file from the app's root; better than an absolute `file`), `line` and the qualified `function` |
| `stack` | | up to 20 frames, as text |
| `service` | | the app's name |
| `mode`, `blocked` | | `block` mode and whether this request was stopped before the call ran |

The answer says what happened to each report: `{"new": 1, "updated": 0, "rejected": 0}`.

### 🧬 When two reports are one finding

Reports with the same **service, rule, kind, file, function, sink, source origin and source name**
are one finding. The line is left out, so code that moves keeps its finding, its history and its
triage; so is the value, so every attempt of an attack lands on one finding.

That makes the **file** and the **function** matter: send the file relative to the app's root,
and the function's qualified name in the language's own style (`UserView.get`,
`outer.<locals>.inner`, `UserController.find`, `com.acme.UserController.find`,
`users.(*Handler).Find`).

A `vulnerable` finding and an `exploit` finding with the same key are **twins**: one vulnerability,
and the attacks on it. The collector counts the vulnerability once, and its triage applies to its
attacks too.

## 🛣️ `POST /api/routes`

When the app starts, after its routes are registered, the agent sends them all, so the dashboard
can show the endpoints no request has run yet:

```json
{
  "service": "shop",
  "framework": "express",
  "language": "nodejs",
  "agent_version": "0.1.0",
  "runtime": "node v22.11.0",
  "routes": [
    {"method": "GET", "path": "/users/:id", "handler": "getUser", "file": "src/users.js", "line": 12},
    {"method": "ANY", "path": "/static/*filepath"}
  ]
}
```

Send each path **as the framework writes it**; the collector understands every style:

| Style | Frameworks |
|---|---|
| `/users/{id}`, `/files/{path...}` | FastAPI, Starlette, Spring, JAX-RS, Go 1.22 `ServeMux` |
| `/users/<int:id>`, `/files/<path:name>` | Flask, Django |
| `/users/:id`, `/users/:id(\d+)` | Express, Fastify, Koa, Gin, Chi |
| `/static/*filepath`, `/static/*` | Express, Fastify, Gin |

A parameter matches one path segment; a wildcard, `{name...}` or a `path` converter matches the
rest of the path. `method` is upper case, or `ANY` for a route that takes every method. Routes are
upserted, so sending them again is harmless; the first 500 of each request are kept. The answer is
`{"stored": 2}`.

## 📈 `POST /api/hits`

How many requests each route served since the last report: every 10 seconds while requests come
in, and once more when the app exits.

```json
{"service": "shop", "hits": [{"method": "GET", "path": "/users/:id", "count": 12}]}
```

## 🔐 `POST /api/crypto`

Batched runtime cryptographic asset observations (algorithms, cipher modes, key sizes, KDFs,
accepted JWT `alg` headers, and negotiated TLS protocols/cipher suites) sent every 10 seconds,
on exit, and during serverless `flush()`. Up to `1000` distinct entries per batch; deduplicated
server-side by fingerprint with accumulated `uses` counts and automatic PQC risk classification
(see [docs/cbom.md](cbom.md)):

```json
{
  "service": "shop",
  "language": "python",
  "environment": "production",
  "release": "v1.4.2",
  "assets": [
    {
      "asset_type": "algorithm",
      "algorithm": "AES-256-GCM",
      "primitive": "ae",
      "mode": "gcm",
      "key_bits": 256,
      "library": "cryptography",
      "api": "cryptography.aead.AESGCM",
      "file": "app/crypto.py",
      "line": 18,
      "function": "encrypt_token",
      "uses": 42
    },
    {
      "asset_type": "protocol",
      "algorithm": "TLSv1.3",
      "primitive": "tls",
      "protocol_version": "1.3",
      "cipher_suite": "TLS_AES_256_GCM_SHA384",
      "target": "api.stripe.com:443",
      "library": "ssl",
      "api": "ssl.SSLSocket.do_handshake",
      "uses": 7
    }
  ]
}
```

The answer is `{"stored": 2, "new": 2, "updated": 0, "rejected": 0}`. Older collectors that return
`404` cause the agent to stop sending `/api/crypto` silently (fail-open).

## 🛡️ `GET /api/policy?service=<name>`

Agents poll this endpoint periodically (`IAST_POLICY_POLL_SECONDS`, default `30` s when
`IAST_COLLECTOR` is set, `0` in FaaS/serverless) with `If-None-Match` (and `Authorization: Bearer`
when `--token` is enabled) to hot-reload runtime controls without restarting the app:

```json
{
  "service": "shop",
  "version": 2,
  "source": "service",
  "enabled": true,
  "mode": "block",
  "block_rules": [],
  "unblock_rules": ["reflected-xss"],
  "disabled_rules": null,
  "exclude_paths": ["/health", "/metrics", "/static/*"],
  "updated_at": "2026-12-04T10:00:00Z"
}
```

- **`null` fields** inherit the agent's local startup environment variables (and any global `*` policy
  defaults are already merged server-side into the effective response).
- **Default block-all semantics**: in `block` mode, all blockable exploit rules are blocked by
  default when `block_rules` is empty/null. Adding a rule to `unblock_rules` downgrades it to
  detect-only without restarting, and takes precedence over `block_rules`.
- **Caching & fail-open**: responses carry a strong `ETag` (`If-None-Match` returns `304 Not Modified`).
  Network errors, timeouts, or non-`200` responses leave the agent's current active configuration
  untouched.

- Prefer the route's **template**, when the framework has matched one: the counts land on it
  exactly, and the number of distinct paths stays small.
- A **raw path** (`/users/42`) also works: the collector matches it against the app's templates.
  `HEAD` counts for `GET`, and an `ANY` route takes every method.
- A path that matches no route (a 404, a scanner) is **dropped**.
- Send at most **1000 paths per report**; count the rest in the next one.

The answer says how many routes ran for the first time: `{"first_runs": 1}`.

## 🛡️ Rules and sinks

The collector knows these rules, and gives each its severity:

| Rule | CWE | Severity |
|---|---|---|
| `sql-injection` | 89 | critical |
| `nosql-injection` | 943 | critical |
| `ldap-injection` | 90 | critical |
| `command-injection` | 78 | critical |
| `argument-injection` | 88 | medium |
| `path-traversal` | 22 | high |
| `ssrf` | 918 | critical |
| `code-injection` | 94 | critical |
| `ssti` | 1336 | critical |
| `insecure-deserialization` | 502 | critical |
| `xxe` | 611 | critical |
| `regex-injection` | 1333 | high |
| `reflected-xss` | 79 | high |
| `open-redirect` | 601 | medium |
| `weak-hash` | 328 | medium |
| `insecure-cookie` | 1004 | medium |

An agent may report a rule of its own (the Node.js agent's `prototype-pollution`, say): the
collector keeps the severity the agent sends.

Name sinks after the call, so the map can group them: `sqlite3.Cursor.execute`,
`subprocess.Popen`, `pg.Client.query`, `child_process.exec`, `fs.readFile`,
`java.sql.Statement.executeQuery`, `java.lang.ProcessBuilder.start`, `database/sql.DB.Query`,
`os/exec.Command`.

## ✅ Checking an agent

Validate what an agent sends against the schemas. The Python agent's own test does it with the
findings it writes:

```python
import json, jsonschema

schema = json.load(open("spec/protocol/finding.schema.json"))
reports = [json.loads(line) for line in open("iast-findings.jsonl")]
jsonschema.validate(reports, schema)
```
