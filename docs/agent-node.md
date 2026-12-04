# 🟩 The Node.js agent

Kova's Node.js / TypeScript agent (`@kova/agent`, in [`agents/node/`](../agents/node)) runs inside
your Node.js process with **no code changes** and **zero third-party runtime dependencies**. It
supports Express (v4 & v5), Fastify, Koa (`@koa/router`), NestJS, and raw `node:http` / `node:https`
servers across Node 18, 20, and 22+.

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

### Attach via `NODE_OPTIONS` (recommended — zero command changes)

Set `NODE_OPTIONS` and start your app normally with `npm`, `yarn`, `pnpm`, `node`, `pm2`, or `tsx` —
zero changes to application code or `package.json`:

```sh
# CommonJS (and mixed CJS/ESM):
export NODE_OPTIONS="--require /opt/kova/agents/node/register.cjs"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="shop"
export IAST_MODE="report"   # or "block"

npm start                   # or yarn start / pnpm start / node server.js
```

For native ESM (`"type": "module"`, Node 18.19+ / 20.6+ / 22+), use `--import`:

```sh
export NODE_OPTIONS="--import /opt/kova/agents/node/register.mjs"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="shop"

npm start                   # or yarn start / pnpm start / node server.mjs
```

If `NODE_OPTIONS` is already set (for example `--enable-source-maps`), append to it. Set
`IAST_ENABLED=0` to turn Kova off without changing your deployment. You can also pass the flag
directly on `node` before your script: `node --require /opt/kova/agents/node/register.cjs server.js`.

### Optional CLI launcher (`kova-node`) for local dev & CI

For local runs or CI pipelines where you want `--fail-on` exit codes and automatic SARIF 2.1.0
generation on exit, wrap your start command with `kova-node`:

```sh
# From this repository checkout:
node agents/node/bin/kova-node.js --collector http://localhost:8800 --service shop -- node server.js

# Or with @kova/agent installed (globally or in devDependencies):
kova-node --collector http://localhost:8800 --service shop -- node server.js
kova-node --collector http://localhost:8800 --service shop --mode block -- node dist/main.js
```

Try the bundled Express demo app right away (after starting `kova-server` on port `8800`):

```sh
cd agents/node && npm install --no-audit --no-fund
node bin/kova-node.js --collector http://localhost:8800 --service express-demo -- \
  node examples/express-demo.js \
    "GET /file?name=express-demo.js" \
    "GET /file?name=../../etc/passwd" \
    "GET /greet?name=<script>alert(1)</script>"
```

| Option | Default | Meaning |
|---|---|---|
| `--collector URL` | `IAST_COLLECTOR` | Collector base URL (`http://` or `https://`), e.g. `http://localhost:8800` |
| `--service NAME` | `IAST_SERVICE`, else script name | Application name shown in the dashboard |
| `--token TOKEN` | `IAST_TOKEN` | Bearer token when `kova-server` runs with `--token` |
| `--mode report\|block` | `report` | `block` stops exploits before execution and returns HTTP `403` |
| `--env NAME` | `IAST_ENV` | Deployment environment tag (e.g. `production`, `staging`, `ci`) |
| `--release TAG` | `IAST_RELEASE` | Deployed version or commit SHA (e.g. `v1.4.2`) |
| `--block-rules LIST` | `IAST_BLOCK_RULES` | Optional comma-separated allowlist of rules to block in `block` mode |
| `--unblock-rules LIST` | `IAST_UNBLOCK_RULES` | Comma-separated rules removed from blocking (still detected & reported) |
| `--exclude-paths LIST` | `IAST_EXCLUDE_PATHS` | Comma-separated glob patterns to skip completely (e.g. `/health,/static/*`) |
| `--output FILE` | `iast-findings.jsonl` | JSON lines file where findings are appended |
| `--sarif FILE` | Next to `--output` | SARIF 2.1.0 file generated when the command exits |
| `--fail-on SEVERITY` | None | Exit with code `1` if any finding is at least `critical`, `high`, `medium`, or `low` |
| `--append` | Off | Keep findings from earlier runs instead of overwriting `--output` |

### Docker

```dockerfile
FROM node:22-slim
WORKDIR /app
COPY . .
COPY kova/agents/node /opt/kova/node

ENV NODE_OPTIONS="--require /opt/kova/node/register.cjs" \
    IAST_COLLECTOR=http://kova-collector:8800 \
    IAST_SERVICE=shop-api \
    IAST_MODE=block \
    IAST_OUTPUT=/dev/null

CMD ["node", "dist/server.js"]
```

### Kubernetes

```yaml
env:
  - name: NODE_OPTIONS
    value: --require /opt/kova/node/register.cjs
  - name: IAST_COLLECTOR
    value: http://kova-collector.security.svc:8800
  - name: IAST_SERVICE
    value: checkout-node
  - name: IAST_MODE
    value: block
  - name: IAST_TOKEN
    valueFrom:
      secretKeyRef:
        name: kova-agent
        key: token
```

### Programmatic startup

When `NODE_OPTIONS` cannot be set, install the agent at the very top of your entrypoint before
importing frameworks or database drivers:

```js
require('@kova/agent').install();
const express = require('express');
```

<a id="report-and-block-mode"></a>
## 🛡️ Report and block mode

- **Report mode** (`report`, default): observes and reports vulnerabilities and attacks without
  altering request execution.
- **Block mode** (`block`, RASP): throws `KovaBlocked` right before an **exploit** reaches a sink,
  and aborts reflected XSS or offsite open redirects before the response hits the wire, returning
  HTTP `403` (with an empty body on `HEAD`).
  - Harmless values reaching vulnerable sinks are **never** blocked — only confirmed attacks.
  - Even if an Express catch-all `(err, req, res, next)` handler, a Fastify `setErrorHandler`, or a
    Koa `try { await next() } catch` middleware catches `KovaBlocked`, Kova still prevents the sink
    from running and enforces HTTP `403` on the response.

<a id="in-ci"></a>
## 🤖 In CI & GitHub Actions

Run your integration tests through `kova-node` to fail builds on runtime vulnerabilities and upload
SARIF 2.1.0 directly to GitHub Code Scanning:

```yaml
name: Runtime security (Kova Node.js IAST)
on: [push, pull_request]

jobs:
  iast-node:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "22"
      - run: npm ci
      - name: Run integration tests under Kova
        run: |
          kova-node --fail-on high --sarif kova-node.sarif -- npm run test:integration
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: kova-node.sarif
```

<a id="settings"></a>
## ⚙️ Settings

The Node.js agent honors the exact same `IAST_*` environment variables as the Python agent:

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
| `IAST_APP_PACKAGES` | None | Comma-separated packages under `node_modules` to treat as your own app code (useful in monorepos) |
| `IAST_QUIET` | Off | Suppress per-finding lines on stderr (`1`/`true`) |
| `IAST_DEBUG` | Off | Log internal agent diagnostics to stderr (`1`/`true`) |
| `IAST_FLUSH_ON_REQUEST` | Auto *(on in FaaS)* | Deterministically flush routes, findings, and hits before each request/invocation settles (auto-enabled on AWS Lambda, Cloud Functions, Cloud Run, and Azure Functions) |
| `IAST_FLUSH_TIMEOUT_MS` | `1500` | Strict fail-open timeout in milliseconds (`50`–`10000`) for per-request flush |
| `IAST_ENABLED` | On | Set `0`/`false` to disable instrumentation without changing startup commands |

<a id="what-it-covers"></a>
## 🧩 What it covers

- **Web frameworks**: Express (v4 & v5, including nested `Router` mounts and `multer` file uploads),
  Fastify (`onRoute`, `onRequest`, `preHandler`, `onSend`, `setErrorHandler`), Koa + `@koa/router` /
  `koa-router`, NestJS (Express & Fastify adapters), raw `node:http` / `node:https`, and native
  **AWS Lambda** HTTP triggers (API Gateway v1/v2, ALB, Function URLs — see [docs/serverless.md](serverless.md)).
- **SQL databases & ORMs**: `pg`, `mysql2` (callback & `/promise`), `sqlite3`, `better-sqlite3`,
  `mssql`, `sequelize`, `typeorm`, and `@prisma/client` raw queries (`$queryRawUnsafe`, `$executeRawUnsafe`).
- **NoSQL, LDAP & XML**: `mongodb`, `mongoose`, `ldapjs`, `ldapts`, `libxmljs`/`libxmljs2`,
  `fast-xml-parser` (`processEntities: true`).
- **HTTP clients**: `node:http`, `node:https`, global `fetch` (`undici`, including redirect-hop SSRF
  validation), `axios`, `got`.
- **Commands, files, code, templates, deser, crypto & merge**: `node:child_process` (`exec*`, `spawn*`,
  `execFile*`, including `sh -c`), `node:fs` & `node:fs/promises`, Express `res.sendFile`, `node:vm`,
  `ejs`, `pug`, `handlebars`, `nunjucks`, `js-yaml`, `node-serialize`, `node:crypto` (`md5`/`sha1`),
  and `lodash` (`merge`, `mergeWith`, `defaultsDeep`, `set`, `setWith`).

<a id="what-it-detects"></a>
## 🛡️ What it detects

The Node.js agent passes **100%** of applicable cross-language conformance vectors in
[`spec/vectors/`](../spec/vectors) plus Node-specific **Prototype Pollution**:

| Rule | Severity | Sinks | Attack (blocked in `block` mode) | Vulnerable (reported, never blocked) |
|---|---|---|---|---|
| `sql-injection` (CWE-89) | critical | `pg`, `mysql2`, `sqlite3`, `better-sqlite3`, `mssql`, Sequelize, TypeORM, Prisma raw | Breaks literal quoting, injects clauses/comments, or accesses MySQL `@@` vars | Input sits inside a string literal, number, or identifier |
| `nosql-injection` (CWE-943) | critical | `mongodb`, `mongoose` | Request supplies operator objects (`{"$ne": null}`), operator keys (`$gt`), or alters `$where`/`$function` JS | Input sits inside `$where`/`$function` JS |
| `ldap-injection` (CWE-90) | critical | `ldapjs`, `ldapts` | Breaks filter syntax, injects `*` wildcard, or splits DN | Unescaped input in LDAP filter or DN |
| `command-injection` (CWE-78) | critical | `child_process` (`exec*`, `spawn*`, `execFile*`, `sh -c`) | Injects `;`, `\|`, `&`, `$(`, backtick, newline, or breaks quoting | Input is a shell word or selects the executable |
| `argument-injection` (CWE-88) | medium | `child_process` (`spawn*`, `execFile*`, shell) | Input starts with `-` before `--` end-of-options | Input contains spaces inside shell command |
| `path-traversal` (CWE-22) | high | `fs`, `fs/promises`, Express `res.sendFile` | Contains `..`, NUL byte, or targets sensitive paths (`/etc`, `.ssh`, `.env`...) | Input selects a filename or non-sensitive path |
| `ssrf` (CWE-918) | critical | `http`, `https`, `fetch` (+ redirects), `axios`, `got` | Targets loopback, private RFC1918, CGNAT/cloud metadata, IPv6 NAT64/6to4/Teredo, or non-`http(s)` scheme | Input chooses an external host |
| `code-injection` (CWE-94) | critical | `vm.runIn*`, `vm.Script`, `vm.compileFunction` | Injects JavaScript expressions/statements | Input sits inside one literal |
| `ssti` (CWE-1336) | critical | `ejs`, `pug`, `handlebars`, `nunjucks` | Injects `{{ }}`, `{% %}`, `<% %>`, or `#{ }` template syntax | Plain text concatenated into template source |
| `insecure-deserialization` (CWE-502) | critical | `js-yaml` (unsafe schema / `!!js/function`), `node-serialize` | Executable tags (`!!js/function`, `_$$ND_FUNC$$_`) | Untrusted input passed to unsafe deserializer |
| `xxe` (CWE-611) | critical | `libxmljs` (`noent`/`dtdload`), `fast-xml-parser` (`processEntities`) | Declares external entities (`<!ENTITY ... SYSTEM/PUBLIC>`) | Untrusted XML parsed with entities enabled |
| `regex-injection` (CWE-1333) | high | `RegExp` analysis (`checkRegex`) | Nested quantifiers (`(a+)+`) or overlapping alternations (`(a\|a)+`) | Input compiled as a regex |
| `reflected-xss` (CWE-79) | high | HTML responses (plain, `gzip`, `deflate`, `br`) | Unescaped HTML/event markup reflected from request | — |
| `open-redirect` (CWE-601) | medium | Response `Location` header | Redirects off-site (incl. backslash/whitespace tricks) or `javascript:`/`data:` | Input controls an on-site redirect target |
| `weak-hash` (CWE-328) | medium | `crypto.createHash('md5' \| 'sha1')` | — | Request input hashed with MD5/SHA-1 (value redacted) |
| `insecure-cookie` (CWE-1004) | medium | Response `Set-Cookie` headers | — | Missing `HttpOnly`, `SameSite`, or `Secure` over HTTPS (`Max-Age=0` ignored) |
| `prototype-pollution` (CWE-1321) | high | `lodash` (`merge`, `defaultsDeep`, `set`), `checkMerge` | Request input carries `__proto__` or `constructor.prototype` keys into deep merge/set | — |

<a id="known-limits"></a>
## 🚧 Known limits

- **Native `eval` and `new RegExp`**: JavaScript engines do not allow safely monkey-patching direct
  `eval()` syntax or the global `RegExp` constructor without breaking V8 internals and libraries.
  `node:vm` sinks are hooked automatically; for custom dynamic regexes or custom deep-merge utilities,
  Kova exposes optional `checkRegex` and `checkMerge` helpers.
- **TypeScript source maps**: Kova uses Node's built-in `module.findSourceMap()` when `--enable-source-maps`
  is active so findings point directly at `.ts` files and lines.
- **ESM monkey-patching**: CommonJS `require()` modules (including ESM apps importing CJS packages
  like Express, `pg`, or `lodash`) are hooked via `Module._load`. Pure-ESM built-ins (`node:fs`,
  `node:child_process`, `node:http`, `node:crypto`, `node:vm`, global `fetch`) are hooked directly on
  the runtime exports.
- **Scope (backend & SSR server layer only)**: Kova covers backend APIs and the **server-side**
  rendering layer of SSR/BFF frameworks running on Node.js (e.g. Next.js, Nuxt, Remix, SvelteKit
  via `node:http` hooks). Client-side browser SPA/DOM code (DOM XSS, `innerHTML`, `localStorage`) and
  stored XSS across databases are out of scope.
- **Serverless / AWS Lambda**: native Lambda HTTP event adapters (API Gateway v1/v2, ALB, Function
  URLs), Lambda Layers, `kova-lambda-wrapper`, and freeze-safe flush are built in — see
  [docs/serverless.md](serverless.md).
