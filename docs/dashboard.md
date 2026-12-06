# 📊 The collector and the dashboard

The collector (`kova-server`) is where every agent reports. It stores findings, events, routes, and
triage notes in a single SQLite file and serves the dashboard and its REST/SSE API. It requires only
Flask: the dashboard is pre-built inside `iast_server/static/`, so Node is not needed at runtime. 📦

**On this page:**
[Starting the collector](#starting-the-collector) ·
[Security & reverse proxy](#security) ·
[The data](#the-data) ·
[The dashboard](#the-dashboard) ·
[Real-time webhooks](#webhooks) ·
[The API](#the-api) ·
[Working on the dashboard](#working-on-the-dashboard)

---

<a id="starting-the-collector"></a>
## 🚀 Starting the collector

```sh
pip install -e ".[server]"     # once: Kova with Flask
kova-server
```

Without installing, from a checkout with Flask available:

```sh
python -m iast_server
```

It prints where it listens and which database it uses:

```text
Kova 0.4.0 on http://localhost:8800 (database: /path/to/iast.db)
```

Or run with **Docker / Docker Compose**:

```sh
# Official image (or build locally with `docker build -t kova-server .`)
docker run -p 8800:8800 -v kova-data:/data ghcr.io/javixeneize/kova-server:latest

# Or start the collector + full 4-language demo playground (Python, Node.js, Go, Java):
docker compose --profile demo up
```

| Option | Env var / Default | Meaning |
|---|---|---|
| `--host` | `IAST_SERVER_HOST`, else `127.0.0.1` | Bind address (`0.0.0.0` for containers or shared servers behind a reverse proxy) |
| `--port` | `IAST_SERVER_PORT`, else `8800` | Listen port |
| `--db` | `IAST_SERVER_DB`, else `iast.db` | SQLite database path (created automatically if missing) |
| `--token` | `IAST_SERVER_TOKEN` | Require `Authorization: Bearer <token>` on agent ingestion endpoints |
| `--allowed-host` | `IAST_SERVER_ALLOWED_HOSTS` *(comma-separated)* | Extra allowed `Host` header values for container/shared deployments (repeatable) |
| `--public-url` | `IAST_SERVER_PUBLIC_URL` | External dashboard URL (e.g. `https://kova.example.internal`) used to generate clickable deep-links inside webhook alerts |
| `--webhook-url` | `IAST_SERVER_WEBHOOK_URL` | Optional webhook URL seeded/synced on startup (auto-detects Slack, Discord, Teams, or generic) |
| `--webhook-type` | `IAST_SERVER_WEBHOOK_TYPE`, else `auto` | Override seeded webhook format: `auto`, `slack`, `discord`, `teams`, or `generic` |
| `--webhook-secret` | `IAST_SERVER_WEBHOOK_SECRET` | HMAC-SHA256 signing secret for the seeded webhook |
| `--webhook-min-severity` | `IAST_SERVER_WEBHOOK_MIN_SEVERITY`, else `high` | Minimum severity for the seeded webhook (`critical`, `high`, `medium`, `low`) |
| `--webhook-events` | `IAST_SERVER_WEBHOOK_EVENTS`, else `finding.new,attack.exploited` | Comma-separated triggers for the seeded webhook (`finding.new`, `attack.exploited`, `attack.blocked`) |
| `--allow-private-webhooks` | `IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS=1` | Opt in to sending webhooks to loopback or private-network URLs (disabled by default for SSRF protection) |
| `--password` | `IAST_SERVER_PASSWORD` | Enable built-in dashboard login (accepts plaintext or a `pbkdf2:sha256:...` hash from `--hash-password`) |
| `--user` | `IAST_SERVER_USER`, else `admin` | Dashboard login username when `--password` is configured |
| `--session-ttl` | `IAST_SERVER_SESSION_TTL`, else `43200` | Dashboard login session lifetime in seconds (`300`–`2592000`, default 12 hours) |
| `--secure-cookie` | `IAST_SERVER_SECURE_COOKIE=1` | Always set `Secure` on session cookies (auto-enabled on HTTPS / `X-Forwarded-Proto: https`) |
| `--hash-password` | *(CLI helper)* | Prompt for a password, print a PBKDF2-SHA256 hash usable in `IAST_SERVER_PASSWORD`, and exit |

Agents point at it with `--collector http://<host>:<port>` (and `--token` when configured). See
[agent.md](agent.md).

<a id="security"></a>
## 🔒 Security & reverse proxy

The collector stores attack payloads, request paths, and stack traces, so it defaults to strict
local-only settings:

- **DNS rebinding protection**: binds to `127.0.0.1` and accepts only `localhost` / `127.0.0.1` /
  `[::1]` `Host` headers by default. For a shared server, pass `--host 0.0.0.0 --allowed-host kova.example.internal`.
- **Agent token vs. built-in dashboard login**: `--token` authenticates agent telemetry
  (`POST /api/findings`, `POST /api/routes`, `POST /api/hits`, `POST /api/crypto`, `GET /api/policy`). To protect the
  dashboard UI and its read/triage/policy/webhook endpoints when exposed outside `localhost`, either
  set `--password` / `IAST_SERVER_PASSWORD` (built-in login with `HttpOnly`/`SameSite=Lax` cookies,
  per-session `X-Kova-CSRF` tokens, SHA-256 hashed SQLite sessions, PBKDF2-SHA256 hash support via
  `kova-server --hash-password`, and `429` brute-force rate limiting) **or** place `kova-server`
  behind your SSO / authenticating reverse proxy.
- **CSRF & XSS defenses**: state-changing API endpoints require JSON (`Content-Type: application/json`)
  plus `X-Kova-CSRF` when dashboard login is enabled, the dashboard never renders finding data with
  `v-html`, CSV exports escape spreadsheet formulas, and responses ship with a strict
  `Content-Security-Policy`.
- **SSE stream limits**: `/api/stream` caps concurrent open streams (default `64`, returning HTTP `503`
  when full) and sets `X-Accel-Buffering: no`.

Example **nginx** location for `/api/stream` behind SSO:

```nginx
location /api/stream {
    proxy_pass http://127.0.0.1:8800;
    proxy_http_version 1.1;
    proxy_set_header Host kova.example.internal;
    proxy_set_header Connection "";
    proxy_buffering off;
    proxy_read_timeout 3600s;
}
```

<a id="the-data"></a>
## 🗄️ The data

Everything lives in one SQLite database (`--db`, defaulting to `iast.db` in the working directory):

- **Do not commit or share `iast.db`.** It contains observed payloads, request parameters, and stack
  paths. The repository `.gitignore` excludes `*.db`.
- **Retention**: individual events are retained for **30 days** (feeding charts and 30-day attack
  counts). Findings, discovered routes, and triage notes are kept until you delete an app or reset the
  file.
- **Automatic migrations**: schema upgrades run automatically on startup. To back up first:
  `sqlite3 iast.db ".backup iast.db.before-upgrade"`.
- **Deleting data**: click the trash icon on an app's card or top bar to purge one app, or stop
  `kova-server` and remove the `.db` file to start clean.

<a id="the-dashboard"></a>
## 🖥️ The dashboard

The top bar holds the app switcher (`Kova / All applications` or the selected app), section tabs,
the **Export** menu, and (inside an app) the delete button. The theme switch (**Light**, **System**,
or **Dark**; dark by default) sits in the footer. 🌗

### 🏠 Applications

The home screen lists every application that has reported findings or routes.

![The applications home](images/applications.png)

- **Stacking filters**: filter by **Environment** (when apps report `IAST_ENV`), **Language**,
  **Framework** (scoped to the chosen language), **Max severity**, and **Attacks** outcome
  (*Exploited*, *All blocked*, *No attacks*). Each option displays the live matching count.
- **Summary tiles**: **Open vulnerabilities** and **Attacks** total the currently filtered apps.
  Clicking the total or any severity box opens the Vulnerabilities table pre-scoped to those apps;
  clicking the Attacks tile opens their attack log.
- **App cards**: show language, framework, environment, and release tags, open count by severity,
  top issue, attack summary, and sorting by *Severity*, *Most attacked*, *Recent*, or *A–Z*.

### 📱 Inside an app

**Overview.** Summary tiles for open vulnerabilities, attacks (total, blocked, exploited, distinct
attack vectors), and discovered/executed endpoints. Below: attacks over time (`Auto`, `1h`, `24h`,
`7d`, `30d`, toggleable between chart and table) next to the most severe open vulnerabilities.

![An app's overview](images/overview.png)

**Vulnerabilities.** One row per vulnerability (twins folded), with severity, rule, attacks on that
code, endpoint, last seen, first detected, and triage status. Supports search, severity/rule/status
filters, exact `Endpoint` and `Sink` drilldown filters, column sorting, compact/comfortable density,
and checkbox selection for bulk triage with an optional note.

![The vulnerabilities table](images/vulnerabilities.png)

**Attacks.** Attack history with one row per attack vector, showing blocked vs. exploited attempts,
endpoint, and last/first seen. Defaults to the last **30 days** (matching the tiles) with `24h`, `7d`,
`30d`, and `All` toggles plus outcome filtering (*All*, *Blocked*, *Exploited*). Triage status comes
from the underlying vulnerability (see [triage](how-it-works.md#triage)).

![The attack history](images/attacks.png)

**Endpoints.** Every route of the app: request hit count, open vulnerabilities, attacks, and last
exercised timestamp. The coverage bar shows how many discovered routes have actually executed;
**Not executed** routes highlight code your tests have not reached yet. Clicking any route with
findings opens the Vulnerabilities table filtered cleanly to that exact endpoint (including
parameterized templates like `/items/<int:id>`).

![The endpoints table](images/endpoints.png)

**Map.** Interactive attack-surface graph with endpoints on the left, sinks grouped by category on the
right (Database, OS commands, Files, Network, XML, Templates, LDAP, Code, Hashing, Regex, Responses),
and cubic links colored by state (*Exploited*, *Attack blocked*, *Vulnerable*, *Fixed or triaged*).
Hover a link to follow its path and inspect the finding, click a link to open its detail, click an
endpoint or sink box to filter Vulnerabilities, or export a self-contained **SVG**.

![The map of endpoints and dangerous calls](images/map.png)

**Crypto.** Live **Runtime CBOM (CycloneDX 1.6)** and **Post-Quantum Cryptography (PQC)** readiness
inventory across the whole fleet or the selected application: PQC readiness score, breakdown tiles
(*Weak / Broken*, *Quantum-vulnerable*, *Quantum-safe*, *TLS protocols*), filterable asset table
with source location (`file:line`), cipher suites, negotiated TLS targets, invocation counts, and
one-click **Export CycloneDX 1.6 CBOM** (`.cdx.json`). See [docs/cbom.md](cbom.md).

![Runtime CBOM and PQC readiness](images/cbom.png)

**Protection.** Live hot-reload policy editor (available both globally across all apps via the
`*` default policy and per-application as an override). Changes take effect automatically on every
connected Python, Node.js, Java, and Go agent (default poll interval: 30 s) **without restarting**:

- **Agent kill-switch & mode**: toggle between *Inherit env*, *Active*, or *Paused*, and switch
  between *Report (IAST)* and *Block (RASP)* live.
- **Per-rule RASP blocking**: in `block` mode, **all blockable exploit rules default to ON**.
  Toggle any individual rule off to downgrade it to *Report only* (`unblock_rules`) while keeping
  every other rule actively blocked, or silence any rule completely (`disabled_rules`).
- **Excluded paths**: add or remove glob patterns (`/health`, `/metrics`, `/static/*`) with
  one-click presets to skip instrumentation completely on noisy or latency-critical endpoints.
- **Reset to defaults**: clear a service or global policy override to revert agents back to their
  startup `IAST_*` environment variables.

**Alerts.** Manage real-time webhook destinations (**Slack**, **Discord**, **Microsoft Teams**, and
**Generic JSON** signed with **HMAC-SHA256**) from the UI, filter by event type, minimum severity,
application, and environment, configure anti-spam cooldowns, send live test pings, and inspect the
recent delivery history.

**Live.** Real-time SSE feed starting from *"From now"* (or switchable to `15m`, `1h`, `24h`, `7d`
history), with pause/resume buffering, kind filters (*All*, *Exploits*, *Blocked*, *Vulnerable*), and
search by rule label, path, service, or parameter.

### 🔬 Vulnerability & attack detail

Clicking any row or map link opens a full-window detail sheet. Use the header arrows to step through
the current filtered/sorted list, `Esc` or the back button to return, and **Copy issue** to copy a
ready-to-paste Markdown issue for GitHub or Jira, with the fix in a code block of the app's language.

- **Vulnerability view**: `Input → Code → Sink` flow, highlighted sink evidence, OWASP remediation
  guide with vulnerable vs. safe code snippets, triage controls + notes, related attacks on the same
  code, and technical details with copyable call stack.
- **Fixes in your app's language**: the remediation guide speaks Python, Node.js, Java or Go,
  whichever the app is written in (an app in another language gets the Python one, and the guide
  says so). Each language's guides live in one file under
  [`dashboard/src/guides/`](../dashboard/src/guides).
- **Attack view**: outcome banner, copyable payload, highlighted sink call, latest attempts timeline,
  and one-click link to the underlying vulnerability.

![A vulnerability, over the whole window](images/vulnerability.png)

While viewing an app's Overview or Attacks tab, real-time toast notifications appear as attacks arrive.

### 📦 Export

The **Export** button downloads the current scope as **SARIF 2.1.0** (`.sarif`), **CSV** (`.csv`,
formula-injection safe), or **Raw JSON** (`.json`):

- On **Vulnerabilities** (and Overview / Endpoints / Map): exports folded vulnerabilities
  (`view=vulnerabilities`) respecting the active table filters on the Vulnerabilities tab.
- On **Attacks** / **Live**: exports attacks (`kind=exploit&exclude_fp=1`), excluding false positives.

<a id="webhooks"></a>
## 🔔 Real-time webhooks

`kova-server` can push alerts in real time as findings and attacks arrive — configured either from
the dashboard's **Alerts** tab or via environment variables/CLI flags (`IAST_SERVER_WEBHOOK_URL`):

- **Supported providers:**
  - **Slack** (`slack`): rich Block Kit attachments with severity color bars and escaped mrkdwn (attacker payloads cannot trigger `<!channel>` or spoof links).
  - **Discord** (`discord`): rich Embeds with `allowed_mentions: {"parse": []}` (blocks `@everyone`/`@here` pings).
  - **Microsoft Teams** (`teams`): Adaptive Card v1.4 payloads compatible with both Teams Workflows (Power Automate) and legacy Incoming Webhooks.
  - **Generic JSON** (`generic`): structured payload matching [`spec/protocol/webhook.schema.json`](../spec/protocol/webhook.schema.json), optionally signed with **HMAC-SHA256**.
- **Events & anti-spam:** subscribe to `finding.new` (new vulnerabilities or reopened `fixed` findings), `attack.exploited` (unblocked exploits), and/or `attack.blocked` (RASP HTTP 403 blocks), filtered by `min_severity` (default `high`), `services`, and `environments` (`IAST_ENV`). A per-`(webhook, finding, event)` cooldown (default `300` s) suppresses burst duplicates during scans.
- **Security & reliability:** deliveries run asynchronously on a bounded background queue (never blocking agent ingestion), retry once on transient `5xx`/network failures, **never follow HTTP redirects**, redact stored secrets and URL tokens in API responses, and **block loopback, private, link-local, and cloud-metadata IP addresses by default** (pass `--allow-private-webhooks` or `IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS=1` for internal self-hosted receivers).

### Verifying HMAC-SHA256 signatures

When a signing secret is configured, Kova adds `X-Kova-Event`, `X-Kova-Delivery`, `X-Kova-Timestamp`, and `X-Kova-Signature-256: sha256=<hex>` (computed over the exact raw UTF-8 request body):

```python
import hashlib, hmac

def verify_kova_signature(secret: str, raw_body: bytes, header: str) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, (header or "").strip())
```

<a id="the-api"></a>
## 🔗 The API

All endpoints speak JSON (except `/api/stream` which is `text/event-stream` and `/api/export` which
sets file download headers). Agent `POST` routes honor `--token` when enabled.

The three agent routes are a protocol of their own, for agents in any language: see
[protocol.md](protocol.md).

| Route | Description |
|---|---|
| `POST /api/findings` | Ingest one finding or a batch of up to `1000` (agents) |
| `POST /api/routes` | Register discovered routes for an app, up to `1000` per batch (agents) |
| `POST /api/hits` | Report per-route request hit counts (agents) |
| `POST /api/crypto` | Ingest runtime cryptographic asset observations for CBOM & PQC analysis (agents) |
| `GET /api/crypto` | List observed runtime crypto assets + PQC readiness summary (`service`, `environment`, `risk`, `asset_type`, `primitive`, `q`, `limit`) |
| `GET /api/cbom` | Export standard **CycloneDX 1.6** CBOM JSON (`application/vnd.cyclonedx+json`, same filters as `/api/crypto`) |
| `GET /api/policy?service=<name>` | Fetch effective live protection policy with `ETag` / `304` (agents; honors `--token`) |
| `GET /api/policies` | List all stored policies (`*` global + per-service) and rule metadata |
| `GET /api/policy/<service>` | Fetch raw override, global default, and resolved effective policy for one app (`*` for global) |
| `PUT /api/policy/<service>` | Create or update a live runtime policy (`enabled`, `mode`, `block_rules`, `unblock_rules`, `disabled_rules`, `exclude_paths`) |
| `DELETE /api/policy/<service>` | Delete a stored policy override (reverts agents to global/local env defaults) |
| `GET /api/webhooks` | List configured webhooks (secrets redacted as `has_secret`, tokenized URLs masked as `url_masked`) |
| `POST /api/webhooks` | Create a real-time webhook (`name`, `kind`, `url`, `secret`, `events`, `min_severity`, `services`, `environments`, `cooldown_seconds`) |
| `GET /api/webhooks/<id>` | Get webhook details along with its 20 most recent delivery records |
| `PUT /api/webhooks/<id>` | Update a webhook (omit `url` or `secret` to keep existing values; pass `secret: ""` to clear) |
| `DELETE /api/webhooks/<id>` | Delete a webhook and its delivery log |
| `POST /api/webhooks/<id>/test` | Send a live synchronous test alert and return delivery status & latency |
| `GET /api/webhooks/<id>/deliveries` | List recent delivery attempts for one webhook (`limit`, default `20`, max `100`) |
| `GET /api/summary` | Global or single-app (`service=`, optional `environment=`) counts, severities, rules, environments, and top open paths |
| `GET /api/findings` | List findings; supports `view=vulnerabilities` (twin folding), `service`, `services` (comma list), `environment`, `severity`, `rule`, `kind`, `status`, `path` (exact or route template), `sink`, `exclude_fp=1`, `q`, `sort`, `order`, `limit` |
| `GET /api/findings/<id>` | Full finding detail with `notes`, recent `events`, and `related` findings |
| `PATCH /api/findings/<id>` | Update triage status (`{"status": "fixed", "note": "..."}`) |
| `POST /api/findings/bulk` | Bulk-update status (`{"ids": [...], "status": "...", "note": "..."}`) |
| `POST /api/findings/<id>/notes` | Add a triage note (`{"text": "..."}`) |
| `DELETE /api/findings/<id>/notes/<note>` | Delete a triage note |
| `GET /api/activity` | Event counts per time bucket (`service`, `window`: `auto`, `1h`, `24h`, `7d`, `30d`) |
| `GET /api/backlog` | Open vulnerabilities by severity over time (`service`, `window`: `auto`, `1h`, `24h`, `7d`, `30d`) |
| `GET /api/map` | Endpoints, sinks, edges, and coverage stats for one app (`service=` required) |
| `GET /api/events` | Recent agent reports (`service`, `after`, `limit`, `since`) |
| `GET /api/stream` | Server-sent events (`reports` batches; supports `Last-Event-ID`; returns `503` if max streams reached) |
| `GET /api/export` | Export `format=sarif`, `csv`, or `json` with the same filters as `GET /api/findings` |
| `DELETE /api/services/<name>` | Permanently delete all findings, routes, notes, and events for one app |
| `GET /api/auth/status` | Check whether dashboard login is enabled, active session state, and current `csrf_token` |
| `POST /api/auth/login` | Authenticate with `{username, password}`, setting the `HttpOnly` `kova_session` cookie (`429` on brute force) |
| `POST /api/auth/logout` | Revoke the active session in SQLite and clear the `kova_session` cookie |

Common HTTP error codes: `400` invalid payload or parameter · `401` missing/invalid bearer token ·
`403` disallowed `Host` header · `404` unknown finding/note · `503` too many concurrent SSE streams.

<a id="working-on-the-dashboard"></a>
## 🛠️ Working on the dashboard

The frontend source lives in `dashboard/` (Vue 3, Vite, Tailwind CSS) and requires **Node 20.19+**
(or **22.12+**):

```sh
cd dashboard
npm install
npm run dev      # hot-reload dev server proxying /api to 127.0.0.1:8800
npm run build    # compiles production bundle into iast_server/static/
```

Keep `kova-server` running on port `8800` during `npm run dev`. Because `iast_server/static/` is
committed so the collector runs without Node, always run `npm run build` before committing dashboard
changes.
