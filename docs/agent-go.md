# 🐹 The Go agent

Kova's Go agent ([`agents/go/`](../agents/go)) instruments **Go 1.22+** web services and AWS Lambda
handlers with **zero third-party runtime dependencies** in the core module. Because Go compiles to
static native binaries without a runtime VM hook, Kova provides **compile-time `-toolexec` AST
instrumentation** via `kova-go build` (zero application code changes, zero edits to `go.mod`) as
well as an **explicit SDK** for routers and custom pipelines.

**On this page:**
[Building & starting it](#starting-it) ·
[Framework & Lambda SDK](#framework-sdk) ·
[Docker & Kubernetes](#docker-k8s) ·
[Report & block mode](#report-and-block-mode) ·
[In CI & GitHub Actions](#in-ci) ·
[Settings](#settings) ·
[What it detects](#what-it-detects) ·
[Go-specific notes](#go-notes)

---

<a id="starting-it"></a>
## 🚀 Building & starting it

### 1. Download or build the `kova-go` CLI

Download a prebuilt standalone archive (`kova-go-<version>-<os>-<arch>.tar.gz`, bundling `bin/kova-go`
and the stdlib-only runtime source) from **[GitHub Releases](https://github.com/javixeneize/kova/releases)**,
or build directly from this repository (requires Go 1.22+):

```sh
go build -C agents/go -o /usr/local/bin/kova-go ./cmd/kova-go
```

*(You can also run it directly from a checkout with `KOVA_GO_AGENT_DIR=/path/to/kova/agents/go`.)*

### 2. Build your Go app with zero code changes (`kova-go build`)

Replace `go build` with `kova-go build` — no imports, middleware edits, or `go.mod` changes
required:

```sh
kova-go build -o myapp .

# Run normally with standard IAST_* environment variables:
IAST_COLLECTOR=http://localhost:8800 \
IAST_SERVICE=orders-go \
IAST_MODE=report \
  ./myapp
```

`kova-go` also wraps `go run` and `go test`, forwarding flags like `-race`, `-tags`, `-trimpath`,
and cross-compilation env vars (`GOOS`, `GOARCH`, `CGO_ENABLED`):

```sh
kova-go run .
kova-go test -race ./...

# Cross-compile for AWS Lambda (provided.al2023, static Linux binary):
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 kova-go build -o bootstrap .
```

### Try the bundled Go demos right away

Start `kova-server` on `http://localhost:8800`, then run the zero-code `net/http` demo (zero Kova
imports in its `main.go` or `go.mod`):

```sh
kova-go build -o /tmp/nethttp-demo ./agents/go/examples/nethttp-demo

IAST_COLLECTOR=http://localhost:8800 IAST_SERVICE=go-nethttp-demo IAST_MODE=report \
  /tmp/nethttp-demo \
  "GET /users/safe?name=%27%20OR%20%271%27=%271" \
  "GET /users?name=alice" \
  "GET /users?name=%27%20OR%20%271%27=%271" \
  "GET /file?name=../../etc/passwd" \
  "GET /ping?host=localhost%3Bid" \
  "GET /fetch?url=http://169.254.169.254/latest/meta-data/" \
  "GET /render?tpl=%7B%7B.Secret%7D%7D" \
  "GET /greet?name=%3Cscript%3Ealert(1)%3C/script%3E"

# Re-run in RASP block mode (confirmed attacks return HTTP 403)
IAST_COLLECTOR=http://localhost:8800 IAST_SERVICE=go-nethttp-demo IAST_MODE=block \
  /tmp/nethttp-demo "GET /file?name=hello.txt" "GET /file?name=../../etc/passwd"
```

---

<a id="framework-sdk"></a>
## 🧩 Framework & Lambda SDK

`kova-go build` automatically instruments stdlib `net/http` (`http.ListenAndServe`,
`http.ListenAndServeTLS`, `http.Handle`, `http.HandleFunc`, `http.Redirect`, `http.SetCookie`,
`http.ServeFile`, `http.Get`/`Head`/`Post`/`PostForm`), `database/sql.Open`, `os` file APIs,
`os/exec`, `text/template` / `html/template`, `crypto/md5` / `crypto/sha1`, `encoding/gob`,
`regexp`, and `github.com/aws/aws-lambda-go/lambda.Start*`.

For third-party routers or explicit SDK integration (without adding third-party deps to your build),
import `github.com/javixeneize/kova/agents/go`:

### `net/http` (Go 1.22+ patterns)

```go
mux := kova.NewServeMux() // drop-in wrapper with automatic startup route discovery
mux.HandleFunc("GET /users/{id}", getUser)
http.ListenAndServe(":8080", mux)
// Or wrap any existing http.Handler: http.ListenAndServe(":8080", kova.Middleware(existingMux))
```

### Gin

```go
r := gin.New()
r.Use(gin.Recovery())
r.Use(func(c *gin.Context) { kova.HandleGinContext(c) }) // recovers BlockedError before gin.Recovery()
r.GET("/users/:id", getUser)

// WrapGin discovers r.Routes() -> POST /api/routes, extracts :param sources, and inspects responses.
http.ListenAndServe(":8080", kova.WrapGin(r))
```

### Echo, Chi & Fiber

```go
// Echo
http.ListenAndServe(":8080", kova.WrapEcho(e))
// Or middleware: e.Use(echo.WrapMiddleware(kova.EchoMiddleware(e)))

// Chi
r := chi.NewRouter()
r.Use(kova.ChiMiddleware(r)) // walks nested SubRoutes lazily & extracts {param}
// Or wrap top-level router: http.ListenAndServe(":8080", kova.WrapChi(r))

// Fiber (fasthttp adapter)
// Report routes with kova.SendRoutes("fiber", kova.DiscoverFiberRoutes(app))
// Wrap requests via kova.RunFiberRequest(kova.FiberRequest{...}, next)
```

### AWS Lambda Go (`provided.al2023` / `aws-lambda-go`)

- **Zero-code with `kova-go build`:** `lambda.Start(handler)`, `lambda.StartWithOptions`,
  `lambda.StartWithContext`, and `lambda.StartHandler*` are automatically wrapped at compile time.
- **Explicit SDK:** `lambda.Start(kova.WrapLambda(handler))` (or `kova.WrapLambdaHandler(h)`).
- Automatically parses **API Gateway HTTP API (v2)**, **Lambda Function URLs**, **API Gateway REST
  API (v1)**, **ALB**, and non-HTTP events (SQS, S3, EventBridge), inspects returned HTTP responses
  (including base64-gzipped HTML), returns typed HTTP `403` responses in `block` mode, and flushes
  deterministically before Lambda freezes. See **[docs/serverless.md](serverless.md)** for full
  serverless details.

### Direct data-layer helpers (`pgx`, `sqlx`, GORM, MongoDB, LDAP)

For database clients that bypass `database/sql.Open`, call Kova's lightweight check helpers before
execution:

- `kova.OpenSQL(driverName, dsn)` — wraps any `database/sql` driver (SQLite, `pgx/v5/stdlib`, `lib/pq`, `mysql`)
- `kova.CheckSQL(ctx, query, "postgres", "pgx.Query")` — direct check for `pgxpool`, `sqlx`, or GORM `Raw`/`Exec`
- `kova.WrapHTTPClient(client)` / `kova.WrapHTTPTransport(rt)` — SSRF URL, redirect & `DialContext` protection
- `kova.CheckMongoQuery(ctx, "mongo.Find", filter)` — inspects `bson.M`, `bson.D`, `bson.A`, or `map[string]any`
- `kova.CheckLDAPSearch(ctx, baseDN, filter)` / `kova.CheckLDAPBind(ctx, dn)` — RFC 4515 / 4514 inspection

---

<a id="docker-k8s"></a>
## 🐳 Multi-stage Docker & Kubernetes

### Multi-stage `Dockerfile` (distroless / scratch runtime)

Because instrumentation is baked in at build time by `kova-go build`, the final container image
needs **zero extra binaries or sidecar libraries**:

```dockerfile
# Stage 1: Build kova-go and compile the instrumented Go binary
FROM golang:1.23-alpine AS builder
WORKDIR /src

# Build kova-go CLI (or copy a prebuilt kova-go binary + agents/go source)
COPY kova/agents/go /opt/kova/agents/go
RUN go build -C /opt/kova/agents/go -o /usr/local/bin/kova-go ./cmd/kova-go

COPY go.mod go.sum ./
RUN go mod download
COPY . .

ENV KOVA_GO_AGENT_DIR=/opt/kova/agents/go
RUN CGO_ENABLED=0 GOOS=linux kova-go build -trimpath -o /out/app .

# Stage 2: Minimal distroless image (zero shell, zero Go toolchain)
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/app /app

ENV IAST_COLLECTOR="http://kova-collector:8800" \
    IAST_SERVICE="orders-go" \
    IAST_MODE="block" \
    IAST_OUTPUT="/dev/null"

ENTRYPOINT ["/app"]
```

### Kubernetes

```yaml
env:
  - name: IAST_COLLECTOR
    value: http://kova-collector.security.svc:8800
  - name: IAST_SERVICE
    value: orders-go
  - name: IAST_MODE
    value: block
  - name: IAST_OUTPUT
    value: /dev/null
  - name: IAST_TOKEN
    valueFrom:
      secretKeyRef:
        name: kova-agent
        key: token
```

Set `IAST_ENABLED=0` in the Deployment env to disable instrumentation instantly without rebuilding
the container image.

---

<a id="report-and-block-mode"></a>
## 🛡️ Report and block mode

- **`IAST_MODE=report` *(default)*:** observes and reports vulnerabilities and confirmed attacks
  (**Exploited**) without altering control flow.
- **`IAST_MODE=block` *(RASP)*:**
  - Sink hooks (`sql.Open`, `os.Open`/`ReadFile`/`WriteFile`/`Remove*`, `exec.Command*`, SSRF
    `RoundTripper`/`CheckRedirect`/`DialContext`, `template.Parse`, `CheckMongoQuery`, `CheckLDAP*`)
    abort confirmed exploits **before execution** and return `*kova.BlockedError` (checkable with
    `kova.IsBlocked(err)`).
  - HTTP middleware & AWS Lambda wrappers buffer `3xx` redirects and HTML responses (up to 512 KB,
    including gzipped HTML) in `block` mode so reflected XSS and open redirects are replaced cleanly
    with HTTP `403 Forbidden` (empty body on `HEAD`) before bytes hit the wire.
  - Benign traffic reaching vulnerable code and posture rules (`weak-hash`, `insecure-cookie`,
    Go RE2 `regex-injection`) are **never blocked**.

---

<a id="in-ci"></a>
## 🤖 In CI & GitHub Actions (SARIF 2.1.0)

Build or test with `kova-go`, convert the JSONL findings to SARIF 2.1.0 with `kova-go sarif` (or set
`IAST_SARIF` when calling `kova.Shutdown()`), and upload directly to GitHub Code Scanning:

```yaml
name: Runtime security (Kova Go IAST)
on: [push, pull_request]

jobs:
  iast-go:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.23"
      - name: Run integration suite under Kova
        env:
          IAST_SERVICE: my-go-api
          IAST_OUTPUT: kova-go.jsonl
          IAST_FLUSH_ON_REQUEST: "1"
        run: |
          kova-go test -v ./integration/...
          kova-go sarif kova-go.jsonl -o kova-go.sarif
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: kova-go.sarif
```

---

<a id="settings"></a>
## ⚙️ Settings

| Variable | Default | Meaning |
|---|---|---|
| `IAST_COLLECTOR` | None | Collector base URL (`http://` or `https://`); telemetry streams asynchronously |
| `IAST_SERVICE` | Binary basename *(or FaaS fn name)* | Service name recorded in findings, routes, and hits |
| `IAST_TOKEN` | None | Bearer token for `kova-server` (`Authorization: Bearer <token>`) |
| `IAST_MODE` | `report` | `report` (IAST only) or `block` (IAST + RASP blocking; all blockable rules enabled by default) |
| `IAST_BLOCK_RULES` | None *(all blockable)* | Optional comma-separated allowlist of rule IDs to block when `IAST_MODE=block` |
| `IAST_UNBLOCK_RULES` | None | Comma-separated rule IDs removed from blocking (still detected & reported; overrides `IAST_BLOCK_RULES` and block-all default) |
| `IAST_EXCLUDE_PATHS` | None | Comma-separated path glob patterns (`*` wildcard) skipped completely (e.g. `/health,/metrics,/static/*`) |
| `IAST_ENV` | None | Deployment environment tag (e.g. `production`, `staging`, `ci`, stored lowercase) |
| `IAST_RELEASE` | None | Deployed release version or commit SHA (e.g. `v1.4.2`) |
| `IAST_POLICY_POLL_SECONDS` | `30` *(`0` in FaaS)* | Live hot-reload policy poll interval against `GET /api/policy` (`0` disables polling; editable in dashboard **Protection** tab) |
| `IAST_OUTPUT` | `iast-findings.jsonl` *(`/tmp/...` in FaaS)* | JSON lines output path; set `/dev/null` when only using collector |
| `IAST_SARIF` | None | Optional SARIF 2.1.0 file written on `kova.Shutdown()` |
| `IAST_MIN_LENGTH` | `3` | Shorter values are ignored unless they carry attack metacharacters |
| `IAST_DISABLE` | None | Comma-separated rule IDs to suppress |
| `IAST_APP_PACKAGES` | None | Comma-separated package path prefixes treated as application code |
| `IAST_QUIET` | Off | Suppress per-finding stderr logs (`1`/`true`) |
| `IAST_DEBUG` | Off | Verbose agent diagnostics to stderr (`1`/`true`) |
| `IAST_FLUSH_ON_REQUEST` | Auto *(on in FaaS)* | Synchronously flush routes, findings, and hits before each request ends |
| `IAST_FLUSH_TIMEOUT_MS` | `1500` | Strict fail-open flush deadline (`50`–`10000` ms) |
| `IAST_ENABLED` | On | Instant kill-switch (`0`/`false`) without rebuilding |
| `KOVA_GO_AGENT_DIR` | Auto-detected | Build-time override pointing `kova-go` to `agents/go` module directory |
| `KOVA_INSTRUMENT_ALL` | Off | Build-time flag (`1`) to also rewrite non-stdlib third-party packages |
| `KOVA_TOOLEXEC_DEBUG` | Off | Build-time flag (`1`) logging rewritten packages during `kova-go build` |

---

<a id="what-it-detects"></a>
## 🛡️ What it detects

The Go agent passes **104/104** applicable shared conformance vectors in
[`spec/vectors/`](../spec/vectors):

| Rule | Severity | Go sinks | Attack (blocked in `block` mode) | Vulnerable (reported, never blocked) |
|---|---|---|---|---|
| `sql-injection` (CWE-89) | critical | `database/sql` (`Query*`, `Exec*`, `Prepare*`, `Tx`, `Conn`), `CheckSQL` (`pgx`/`sqlx`/GORM) | Quote/dollar-quote breakout, `UNION`, comments (parameterized `?`/`$1`/`%s` produce zero alerts) | Input concatenated inside literal, number, or identifier |
| `nosql-injection` (CWE-943) | critical | `CheckMongoQuery` (`bson.M`, `bson.D`, `bson.A`) | Operator objects (`{"$ne": null}`), operator keys (`$gt`), `$where` JS breakout | Plain value concatenated into `$where` JS |
| `ldap-injection` (CWE-90) | critical | `CheckLDAPSearch`, `CheckLDAPBind` | Filter structure breakout, `*` wildcard, or DN split | Unescaped input in filter or DN |
| `command-injection` (CWE-78) | critical | `os/exec.Command`, `CommandContext` (incl. `sh -c`, `bash -c`, `cmd /c`) | Shell metacharacters (`;`, `\|`, `&`, `$(`, backtick, newline) or broken quotes | User controls `argv[0]` executable or shell word |
| `argument-injection` (CWE-88) | medium | `os/exec.Command*` | Leading `-` flag before `--` end-of-options | Spaces splitting shell arguments |
| `path-traversal` (CWE-22) | high | `os.Open`, `OpenFile`, `ReadFile`, `WriteFile`, `Remove`, `RemoveAll`, `DirFS`, `http.ServeFile` | `..` traversal, NUL byte, or sensitive system/secret paths (`/etc/passwd`, `.ssh`, `.env`...) | Input picks filename or non-sensitive absolute path |
| `ssrf` (CWE-918) | critical | `http.Get`/`Head`/`Post`/`PostForm`, `http.DefaultTransport`, `WrapHTTPClient`, `DialContext` | Loopback, RFC1918, link-local metadata, CGNAT `100.64/10`, legacy IPv4, IPv6 NAT64/6to4/Teredo, non-`http(s)`, redirect-to-internal, DNS rebinding | Input controls external destination host |
| `ssti` (CWE-1336) | critical | `text/template.New(...).Parse`, `html/template.New(...).Parse`, `CheckTemplate` | Template syntax (`{{...}}`, `{{- ... -}}`, `{%...%}`) injected into source | Plain text concatenated into template source |
| `insecure-deserialization` (CWE-502) | critical | `encoding/gob.NewDecoder` | — | Untrusted request bytes reaching `encoding/gob` |
| `xxe` (CWE-611) | critical | `CheckXML` (for external-entity-resolving XML parsers) | Declares `<!ENTITY ... SYSTEM/PUBLIC>` or external DTD | Untrusted XML parsed with external entities enabled |
| `regex-injection` (CWE-1333) | high | `regexp.Compile*`, `MustCompile*` | *(Backtracking engines via `detection.ClassifyRegex`)* | User-controlled pattern compiled by Go RE2 *(see Go RE2 note below)* |
| `reflected-xss` (CWE-79) | high | HTML responses (plain & `gzip`) | Unescaped HTML/script/event markup reflected from request | — |
| `open-redirect` (CWE-601) | medium | `http.Redirect`, `Location` header | Off-site host (incl. backslash confusion), protocol-relative `//`, or `javascript:`/`data:` | User controls on-site redirect path |
| `weak-hash` (CWE-328) | medium | `crypto/md5` (`Sum`, `New`), `crypto/sha1` (`Sum`, `New`) | — | Request input hashed with MD5/SHA-1 (value redacted) |
| `insecure-cookie` (CWE-1004) | medium | `http.SetCookie`, `Set-Cookie` header | — | Missing `HttpOnly`, `SameSite`, or `Secure` over HTTPS (`Max-Age=0` ignored) |

---

<a id="go-notes"></a>
## 🔬 Go-specific engineering notes

- **Compile-time `-toolexec` AST rewriting & accurate line numbers:** `kova-go` intercepts Go's
  `compile` and `link` tools, pre-compiling `github.com/javixeneize/kova/agents/go` (and its stdlib
  dependencies) for the exact target `GOOS`/`GOARCH`/`CGO_ENABLED` and flags (`-race`, `-tags`).
  Rewritten files emit `//line` directives so `runtime.Callers` always attributes findings to your
  **original file paths and line numbers**, never temporary build paths. Local variable shadowing
  (e.g. a variable named `os` or `http`) is respected, orphaned imports are converted to blank `_`
  imports automatically, and `-V=full` stamps isolate instrumented build cache objects from normal
  `go build`.
- **Go RE2 linear-time regex semantics:** Unlike PCRE/V8/Python backtracking engines, Go's standard
  `regexp` package implements **RE2**, which guarantees linear-time $O(n)$ matching and is immune to
  catastrophic backtracking ReDoS. Consequently, `HookRegexpCompile*` reports user-controlled regex
  patterns (including nested quantifiers like `(a+)+$`) as non-blocking `vulnerable` with a Go RE2
  explanation rather than blocking them as ReDoS exploits, while `detection.ClassifyRegex` still
  passes the full cross-language ReDoS conformance vectors for third-party backtracking engines.
- **Three-layer SSRF & DNS-rebinding defense:** `SSRFRoundTripper` validates the initial URL,
  `WrapHTTPClient` inspects every `CheckRedirect` hop (catching external → `169.254.169.254`
  redirects), and `SSRFDialContext` resolves DNS once, checks every resolved IP against loopback,
  RFC1918, link-local, CGNAT `100.64.0.0/10`, IPv4-mapped IPv6, NAT64 `64:ff9b::/96`, 6to4
  `2002::/16`, and Teredo `2001:0000::/32`, and dials the validated IP directly so DNS cannot rebind
  between validation and TCP connect. Hardcoded internal service URLs without user input in the host
  never trigger false positives.
- **Zero-`unsafe` context propagation:** Context flows primarily via `context.Context`
  (`kova.WithRequestContext` / `kova.FromContext`) with a portable, zero-`unsafe` goroutine-local
  fallback guarded by O(1) atomic fast-paths for stdlib sinks that do not accept `context.Context`
  (such as `os.ReadFile` or `md5.Sum`). When spawning child goroutines inside an HTTP handler, pass
  `r.Context()` so context-aware sinks (`db.QueryContext`, `http.NewRequestWithContext`) keep full
  request attribution.
