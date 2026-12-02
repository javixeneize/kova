# ⚡ Serverless & AWS Lambda

Kova instruments **AWS Lambda**, **Google Cloud Functions**, **Google Cloud Run**, and **Azure Functions** across **Java**, **Node.js**, **Python**, and **Go** with **zero application code changes**.

In serverless (FaaS) runtimes, the cloud provider freezes the execution environment the moment a handler returns. Kova detects FaaS environments automatically, flushes routes, findings, and hit counts synchronously before returning (within a strict fail-open latency budget), defaults the service name to the function name, and writes any local files under `/tmp`.

**On this page:**
[At a glance](#at-a-glance) ·
[Build Lambda Layers](#build-layers) ·
[Attach to AWS Lambda](#attach-aws-lambda) ·
[Supported HTTP triggers](#supported-triggers) ·
[IAST vs. RASP in Lambda](#iast-vs-rasp-lambda) ·
[Java SnapStart](#java-snapstart) ·
[Cloud Run, Cloud Functions & Azure](#other-clouds) ·
[IaC templates (SAM / Terraform / CDK)](#iac-templates) ·
[Cold-start & flush tuning](#tuning) ·
[Local Layer E2E](#local-e2e)

---

<a id="at-a-glance"></a>
## 🧭 At a glance

| Runtime | Packaging / Layer | Env var on your function | Zero-code hook |
|---|---|---|---|
| ☕ **Java 17 / 21** | `kova-java-layer.zip` | `JAVA_TOOL_OPTIONS="-javaagent:/opt/kova/kova-agent.jar"` | ByteBuddy on `RequestHandler.handleRequest` + CRaC/SnapStart |
| 🟩 **Node.js 20 / 22** | `kova-nodejs-layer.zip` | `AWS_LAMBDA_EXEC_WRAPPER="/opt/kova-lambda-wrapper"` | `_HANDLER` & `UserFunction.load` CJS hook *(or `kova.wrapLambda` for ESM)* |
| 🐍 **Python 3.11–3.13** | `kova-python-layer.zip` | `AWS_LAMBDA_EXEC_WRAPPER="/opt/kova-lambda-wrapper"` | `awslambdaric.bootstrap` & `_HANDLER` import hook |
| 🐹 **Go (`provided.al2023`)** | Built into `bootstrap` via `kova-go build` *(no Layer needed)* | Standard `IAST_*` env vars only | Compile-time `-toolexec` hook on `aws-lambda-go/lambda.Start*` *(or `kova.WrapLambda`)* |

All four runtimes have **zero third-party runtime dependencies** (Java bundles ByteBuddy inside `kova-agent.jar`; Go compiles Kova directly into your static `bootstrap` binary).

---

<a id="build-layers"></a>
## 📦 Download or build Lambda Layers

Prebuilt `kova-python-layer.zip`, `kova-nodejs-layer.zip`, and `kova-java-layer.zip` archives (with
`SHA256SUMS`) are published on **[GitHub Releases](https://github.com/javixeneize/kova/releases)**.
You can also build reproducible Layer ZIPs locally into `dist/layers/`:

```sh
# Build all three Layers (builds agents/java/target/kova-agent.jar automatically if missing)
python3 serverless/build-layers.py --runtime all

# Or package a single stack
python3 serverless/build-layers.py --runtime python
python3 serverless/build-layers.py --runtime nodejs
python3 serverless/build-layers.py --runtime java --build-java
```

Generated ZIPs follow AWS Lambda's `/opt` layout with POSIX executable permissions preserved on `/opt/kova-lambda-wrapper`:

```text
dist/layers/
├── kova-python-layer.zip   -> /opt/python/iast_agent/... + /opt/kova-lambda-wrapper
├── kova-nodejs-layer.zip   -> /opt/nodejs/node_modules/@kova/agent/... + /opt/kova-lambda-wrapper
└── kova-java-layer.zip     -> /opt/kova/kova-agent.jar
```

Publish any Layer directly with the AWS CLI:

```sh
aws lambda publish-layer-version \
  --layer-name kova-python-agent \
  --zip-file fileb://dist/layers/kova-python-layer.zip \
  --compatible-runtimes python3.11 python3.12 python3.13
```

---

<a id="attach-aws-lambda"></a>
## 🔌 Attach Kova to an existing AWS Lambda function

Add the Kova Layer ARN for your runtime and set these environment variables (no handler code edits required):

```text
IAST_COLLECTOR=https://kova.internal.example.com   # reachable collector URL
IAST_TOKEN=<your-collector-token>                  # if kova-server uses --token
IAST_MODE=report                                   # "report" (IAST) or "block" (IAST + RASP)
IAST_OUTPUT=/dev/null                              # skip writing JSONL to /tmp
```

> `IAST_SERVICE` defaults automatically to `AWS_LAMBDA_FUNCTION_NAME`, and `IAST_FLUSH_ON_REQUEST` turns on automatically whenever `AWS_LAMBDA_FUNCTION_NAME` is present.

### 🐍 Python Lambda

Attach `kova-python-layer.zip` and add:

```text
AWS_LAMBDA_EXEC_WRAPPER=/opt/kova-lambda-wrapper
```

The wrapper prepends `/opt/python/iast_agent/bootstrap` to `PYTHONPATH` so `sitecustomize.py` starts Kova before `awslambdaric` loads your `_HANDLER`.

*(Programmatic option if you prefer explicit wiring or custom ASGI/WSGI adapters: `handler = iast_agent.wrap_lambda(handler)`.)*

### 🟩 Node.js / TypeScript Lambda

Attach `kova-nodejs-layer.zip` and add:

```text
AWS_LAMBDA_EXEC_WRAPPER=/opt/kova-lambda-wrapper
```

The wrapper appends `--require /opt/nodejs/node_modules/@kova/agent/register.cjs` to `NODE_OPTIONS`, hooking `_HANDLER` automatically for CommonJS handlers (both `async` Promises and legacy `(event, context, callback)` handlers).

For **native ESM** (`.mjs` / `"type": "module"`) handlers, wrap your exported handler explicitly (or set `NODE_OPTIONS="--import /opt/nodejs/node_modules/@kova/agent/register.mjs"` for sink hooks plus `wrapLambda`):

```js
import kova from '@kova/agent';
kova.install();

export const handler = kova.wrapLambda(async (event, context) => {
  // your handler logic
});
```

### ☕ Java Lambda

Attach `kova-java-layer.zip` and add:

```text
JAVA_TOOL_OPTIONS=-javaagent:/opt/kova/kova-agent.jar
```

ByteBuddy instruments every concrete `com.amazonaws.services.lambda.runtime.RequestHandler.handleRequest` implementation automatically — whether it accepts `APIGatewayV2HTTPEvent`, `APIGatewayProxyRequestEvent`, `ApplicationLoadBalancerRequestEvent`, or `Map<String, Object>`.

### 🐹 Go Lambda (`provided.al2023` / `aws-lambda-go`)

Go Lambda functions deploy a single static Linux `bootstrap` binary on `provided.al2023`, so **no Lambda Layer is needed** — just compile your existing `aws-lambda-go` function with `kova-go build`:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 kova-go build -o bootstrap .
zip function.zip bootstrap
```

`kova-go` automatically wraps `lambda.Start`, `lambda.StartWithOptions`, `lambda.StartWithContext`, and `lambda.StartHandler*` at compile time without modifying your `go.mod` or handler source (or wrap explicitly with `lambda.Start(kova.WrapLambda(myHandler))`). On Lambda, Kova auto-detects `AWS_LAMBDA_FUNCTION_NAME`, enables freeze-safe flush, parses API Gateway v1/v2, Function URLs, ALB, and non-HTTP events, and returns typed HTTP `403` responses in `block` mode. See [`agents/go/examples/lambda-demo/`](../agents/go/examples/lambda-demo) and [docs/agent-go.md](agent-go.md).

---

<a id="supported-triggers"></a>
## 📨 Supported HTTP triggers & frameworks

| Trigger | Parsed inputs | Route template reported | RASP `403` schema |
|---|---|---|---|
| **API Gateway HTTP API (v2)** | `rawQueryString`, `queryStringParameters`, `pathParameters`, `headers`, `cookies` array, base64/JSON/form/multipart/XML `body` | `routeKey` (e.g. `GET /users/{id}`) | `{ statusCode: 403, headers, body, isBase64Encoded: false }` |
| **Lambda Function URLs** | Same v2 format (`version: "2.0"`) | `rawPath` (`$default` routeKey) | Same v2 response |
| **API Gateway REST API (v1)** | `multiValueQueryStringParameters`, `queryStringParameters`, `pathParameters`, `multiValueHeaders`, `headers`, `Cookie`, base64/JSON/form/XML `body` | `resource` (e.g. `/orders/{id}`) | `{ statusCode: 403, headers, body, isBase64Encoded: false }` |
| **Application Load Balancer (ALB)** | URL-decoded query params, `multiValueHeaders`/`headers`, `Cookie`, base64/form/JSON/XML `body` | `path` | Includes `statusDescription: "403 Forbidden"` |
| **Non-HTTP triggers** (SQS, S3, EventBridge, DynamoDB) | Untouched (passthrough) | — | Never altered |

**Wrapped frameworks** (`Mangum`, `serverless-http`, `aws-serverless-java-container`, **AWS Lambda Web Adapter**): Kova stays fully compatible — the inner framework hooks (FastAPI, Flask, Express, Fastify, Spring Boot) continue to run normally, while `#27`'s freeze-safe flush guarantees findings and route hits leave before Lambda freezes.

---

<a id="iast-vs-rasp-lambda"></a>
## ⚖️ IAST (`report`) vs. RASP (`block`) in Lambda

- **`IAST_MODE=report` *(default)*:** runs your handler normally and flushes vulnerabilities, attacks (**Exploited**), discovered routes, and hit counts to `kova-server` before returning.
- **`IAST_MODE=block` *(RASP)*:**
  - Stops confirmed sink exploits (SQLi, path traversal, command injection, SSRF, SpEL/SSTI, XXE, deserialization) **before** the sink executes.
  - Inspects returned Lambda HTTP responses (`statusCode`, `headers`, `multiValueHeaders`, v2 `cookies` array, and gzip/base64 HTML bodies) for reflected XSS, open redirects, and insecure cookies.
  - Replaces blocked invocations with a valid HTTP `403` Lambda response matching your trigger schema (including `statusDescription: "403 Forbidden"` for ALB, empty body on `HEAD`, and typed Java POJOs like `APIGatewayV2HTTPResponse`) — even if your handler catches generic `Exception` / `catch (err)`.
  - Benign traffic and posture rules (`weak-hash`, `insecure-cookie`) are **never blocked**.

---

<a id="java-snapstart"></a>
## ⚡ AWS Lambda SnapStart (Java)

Kova's Java agent includes built-in **CRaC** (`org.crac.Core` / `jdk.crac.Core`) lifecycle hooks (`SnapStartSupport`) with zero extra dependencies:

- **`beforeCheckpoint`:** flushes any init-phase telemetry (`RuntimeEngine.flush`) and cleanly stops background sender/route/coverage threads so no open sockets or stale daemon threads are captured in the Firecracker snapshot.
- **`afterRestore`:** re-initializes fresh daemon pools and collector configuration immediately on restore, so the first warm invocation reports cleanly.

No extra flags are needed beyond `JAVA_TOOL_OPTIONS="-javaagent:/opt/kova/kova-agent.jar"`.

---

<a id="other-clouds"></a>
## ☁️ Google Cloud Run, Cloud Functions & Azure Functions

| Platform | Auto-detected env var | Auto `IAST_SERVICE` | Freeze-safe flush | How to attach |
|---|---|---|---|---|
| **AWS Lambda** | `AWS_LAMBDA_FUNCTION_NAME` | Function name | Auto-enabled | Lambda Layer + `AWS_LAMBDA_EXEC_WRAPPER` / `JAVA_TOOL_OPTIONS` |
| **Google Cloud Run** | `K_SERVICE` | Cloud Run service name | Auto-enabled *(safe for CPU-only-during-request)* | Standard container env (`JAVA_TOOL_OPTIONS` / `NODE_OPTIONS` / `PYTHONPATH`) |
| **Google Cloud Functions (Gen 1/2)** | `FUNCTION_TARGET` or `K_SERVICE` + `FUNCTION_SIGNATURE_TYPE` | Function/service name | Auto-enabled | Standard runtime env (`PYTHONPATH` / `NODE_OPTIONS` / `JAVA_TOOL_OPTIONS`) |
| **Azure Functions** | `FUNCTIONS_WORKER_RUNTIME` | `WEBSITE_SITE_NAME` | Auto-enabled | App Settings (`PYTHONPATH` / `NODE_OPTIONS` / `JAVA_TOOL_OPTIONS`) |

Example **Google Cloud Run** deployment (zero code changes):

```sh
gcloud run deploy checkout-api \
  --image gcr.io/my-proj/checkout-api:latest \
  --set-env-vars "NODE_OPTIONS=--require /opt/kova/agents/node/register.cjs,IAST_COLLECTOR=https://kova.internal.example.com,IAST_MODE=block,IAST_OUTPUT=/dev/null"
```

---

<a id="iac-templates"></a>
## 🏗️ Infrastructure as Code templates

Ready-to-adapt examples attaching all three Kova Lambda Layers (Python, Node.js, and Java with SnapStart):

- **AWS SAM:** [`serverless/examples/sam/template.yaml`](../serverless/examples/sam/template.yaml)
- **Terraform:** [`serverless/examples/terraform/main.tf`](../serverless/examples/terraform/main.tf)
- **AWS CDK (TypeScript):** [`serverless/examples/cdk/kova-lambda-stack.ts`](../serverless/examples/cdk/kova-lambda-stack.ts)

---

<a id="tuning"></a>
## 🎛️ Freeze-safe flush & cold-start tuning

| Variable | Default in FaaS | Recommendation |
|---|---|---|
| `IAST_FLUSH_ON_REQUEST` | `1` *(auto)* | Keep enabled in FaaS so findings and hits flush before container freeze; set `0` only if your container keeps CPU running continuously (e.g. Cloud Run with CPU always allocated). |
| `IAST_FLUSH_TIMEOUT_MS` | `1500` | Strict fail-open deadline (`50`–`10000` ms). Lower to `300`–`500` ms for ultra-low-latency APIs if `kova-server` sits in the same VPC/region. |
| `IAST_OUTPUT` | `/tmp/iast-findings.jsonl` | Set `/dev/null` in production Lambda to avoid unnecessary `/tmp` disk writes when streaming to `kova-server`. |
| `IAST_ENABLED` | `1` | Instant kill-switch (`0`) via Lambda configuration update — no redeployment needed. |

**Collector networking note:** `kova-server` must be reachable from the Lambda function (typically over private VPC / Internal ALB / PrivateLink with HTTPS + `--token`). If the collector is temporarily unreachable or slow, Kova aborts the telemetry POST at `IAST_FLUSH_TIMEOUT_MS` and fails open so your Lambda never fails or times out.

---

<a id="local-e2e"></a>
## 🧪 Local Layer packaging & E2E verification

Build all three Layers and run unmodified Python, Node.js, and Java Lambda handlers straight from the extracted Layer ZIPs in both `report` and `block` modes:

```sh
python3 serverless/verify-layers-e2e.py
```

This exact script runs on GitHub Actions CI across every pull request.
