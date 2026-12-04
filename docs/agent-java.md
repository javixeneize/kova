# ☕ The Java agent

Kova's Java / JVM agent (`kova-agent.jar`, in [`agents/java/`](../agents/java)) attaches to any JVM
application via `-javaagent` or `JAVA_TOOL_OPTIONS` with **no code changes**. ByteBuddy is shaded
and relocated under `io.kova.shaded.bytebuddy` and JSON parsing is self-contained, so the agent
never conflicts with your application's classpath across **Java 11, 17, and 21+**.

**On this page:**
[Building & starting it](#starting-it) ·
[Report & block mode](#report-and-block-mode) ·
[In CI & GitHub Actions](#in-ci) ·
[Settings](#settings) ·
[What it covers](#what-it-covers) ·
[What it detects](#what-it-detects) ·
[Known limits](#known-limits)

---

<a id="starting-it"></a>
## 🚀 Building & starting it

### Download or build `kova-agent.jar`

Download the prebuilt shaded `kova-agent.jar` from **[GitHub Releases](https://github.com/javixeneize/kova/releases)**,
or build from this repository (requires JDK 11+ and Maven 3.8+):

```sh
mvn -f agents/java/pom.xml package
# Produces shaded single JAR: agents/java/target/kova-agent.jar
```

### Attach via `JAVA_TOOL_OPTIONS` (recommended — zero command changes)

Set `JAVA_TOOL_OPTIONS` and start your Spring Boot, Tomcat, Jetty, Undertow, Quarkus, or Micronaut
app completely normally — no changes to your startup script or `ENTRYPOINT`:

```sh
export JAVA_TOOL_OPTIONS="-javaagent:/opt/kova/kova-agent.jar"
export IAST_COLLECTOR="http://localhost:8800"
export IAST_SERVICE="shop-api"
export IAST_MODE="report"   # or "block"

java -jar app.jar           # or mvn spring-boot:run / ./gradlew bootRun / catalina.sh run
```

If `JAVA_TOOL_OPTIONS` is already set, append to it (`JAVA_TOOL_OPTIONS="$JAVA_TOOL_OPTIONS -javaagent:/opt/kova/kova-agent.jar"`). Set `IAST_ENABLED=0` to disable Kova without touching the deployment.

### Or pass `-javaagent` directly on the command line

Pass `-javaagent` **before** `-jar` (arguments placed after `-jar` are forwarded to `main()` instead of the JVM). Settings can come from `IAST_*` env vars or inline `key=value,...` agent args:

```sh
# With environment variables:
IAST_COLLECTOR=http://localhost:8800 IAST_SERVICE=shop-api IAST_MODE=report \
java -javaagent:/opt/kova/kova-agent.jar -jar app.jar

# Or all inline in one command:
java -javaagent:/opt/kova/kova-agent.jar=collector=http://localhost:8800,service=shop-api,mode=report \
  -jar app.jar
```

Try the bundled Spring Boot 3 demo right away (after starting `kova-server` on port `8800`):

```sh
mvn -f agents/java/examples/spring-boot-demo/pom.xml package -DskipTests
IAST_COLLECTOR=http://localhost:8800 IAST_SERVICE=spring-demo \
java -javaagent:agents/java/target/kova-agent.jar \
  -jar agents/java/examples/spring-boot-demo/target/spring-boot-demo.jar \
  "GET /users/42" "GET /users?name=alice" "GET /users?name=%27%20OR%20%271%27=%271" \
  "GET /file?name=../../etc/passwd" "GET /ping?host=localhost;id"
```

### Docker

```dockerfile
FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY target/app.jar /app/app.jar
COPY kova-agent.jar /opt/kova/kova-agent.jar

ENV JAVA_TOOL_OPTIONS="-javaagent:/opt/kova/kova-agent.jar" \
    IAST_COLLECTOR="http://kova-collector:8800" \
    IAST_SERVICE="orders-service" \
    IAST_MODE="block" \
    IAST_OUTPUT="/dev/null"

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
```

### Kubernetes

```yaml
env:
  - name: JAVA_TOOL_OPTIONS
    value: -javaagent:/opt/kova/kova-agent.jar
  - name: IAST_COLLECTOR
    value: http://kova-collector.security.svc:8800
  - name: IAST_SERVICE
    value: billing-java
  - name: IAST_MODE
    value: block
  - name: IAST_TOKEN
    valueFrom:
      secretKeyRef:
        name: kova-agent
        key: token
```

### Maven & Gradle test integration

Pass `-javaagent` to Surefire/Failsafe or Gradle `test` tasks to run Kova during integration tests:

```xml
<!-- pom.xml (Maven Surefire / Failsafe) -->
<plugin>
  <groupId>org.apache.maven.plugins</groupId>
  <artifactId>maven-failsafe-plugin</artifactId>
  <configuration>
    <argLine>-javaagent:/opt/kova/kova-agent.jar</argLine>
    <environmentVariables>
      <IAST_SERVICE>orders-service</IAST_SERVICE>
      <IAST_OUTPUT>${project.build.directory}/kova-findings.jsonl</IAST_OUTPUT>
      <IAST_SARIF>${project.build.directory}/kova-findings.sarif</IAST_SARIF>
    </environmentVariables>
  </configuration>
</plugin>
```

```kotlin
// build.gradle.kts
tasks.test {
    jvmArgs("-javaagent:/opt/kova/kova-agent.jar")
    environment("IAST_SERVICE", "orders-service")
    environment("IAST_SARIF", "${layout.buildDirectory.get()}/kova-findings.sarif")
}
```

<a id="report-and-block-mode"></a>
## 🛡️ Report and block mode

- **Report mode** (`report`, default): observes and reports vulnerabilities and attacks without
  altering request execution.
- **Block mode** (`block`, RASP): throws `KovaBlockedException` right before an **exploit** reaches
  a sink, returning HTTP `403` (empty body on `HEAD`) at the Servlet / Spring `DispatcherServlet` /
  WebFlux boundary.
  - Harmless values reaching vulnerable code are **never** blocked — only confirmed exploits.
  - Even if a controller catches generic `Exception` or Spring invokes `processHandlerException` /
    `@ExceptionHandler`, Kova still prevents the dangerous sink from executing and enforces HTTP `403`.

<a id="in-ci"></a>
## 🤖 In CI & GitHub Actions

Set `IAST_SARIF` when running your integration tests with `-javaagent:kova-agent.jar`, then upload
the SARIF 2.1.0 report directly to GitHub Code Scanning:

```yaml
name: Runtime security (Kova Java IAST)
on: [push, pull_request]

jobs:
  iast-java:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: "21"
      - name: Run integration tests under Kova
        env:
          JAVA_TOOL_OPTIONS: -javaagent:/opt/kova/kova-agent.jar
          IAST_SERVICE: my-spring-app
          IAST_OUTPUT: kova-java.jsonl
          IAST_SARIF: kova-java.sarif
        run: mvn -B verify
      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: kova-java.sarif
```

<a id="settings"></a>
## ⚙️ Settings

| Variable | Agent arg | Default | Meaning |
|---|---|---|---|
| `IAST_COLLECTOR` | `collector=` | None | Collector base URL (`http://` or `https://`); telemetry streams asynchronously |
| `IAST_SERVICE` | `service=` | Main class/JAR | Application name recorded in findings, routes, and hits |
| `IAST_TOKEN` | `token=` | None | Bearer token for `kova-server` (`Authorization: Bearer <token>`) |
| `IAST_MODE` | `mode=` | `report` | `report` (IAST only) or `block` (IAST + RASP blocking; all blockable rules enabled by default) |
| `IAST_BLOCK_RULES` | `blockRules=` | None *(all blockable)* | Optional allowlist of rule IDs to block (`;` separated in `-javaagent` args, `,` in env) |
| `IAST_UNBLOCK_RULES` | `unblockRules=` | None | Rule IDs removed from blocking while still reporting (`;` separated in `-javaagent` args, `,` in env) |
| `IAST_EXCLUDE_PATHS` | `excludePaths=` | None | Path glob patterns (`*` wildcard) skipped completely (e.g. `/health,/static/*`) |
| `IAST_ENV` | `env=` | None | Deployment environment tag (e.g. `production`, `staging`, `ci`, stored lowercase) |
| `IAST_RELEASE` | `release=` | None | Deployed release version or commit SHA (e.g. `v1.4.2`) |
| `IAST_POLICY_POLL_SECONDS` | `policyPollSeconds=` | `30` *(`0` in FaaS)* | Live hot-reload policy poll interval against `GET /api/policy` (`0` disables polling; SnapStart/CRaC safe) |
| `IAST_OUTPUT` | `output=` | `iast-findings.jsonl` | Path for JSON lines output; set `/dev/null` when only using the collector |
| `IAST_SARIF` | `sarif=` | None | Optional SARIF 2.1.0 output file written automatically on JVM shutdown |
| `IAST_MIN_LENGTH` | `minLength=` | `3` | Shorter request values are ignored unless they carry attack syntax or break parsing |
| `IAST_DISABLE` | `disable=` | None | Comma-separated rule IDs to suppress |
| `IAST_APP_PACKAGES` | `appPackages=` | None | Comma-separated package prefixes (e.g. `com.acme.shop`) treated as app code for attribution |
| `IAST_QUIET` | `quiet=` | Off | Suppress per-finding stderr output (`1`/`true`) |
| `IAST_DEBUG` | `debug=` | Off | Log internal ByteBuddy & agent diagnostics to stderr (`1`/`true`) |
| `IAST_FLUSH_ON_REQUEST` | `flushOnRequest=` | Auto *(on in FaaS)* | Deterministically flush routes, findings, and hits before each request/invocation ends (auto-enabled on AWS Lambda, Cloud Functions, Cloud Run, and Azure Functions) |
| `IAST_FLUSH_TIMEOUT_MS` | `flushTimeoutMs=` | `1500` | Strict fail-open timeout in milliseconds (`50`–`10000`) for per-request flush |
| `IAST_ENABLED` | `enabled=` | On | Set `0`/`false` to disable instrumentation without changing JVM flags |

<a id="what-it-covers"></a>
## 🧩 What it covers

- **Web frameworks**: Jakarta Servlet (`jakarta.servlet`) & Javax Servlet (`javax.servlet`) across
  Tomcat, Jetty, and Undertow; Spring Boot / Spring MVC (`DispatcherServlet`,
  `RequestMappingHandlerMapping` startup route discovery with `{id}` templates); Spring WebFlux
  (`WebHandler`); JAX-RS (`@Path`) and Micronaut (`@Controller`) route discovery; plus native
  **AWS Lambda** `RequestHandler` & SnapStart/CRaC (see [docs/serverless.md](serverless.md)).
- **SQL & JPA**: `java.sql.Statement` (`execute*`), `java.sql.Connection.prepareStatement`,
  Spring `JdbcTemplate`, JPA/Hibernate `EntityManager` (`createQuery`/`createNativeQuery`).
- **Commands, files & SSRF**: `java.lang.ProcessBuilder.start` (including `sh -c` / `cmd /c`),
  `FileInputStream`/`FileOutputStream`, `java.nio.file.Files`, `java.net.URL.openConnection`,
  `java.net.http.HttpRequest`.
- **Deserialization, JNDI/LDAP, SpEL, XXE & crypto**: `java.io.ObjectInputStream.resolveClass`
  (gadget class detection), SnakeYAML `Yaml.load`, `javax.naming.InitialContext.lookup`
  (Log4Shell-class remote JNDI URIs) & LDAP filters/DNs, Spring `SpelExpressionParser`,
  XML parsers (XXE), `MessageDigest` (`MD5`/`SHA-1`), and `RegexDetector` (ReDoS).

<a id="what-it-detects"></a>
## 🛡️ What it detects

The Java agent passes **100%** of applicable shared conformance vectors in
[`spec/vectors/`](../spec/vectors):

| Rule | Severity | Sinks | Attack (blocked in `block` mode) | Vulnerable (reported, never blocked) |
|---|---|---|---|---|
| `sql-injection` (CWE-89) | critical | JDBC `Statement`, `prepareStatement`, Spring `JdbcTemplate`, JPA `EntityManager` | Breaks quoting, injects clauses/comments (parameterized `?` binds produce zero alerts) | Input concatenated inside literal, number, or identifier |
| `nosql-injection` (CWE-943) | critical | MongoDB Java queries | Operator objects (`{"$ne": null}`), operator keys (`$gt`), or `$where` JS breakout | Input concatenated in `$where` JS |
| `ldap-injection` (CWE-90) | critical | `InitialContext.lookup` (JNDI), `DirContext.search`, LDAP filters & DNs | Remote JNDI URIs (`ldap://`, `rmi://`, `dns://`), filter breakout, `*` wildcard, or DN split | Unescaped input in filter, DN, or JNDI lookup |
| `command-injection` (CWE-78) | critical | `ProcessBuilder.start`, `Runtime.exec` (incl. `sh -c` / `cmd /c`) | Shell metacharacters (`;`, `\|`, `&`, `$(`, backtick, newline) or broken quoting | Input selects executable or shell word |
| `argument-injection` (CWE-88) | medium | `ProcessBuilder` / argv | Leading `-` flag before `--` end-of-options | Spaces inside shell command |
| `path-traversal` (CWE-22) | high | `Files`, `FileInputStream`, `FileOutputStream` | `..` traversal (incl. normalized `Path.of`/`resolve`), NUL byte, or sensitive paths (`/etc`, `.ssh`...) | Input chooses filename or non-sensitive path |
| `ssrf` (CWE-918) | critical | `URL.openConnection`, `HttpRequest`, redirect hops | Loopback, private RFC1918, CGNAT/cloud metadata, IPv6 NAT64/6to4/Teredo, or non-`http(s)` scheme | Input controls external host |
| `ssti` (CWE-1336) | critical | `SpelExpressionParser`, FreeMarker, Thymeleaf, Velocity, Jinja | SpEL (`T(...)`, `#{...}`, `${...}`) or template syntax (`{{ }}`, `{% %}`, `<#...>`) | Plain text concatenated into template/expression |
| `insecure-deserialization` (CWE-502) | critical | `ObjectInputStream.resolveClass`, SnakeYAML `Yaml.load` | Known gadget classes (`InvokerTransformer`, `TemplatesImpl`, `JdbcRowSetImpl`, `ScriptEngineManager`...) or unsafe YAML `!!` tags | Untrusted YAML passed to unsafe loader |
| `xxe` (CWE-611) | critical | Entity-resolving XML parsers | Declares external entities (`<!ENTITY ... SYSTEM/PUBLIC>`) | Untrusted XML parsed with external entities enabled |
| `regex-injection` (CWE-1333) | high | `RegexDetector` | Nested quantifiers (`(a+)+`) or overlapping alternations (`(a\|a)+`) | Input compiled as regex |
| `reflected-xss` (CWE-79) | high | HTML responses (plain, `gzip`, `deflate`) | Unescaped HTML/event markup reflected from request | — |
| `open-redirect` (CWE-601) | medium | `HttpServletResponse.sendRedirect`, `Location` header | Redirects off-site (incl. backslash tricks) or `javascript:`/`data:` | Controls on-site redirect target |
| `weak-hash` (CWE-328) | medium | `MessageDigest` (`MD5`, `SHA-1`) | — | Request input hashed with MD5/SHA-1 (value redacted) |
| `insecure-cookie` (CWE-1004) | medium | `HttpServletResponse.addCookie`, `Set-Cookie` | — | Missing `HttpOnly`, `SameSite`, or `Secure` over HTTPS (`Max-Age=0` ignored) |

<a id="known-limits"></a>
## 🚧 Known limits

- **Class sharing warning**: When `-javaagent` appends `kova-agent.jar` to the bootstrap classpath,
  HotSpot may print a harmless `Sharing is only supported for boot loader classes` notice; pass
  `-Xshare:off` if you want to silence it.
- **Custom async thread pools**: Standard synchronous Servlet/Spring MVC threads inherit
  `ThreadLocal` automatically. For custom thread pools or reactive pipelines outside Spring WebFlux,
  propagate context via `ContextHolder.capture().wrap(...)`.
- **Stored & DOM XSS**: Out of scope for a single-request backend agent (covers backend & server-side
  rendered responses, not browser client-side SPA/DOM code).
- **Serverless / AWS Lambda**: Native `RequestHandler` ByteBuddy instrumentation, CRaC/SnapStart
  checkpoint hooks, Lambda Layers, and freeze-safe flush are built in — see
  [docs/serverless.md](serverless.md).
