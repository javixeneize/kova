# Changelog

All notable changes to **Kova** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Multi-language foundation (Phase 0)**:
  - Language-agnostic collector telemetry protocol & JSON Schemas (`spec/`), `language` attribution in SQLite/API (`#1`).
  - Multi-language dashboard filters, language/framework badges, and language-aware remediation guides (`#2`, `#17`).
  - Shared cross-language detection conformance suite (`spec/vectors/*.json`, 114 vectors across 16 rules) (`#3`, `#18`).
- **Node.js / TypeScript agent (Phase 1 — `@kova/agent`)**:
  - Zero-dependency runtime bootstrap (`kova-node`, CJS `--require`, ESM `--import`), `AsyncLocalStorage` context propagation, SARIF 2.1.0 export, and async collector telemetry (`#4`, `#19`).
  - Express (v4/v5), Fastify, Koa, NestJS, and `node:http` integrations with route discovery and response checks (`#5`, `#20`).
  - Core sinks & detectors including SQL, NoSQL, LDAP, commands, files, SSRF (with redirect hops), templates, ReDoS, XML, deserialization, and Prototype Pollution (`#6`, `#21`).
  - Express & Fastify demo apps, E2E suite in report/block modes, CI Node 20/22 matrix, and `docs/agent-node.md` (`#7`, `#22`).
- **Java / JVM agent (Phase 2 — `kova-agent.jar`)**:
  - Single shaded `-javaagent` JAR (Java 11+, relocated ByteBuddy, self-contained JSON), `ThreadLocal` + async `Snapshot` propagation, SARIF 2.1.0, and CI JDK 17/21 matrix (`#8`, `#23`).
  - Jakarta & Javax Servlet, Spring Boot/MVC (`DispatcherServlet`, `RequestMappingHandlerMapping`), Spring WebFlux, JAX-RS, and Micronaut hooks (`#9`, `#24`).
  - Core detectors & ByteBuddy sink transformers (JDBC/JPA, `JdbcTemplate`, `ProcessBuilder`, `Files`, `URL`/`HttpRequest`, `ObjectInputStream`, SnakeYAML, JNDI/LDAP, SpEL, XXE, `MessageDigest`) passing all applicable conformance vectors (`#10`, `#25`).
  - Unmodified Spring Boot 3 demo app, live `-javaagent` E2E verification in CI, bootstrap classloader hardening, and `docs/agent-java.md` (`#11`, `#26`).
- **Open-source governance & documentation**:
  - `LICENSE` (MIT), `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue/PR templates, and per-stack quick-start instructions across Python, Node.js, and Java.

## [0.1.0] - Initial Python Release

### Added
- Zero-dependency Python IAST + RASP agent (`iast_agent/`) supporting Flask, Django (WSGI & ASGI), FastAPI/Starlette, and WSGI across 16 OWASP vulnerability classes.
- Self-contained collector & Vue 3 dashboard (`kova-server`) with SQLite persistence, twin-folding, triage propagation, endpoint coverage, interactive attack-surface SVG map, live SSE feed, and SARIF 2.1.0 / CSV / JSON exports.
