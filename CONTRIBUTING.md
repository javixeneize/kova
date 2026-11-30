# Contributing to Kova

Thanks for helping improve **Kova**! Whether you are fixing a detection edge case, adding framework coverage, improving documentation, or building a new language agent, this guide explains how to set up your environment and submit changes.

## Design Principles

1. **Zero code changes first** — users attach Kova via CLI wrappers, `PYTHONPATH`, `NODE_OPTIONS`, `-javaagent`, or `kova-go build` (`-toolexec`).
2. **Fail-open safety** — an agent bug must never crash or corrupt application traffic.
3. **One collector, one protocol** — every language agent speaks [`spec/`](spec) and streams to the same `kova-server`.
4. **Shared conformance bar** — detection changes should be backed by cross-language vectors in [`spec/vectors/`](spec/vectors) (see [docs/conformance.md](docs/conformance.md)).

## Project Layout

```text
kova/
├── iast_agent/        Python IAST + RASP agent (zero third-party dependencies)
├── agents/
│   ├── node/          Node.js / TypeScript IAST + RASP agent (@kova/agent)
│   ├── java/          Java / JVM IAST + RASP agent (shaded kova-agent.jar + Spring Boot 3 demo)
│   └── go/            Go IAST + RASP agent (zero-dep runtime SDK, kova-go -toolexec CLI & demos)
├── serverless/        Lambda Layer packager, SAM/Terraform/CDK templates & Layer E2E script
├── iast_server/       Collector & dashboard server (Flask + SQLite + pre-built static/)
├── dashboard/         Dashboard source (Vue 3, Vite, Tailwind CSS)
├── spec/              Language-agnostic protocol JSON Schemas & shared conformance test vectors
├── tests/             Automated Python/collector/driver test suite + fixture apps
├── docs/              Guides and dashboard screenshots
└── examples/          Helper script for driving the iast-demo Flask app
```

The CLI commands are `kova`, `kova-node`, `kova-go`, and `kova-server`; the Python packages keep their module names `iast_agent` and `iast_server`.

## Local Development Setup

### Python agent & collector (`Python 3.9+`)

```sh
python -m venv .venv
source .venv/bin/activate
pip install -e ".[server]"
pip install jsonschema
python -m unittest discover -s tests -t .
```

### Node.js agent (`Node.js 20+`)

```sh
cd agents/node
npm install
npm test
```

### Java agent (`JDK 17+` & `Maven 3.8+`)

```sh
mvn -B -f agents/java/pom.xml package
mvn -B -f agents/java/examples/spring-boot-demo/pom.xml package -DskipTests
python3 agents/java/examples/spring-boot-demo/verify-e2e.py
```

### Go agent (`Go 1.22+`)

```sh
cd agents/go
go vet ./...
go test -race -v ./...
cd ../..
python3 agents/go/examples/verify-e2e.py
```

### Dashboard (`Node.js 22+`)

```sh
cd dashboard
npm ci
npm run build
```

> Always commit the rebuilt static bundle in `iast_server/static/` when modifying `dashboard/src/`.

## Pull Request Workflow

1. Create a feature branch from latest `main` (e.g. `feature/<issue>-<short-slug>` or `fix/<short-slug>`).
2. Keep changes focused and add/update tests (and shared vectors in `spec/vectors/` when changing detection logic).
3. Run the relevant local test suites and verify docs links if you touched Markdown files.
4. Open a pull request against `main` referencing any related issue (`Closes #<n>`).
5. Ensure all GitHub Actions CI checks pass before merging.

## Code of Conduct

All contributors are expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
