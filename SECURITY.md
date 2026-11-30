# Security Policy

## Supported Versions

Kova is currently in active pre-1.0 development (`0.1.x`). Security fixes are applied to `main` and the latest minor release.

| Version | Supported |
|---|---|
| `main` / `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in **Kova itself** — for example, a RASP bypass, a flaw in the collector/dashboard (`kova-server`), an injection or XSS in the UI, secret scrubbing leakage, or a crash/DoS triggered through an agent — please report it responsibly **without opening a public GitHub issue**.

### How to report

1. Use **GitHub Private Vulnerability Reporting** in this repository (`Security` -> `Advisories` -> `Report a vulnerability`):
   <https://github.com/javixeneize/kova/security/advisories/new>
2. Include:
   - Affected component (Python agent, Node.js agent, Java agent, collector/dashboard, or protocol)
   - Reproduction steps or minimal proof of concept
   - Expected vs. actual behavior and impact

### What to expect

- Initial acknowledgement within **72 hours**.
- Triage and remediation plan once reproduced.
- Coordinated disclosure after a fix is merged and tested in CI.

## Scope & Threat Model Notes

- **In scope**: backend web services and server-side SSR layers (Python, Node.js, Java), RASP blocking bypasses on supported sinks, collector/dashboard authentication/XSS/SSRF/DoS flaws, secret scrubbing omissions, and agent fail-open violations.
- **Out of scope**: browser client-side SPA/DOM vulnerabilities (DOM XSS, client-side storage), stored XSS across external databases, and local attacks where the attacker already has full host/process control.
- **Collector hardening**: `kova-server` binds to `127.0.0.1` by default and requires `--token` / `IAST_TOKEN` + a TLS reverse proxy for non-local deployments (see [docs/dashboard.md](docs/dashboard.md)).
