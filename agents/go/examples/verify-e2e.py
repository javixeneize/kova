#!/usr/bin/env python3
"""End-to-end verification for Kova Go agent:
1. Zero-code `kova-go build` on unmodified nethttp-demo (report mode, RASP block mode, SARIF 2.1.0, collector routes & hits).
2. Real Gin demo (gin-demo) with WrapGin + HandleGinContext route discovery, :param extraction & RASP 403.
3. AWS Lambda Go demo (lambda-demo): GOOS=linux GOARCH=amd64 CGO_ENABLED=0 cross-compilation + local --selftest report/block & freeze-safe flush.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
GO_AGENT_DIR = ROOT / "agents" / "go"
EXAMPLES_DIR = GO_AGENT_DIR / "examples"


class MockCollector:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.findings: list[dict] = []
        self.routes: list[dict] = []
        self.hits: list[dict] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._make_handler())
        self.url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _make_handler(self):
        collector = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    data = json.loads(raw.decode("utf-8"))
                except Exception:
                    data = None
                with collector.lock:
                    if self.path == "/api/findings" and isinstance(data, list):
                        collector.findings.extend(data)
                    elif self.path == "/api/routes" and isinstance(data, dict):
                        collector.routes.append(data)
                    elif self.path == "/api/hits" and isinstance(data, dict):
                        collector.hits.append(data)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

        return Handler

    def reset(self) -> None:
        with self.lock:
            self.findings.clear()
            self.routes.clear()
            self.hits.clear()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    proc = subprocess.run(cmd, cwd=str(cwd), env=merged, text=True, capture_output=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def parse_statuses(stdout: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in stdout.splitlines():
        if " -> " in line:
            req, rest = line.split(" -> ", 1)
            parts = rest.strip().split()
            if parts and parts[0].isdigit():
                out[req.strip()] = int(parts[0])
    return out


def verify_nethttp_demo(kova_bin: Path, tmp: Path, collector: MockCollector) -> None:
    print("==> 1. Verifying zero-code nethttp-demo (kova-go build, report + block + SARIF)...")
    demo_dir = EXAMPLES_DIR / "nethttp-demo"
    demo_bin = tmp / "nethttp-demo"
    run([str(kova_bin), "build", "-o", str(demo_bin), "."], cwd=demo_dir, env={"KOVA_GO_AGENT_DIR": str(GO_AGENT_DIR)})

    # 1a. Report mode
    collector.reset()
    jsonl_path = tmp / "nethttp-report.jsonl"
    sarif_path = tmp / "nethttp-report.sarif"
    requests = [
        "GET /users/safe?name=%27%20OR%20%271%27=%271",
        "GET /users?name=alice",
        "GET /users?name=%27%20OR%20%271%27=%271",
        "GET /file?name=hello.txt",
        "GET /file?name=../../etc/passwd",
        "GET /ping?host=localhost%3Bid",
        "GET /fetch?url=http://169.254.169.254/latest/meta-data/",
        "GET /render?tpl=%7B%7B.Secret%7D%7D",
        "GET /greet?name=%3Cscript%3Ealert(1)%3C/script%3E",
        "GET /redirect?next=https://evil.example/phish",
        "GET /hash?password=hunter2pass",
        "GET /login",
        "GET /regex?pattern=(a%2B)%2B$",
    ]
    out = run(
        [str(demo_bin), *requests],
        cwd=tmp,
        env={
            "APP_ADDR": f"127.0.0.1:{free_port()}",
            "IAST_COLLECTOR": collector.url,
            "IAST_SERVICE": "go-nethttp-demo",
            "IAST_MODE": "report",
            "IAST_OUTPUT": str(jsonl_path),
            "IAST_FLUSH_ON_REQUEST": "1",
            "IAST_QUIET": "1",
        },
    )
    statuses = parse_statuses(out)
    assert statuses["GET /users/safe?name=%27%20OR%20%271%27=%271"] == 200, statuses
    assert statuses["GET /file?name=hello.txt"] == 200, statuses

    with collector.lock:
        rules = {f["rule"] for f in collector.findings}
        languages = {f["language"] for f in collector.findings}
        safe_findings = [f for f in collector.findings if f.get("request", {}).get("path") == "/users/safe"]
        route_paths = {r["path"] for batch in collector.routes for r in batch.get("routes", [])}
        hit_paths = {h["path"] for batch in collector.hits for h in batch.get("hits", [])}

    assert languages == {"go"}, f"unexpected languages: {languages}"
    assert not safe_findings, f"parameterized /users/safe produced findings: {safe_findings}"
    expected_rules = {
        "sql-injection",
        "path-traversal",
        "command-injection",
        "ssrf",
        "ssti",
        "reflected-xss",
        "open-redirect",
        "weak-hash",
        "insecure-cookie",
        "regex-injection",
    }
    missing = expected_rules - rules
    assert not missing, f"missing rules in nethttp-demo report mode: {missing} (got {rules})"
    assert "/users" in route_paths and "/health" in route_paths, f"missing discovered routes: {route_paths}"
    assert "/users" in hit_paths and "/file" in hit_paths, f"missing hits: {hit_paths}"

    # Verify `kova-go sarif` CLI conversion.
    run([str(kova_bin), "sarif", str(jsonl_path), "-o", str(sarif_path)], cwd=tmp)
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "kova"
    assert len(sarif["runs"][0]["results"]) >= len(expected_rules), sarif["runs"][0]["results"]

    # 1b. RASP block mode
    collector.reset()
    block_requests = [
        "GET /file?name=hello.txt",
        "GET /users?name=%27%20OR%20%271%27=%271",
        "GET /file?name=../../etc/passwd",
        "GET /ping?host=localhost%3Bid",
        "GET /fetch?url=http://169.254.169.254/latest/meta-data/",
        "GET /render?tpl=%7B%7B.Secret%7D%7D",
        "GET /greet?name=%3Cscript%3Ealert(1)%3C/script%3E",
        "GET /redirect?next=https://evil.example/phish",
    ]
    out_block = run(
        [str(demo_bin), *block_requests],
        cwd=tmp,
        env={
            "APP_ADDR": f"127.0.0.1:{free_port()}",
            "IAST_COLLECTOR": collector.url,
            "IAST_SERVICE": "go-nethttp-demo",
            "IAST_MODE": "block",
            "IAST_OUTPUT": "/dev/null",
            "IAST_FLUSH_ON_REQUEST": "1",
            "IAST_QUIET": "1",
        },
    )
    bstat = parse_statuses(out_block)
    assert bstat["GET /file?name=hello.txt"] == 200, f"benign request blocked: {bstat}"
    for attack in block_requests[1:]:
        assert bstat.get(attack) == 403, f"expected 403 for {attack}, got {bstat.get(attack)} (all={bstat})"

    with collector.lock:
        blocked_rules = {f["rule"] for f in collector.findings if f.get("blocked")}
    assert {"sql-injection", "path-traversal", "command-injection", "ssrf", "ssti", "reflected-xss", "open-redirect"} <= blocked_rules, blocked_rules
    print("    nethttp-demo report, block (7 rules -> 403), route coverage & SARIF 2.1.0 OK!")


def verify_gin_demo(kova_bin: Path, tmp: Path, collector: MockCollector) -> None:
    print("==> 2. Verifying Gin demo (WrapGin + HandleGinContext, route discovery & RASP 403)...")
    demo_dir = EXAMPLES_DIR / "gin-demo"
    demo_bin = tmp / "gin-demo"
    run([str(kova_bin), "build", "-o", str(demo_bin), "."], cwd=demo_dir, env={"KOVA_GO_AGENT_DIR": str(GO_AGENT_DIR)})

    collector.reset()
    reqs = [
        "GET /users/42",
        "GET /users/'%20OR%20'1'='1",
        "GET /file?name=hello.txt",
        "GET /file?name=../../etc/passwd",
        "GET /greet?name=%3Cscript%3Ealert(1)%3C/script%3E",
        "GET /redirect?next=https://evil.example/phish",
        "GET /login",
    ]
    out = run(
        [str(demo_bin), *reqs],
        cwd=tmp,
        env={
            "APP_ADDR": f"127.0.0.1:{free_port()}",
            "IAST_COLLECTOR": collector.url,
            "IAST_SERVICE": "go-gin-demo",
            "IAST_MODE": "block",
            "IAST_OUTPUT": "/dev/null",
            "IAST_FLUSH_ON_REQUEST": "1",
            "IAST_QUIET": "1",
        },
    )
    statuses = parse_statuses(out)
    assert statuses["GET /users/42"] == 200, statuses
    assert statuses["GET /file?name=hello.txt"] == 200, statuses
    assert statuses["GET /users/'%20OR%20'1'='1"] == 403, statuses
    assert statuses["GET /file?name=../../etc/passwd"] == 403, statuses
    assert statuses["GET /greet?name=%3Cscript%3Ealert(1)%3C/script%3E"] == 403, statuses
    assert statuses["GET /redirect?next=https://evil.example/phish"] == 403, statuses

    with collector.lock:
        gin_routes = {r["path"] for batch in collector.routes if batch.get("framework") == "gin" for r in batch.get("routes", [])}
        gin_hits = {h["path"] for batch in collector.hits for h in batch.get("hits", [])}
        blocked_rules = {f["rule"] for f in collector.findings if f.get("blocked")}
    assert "/users/:id" in gin_routes and "/health" in gin_routes, f"Gin routes missing: {gin_routes}"
    assert "/users/:id" in gin_hits, f"Gin route template hit missing: {gin_hits}"
    assert {"sql-injection", "path-traversal", "reflected-xss", "open-redirect"} <= blocked_rules, blocked_rules
    print("    gin-demo route discovery, :id extraction & RASP 403 OK!")


def verify_lambda_demo(kova_bin: Path, tmp: Path, collector: MockCollector) -> None:
    print("==> 3. Verifying AWS Lambda Go demo (provided.al2023 linux/amd64 build + freeze-safe block)...")
    demo_dir = EXAMPLES_DIR / "lambda-demo"

    # Cross-compile for AWS Lambda provided.al2023 (linux/amd64, CGO_ENABLED=0).
    bootstrap_bin = tmp / "bootstrap"
    run(
        [str(kova_bin), "build", "-o", str(bootstrap_bin), "."],
        cwd=demo_dir,
        env={
            "KOVA_GO_AGENT_DIR": str(GO_AGENT_DIR),
            "GOOS": "linux",
            "GOARCH": "amd64",
            "CGO_ENABLED": "0",
        },
    )
    assert bootstrap_bin.stat().st_size > 0, "cross-compiled bootstrap binary is empty"

    # Build native binary and execute --selftest simulating AWS Lambda environment.
    local_bin = tmp / "lambda-demo"
    run([str(kova_bin), "build", "-o", str(local_bin), "."], cwd=demo_dir, env={"KOVA_GO_AGENT_DIR": str(GO_AGENT_DIR)})

    collector.reset()
    out = run(
        [str(local_bin), "--selftest"],
        cwd=tmp,
        env={
            "AWS_LAMBDA_FUNCTION_NAME": "kova-go-lambda-demo",
            "IAST_COLLECTOR": collector.url,
            "IAST_MODE": "block",
            "IAST_OUTPUT": "/dev/null",
            "IAST_QUIET": "1",
        },
    )
    lines = [ln for ln in out.splitlines() if " -> " in ln]
    assert len(lines) == 5, f"expected 5 Lambda invocations, got: {lines}"
    assert "-> 200 " in lines[0], f"benign Lambda file read failed: {lines[0]}"
    for idx in range(1, 5):
        assert "-> 403 " in lines[idx], f"expected Lambda RASP 403 on invocation {idx}: {lines[idx]}"

    with collector.lock:
        services = {f["service"] for f in collector.findings}
        runtimes = {f["runtime"] for f in collector.findings}
        blocked_rules = {f["rule"] for f in collector.findings if f.get("blocked")}
        hit_paths = {h["path"] for batch in collector.hits for h in batch.get("hits", [])}

    assert services == {"kova-go-lambda-demo"}, f"expected auto-service from AWS_LAMBDA_FUNCTION_NAME, got {services}"
    assert any("aws-lambda" in rt for rt in runtimes), f"expected aws-lambda runtime tag, got {runtimes}"
    assert {"path-traversal", "command-injection", "reflected-xss", "open-redirect"} <= blocked_rules, blocked_rules
    assert {"/file", "/ping", "/greet", "/redirect"} <= hit_paths, hit_paths
    print("    lambda-demo provided.al2023 cross-compile, auto-service, freeze-safe flush & RASP 403 OK!")


def main() -> int:
    collector = MockCollector()
    try:
        with tempfile.TemporaryDirectory(prefix="kova-go-e2e-") as td:
            tmp = Path(td)
            kova_bin = tmp / "kova-go"
            run(["go", "build", "-o", str(kova_bin), "./cmd/kova-go"], cwd=GO_AGENT_DIR)
            verify_nethttp_demo(kova_bin, tmp, collector)
            verify_gin_demo(kova_bin, tmp, collector)
            verify_lambda_demo(kova_bin, tmp, collector)
        print("SUCCESS: All Go E2E checks (net/http, Gin, AWS Lambda Go, SARIF) passed!")
        return 0
    finally:
        collector.close()


if __name__ == "__main__":
    sys.exit(main())
