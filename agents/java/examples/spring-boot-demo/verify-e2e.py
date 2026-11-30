#!/usr/bin/env python3
"""End-to-end verification of Kova Java agent (-javaagent) attached to an unmodified Spring Boot 3 app."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
AGENT_JAR = ROOT / "agents" / "java" / "target" / "kova-agent.jar"
DEMO_JAR = Path(__file__).resolve().parent / "target" / "spring-boot-demo.jar"


def start_collector():
    received = {"findings": [], "routes": [], "hits": []}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                data = json.loads(body)
            except Exception:
                data = {}
            with lock:
                if self.path == "/api/findings":
                    if isinstance(data, list):
                        received["findings"].extend(data)
                    else:
                        received["findings"].append(data)
                elif self.path == "/api/routes":
                    received["routes"].append(data)
                elif self.path == "/api/hits":
                    received["hits"].append(data)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, received, lock


def run_demo(java_bin: str, env_extra: dict[str, str], requests: list[str]) -> str:
    env = os.environ.copy()
    env.update(env_extra)
    cmd = [
        java_bin,
        f"-javaagent:{AGENT_JAR}",
        "-jar",
        str(DEMO_JAR),
        *requests,
    ]
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + "\n" + proc.stderr + "\n")
        raise RuntimeError(f"Spring Boot demo exited with code {proc.returncode}")
    return proc.stdout + "\n" + proc.stderr


def parse_statuses(output: str) -> dict[str, int]:
    statuses = {}
    for line in output.splitlines():
        parts = line.strip().split(" ", 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1] in ("GET", "POST", "PUT", "DELETE", "HEAD"):
            statuses[f"{parts[1]} {parts[2]}"] = int(parts[0])
    return statuses


def main() -> int:
    java_home = os.environ.get("JAVA_HOME")
    java_bin = str(Path(java_home) / "bin" / "java") if java_home else "java"

    if not AGENT_JAR.is_file():
        raise FileNotFoundError(f"Missing agent jar: {AGENT_JAR}")
    if not DEMO_JAR.is_file():
        raise FileNotFoundError(f"Missing demo jar: {DEMO_JAR}")

    server, received, lock = start_collector()
    collector_url = f"http://127.0.0.1:{server.server_port}"

    try:
        with tempfile.TemporaryDirectory(prefix="kova-java-e2e-") as tmp:
            tmp_path = Path(tmp)
            report_jsonl = tmp_path / "report.jsonl"
            report_sarif = tmp_path / "report.sarif"
            block_jsonl = tmp_path / "block.jsonl"

            # 1. Report mode: SARIF 2.1.0, JSONL, collector findings/routes/hits, zero FP on /users/safe
            report_requests = [
                "GET /users/42",
                "GET /users/safe?name='%20OR%20'1'='1",
                "GET /users?name='%20OR%20'1'='1",
                "GET /file?name=../../etc/passwd",
                "GET /ping?host=localhost;id",
                "GET /fetch?url=http://169.254.169.254/latest/meta-data/",
                "GET /spel?expr=T(java.lang.Runtime).getRuntime()",
                "GET /hash?secret=demo12345",
                "GET /redirect?next=https://evil.example/phish",
                "GET /cookie",
            ]
            report_out = run_demo(
                java_bin,
                {
                    "IAST_MODE": "report",
                    "IAST_SERVICE": "spring-demo",
                    "IAST_COLLECTOR": collector_url,
                    "IAST_OUTPUT": str(report_jsonl),
                    "IAST_SARIF": str(report_sarif),
                },
                report_requests,
            )
            report_statuses = parse_statuses(report_out)
            assert report_statuses.get("GET /users/42") == 200, report_statuses
            assert report_statuses.get("GET /users/safe?name='%20OR%20'1'='1") == 200, report_statuses

            assert report_jsonl.is_file(), "Expected JSONL output file"
            findings = [json.loads(line) for line in report_jsonl.read_text("utf-8").splitlines() if line.strip()]
            rules_found = {f["rule"] for f in findings}
            expected_rules = {
                "sql-injection",
                "path-traversal",
                "command-injection",
                "ssrf",
                "ssti",
                "weak-hash",
                "open-redirect",
                "insecure-cookie",
            }
            missing = expected_rules - rules_found
            assert not missing, f"Missing rules in report mode: {missing}; got: {rules_found}\n{report_out}"
            assert len(findings) == len(expected_rules), (
                f"Expected exact 1 finding per rule (no nested duplicates), got {len(findings)}: "
                f"{[(f['rule'], f['sink']) for f in findings]}"
            )
            for f in findings:
                assert f.get("language") == "java", f"Expected language='java': {f}"
                assert f.get("service") == "spring-demo", f"Expected service='spring-demo': {f}"
                req = f.get("request") or {}
                assert req.get("path") != "/users/safe", f"False positive on parameterized /users/safe: {f}"
                assert req.get("framework") == "spring-boot", f"Expected framework='spring-boot': {f}"

            # Validate SARIF 2.1.0
            assert report_sarif.is_file(), "Expected SARIF output file"
            sarif = json.loads(report_sarif.read_text("utf-8"))
            assert sarif.get("version") == "2.1.0"
            sarif_rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
            assert expected_rules.issubset(sarif_rules), f"SARIF missing rules: {expected_rules - sarif_rules}"

            # Validate collector telemetry (routes, hits, findings)
            with lock:
                assert len(received["findings"]) >= len(expected_rules), (
                    f"Collector got {len(received['findings'])} findings"
                )
                assert any(f.get("language") == "java" for f in received["findings"])
                discovered = set()
                for batch in received["routes"]:
                    assert batch.get("language") == "java"
                    for r in batch.get("routes", []):
                        discovered.add((r.get("method"), r.get("path")))
                assert ("GET", "/users/{id}") in discovered, f"Spring route discovery missing /users/{{id}}: {discovered}"
                assert ("GET", "/users/safe") in discovered, f"Spring route discovery missing /users/safe: {discovered}"
                hits = set()
                for batch in received["hits"]:
                    assert batch.get("language") == "java"
                    for h in batch.get("hits", []):
                        hits.add((h.get("method"), h.get("path")))
                assert ("GET", "/users/{id}") in hits, f"Route hits missing /users/{{id}}: {hits}"

            # 2. Block mode (RASP): HTTP 403 on all 6 attacks, 200 on benign + safe parameterized SQL
            block_requests = [
                "GET /users/42",
                "GET /users/safe?name='%20OR%20'1'='1",
                "GET /users?name='%20OR%20'1'='1",
                "GET /file?name=../../etc/passwd",
                "GET /ping?host=localhost;id",
                "GET /fetch?url=http://169.254.169.254/latest/meta-data/",
                "GET /spel?expr=T(java.lang.Runtime).getRuntime()",
                "GET /redirect?next=https://evil.example/phish",
            ]
            block_out = run_demo(
                java_bin,
                {
                    "IAST_MODE": "block",
                    "IAST_SERVICE": "spring-demo",
                    "IAST_OUTPUT": str(block_jsonl),
                },
                block_requests,
            )
            block_statuses = parse_statuses(block_out)
            assert block_statuses.get("GET /users/42") == 200, block_statuses
            assert block_statuses.get("GET /users/safe?name='%20OR%20'1'='1") == 200, block_statuses
            for attack in block_requests[2:]:
                assert block_statuses.get(attack) == 403, (
                    f"Expected HTTP 403 for {attack}, got {block_statuses.get(attack)}\n{block_out}"
                )

            block_findings = [json.loads(line) for line in block_jsonl.read_text("utf-8").splitlines() if line.strip()]
            assert len(block_findings) == 6, f"Expected 6 blocked findings, got {len(block_findings)}"
            assert all(f.get("blocked") is True for f in block_findings), block_findings

            print(
                f"PASS: Spring Boot 3 -javaagent E2E verified "
                f"({len(findings)} report rules, SARIF 2.1.0, {len(discovered)} discovered routes, "
                f"{len(hits)} hit routes, {len(block_findings)} RASP 403 blocks, 0 FPs)"
            )
            return 0
    finally:
        server.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
