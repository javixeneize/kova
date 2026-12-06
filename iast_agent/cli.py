"""kova: run any Python command with the agent injected through PYTHONPATH."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
from typing import List, Optional

from . import reporter, sarif

BOOTSTRAP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bootstrap")


def run_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kova",
        description="Run a Python command with the Kova agent injected. The app's code does not change.",
        epilog="examples: kova python app.py | kova --mode block gunicorn app:app",
    )
    parser.add_argument("--mode", choices=("report", "block"), default=os.environ.get("IAST_MODE", "report"),
                        help="report records findings; block also stops attacks (default: report)")
    parser.add_argument("--output", default=os.environ.get("IAST_OUTPUT", "iast-findings.jsonl"),
                        help="JSON lines file for the findings (default: iast-findings.jsonl)")
    parser.add_argument("--sarif", help="SARIF file written when the command ends (default: next to --output)")
    parser.add_argument("--cbom", default=os.environ.get("IAST_CBOM_OUTPUT"),
                        help="CycloneDX 1.6 CBOM JSON file written when the command ends")
    parser.add_argument("--no-cbom", action="store_true",
                        help="disable runtime cryptographic asset discovery (CBOM)")
    parser.add_argument("--service", default=os.environ.get("IAST_SERVICE"), help="app name in the findings")
    parser.add_argument("--collector", default=os.environ.get("IAST_COLLECTOR"),
                        help="URL of kova-server, e.g. http://localhost:8800: findings are sent there as they happen")
    parser.add_argument("--token", default=os.environ.get("IAST_TOKEN"), help="token for the collector")
    parser.add_argument("--env", dest="environment", default=os.environ.get("IAST_ENV"),
                        help="deployment environment tag (e.g. production, staging, ci)")
    parser.add_argument("--release", default=os.environ.get("IAST_RELEASE"),
                        help="deployed version or commit SHA (e.g. v1.4.2)")
    parser.add_argument("--block-rules", default=os.environ.get("IAST_BLOCK_RULES"),
                        help="comma-separated allowlist of rules to block in block mode")
    parser.add_argument("--unblock-rules", default=os.environ.get("IAST_UNBLOCK_RULES"),
                        help="comma-separated rules removed from blocking (still reported)")
    parser.add_argument("--exclude-paths", default=os.environ.get("IAST_EXCLUDE_PATHS"),
                        help="comma-separated path glob patterns to skip (e.g. /health,/static/*)")
    parser.add_argument("--fail-on", choices=sarif.SEVERITY_ORDER,
                        help="exit with 1 if there is a finding this severe or worse (for CI)")
    parser.add_argument("--append", action="store_true", help="keep the findings of earlier runs")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="the command to run, e.g. python app.py")
    args = parser.parse_args(argv)

    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("missing the command to run, e.g. kova python app.py")

    output = os.path.abspath((args.output or "").strip() or "iast-findings.jsonl")
    sarif_path = os.path.abspath(args.sarif) if args.sarif else os.path.splitext(output)[0] + ".sarif"
    cbom_path = os.path.abspath(args.cbom) if (args.cbom and not args.no_cbom) else ""
    kept = os.path.isfile(output) or not os.path.exists(output)  # not /dev/null or another device
    if not args.append and os.path.isfile(output):
        os.remove(output)
    if cbom_path and os.path.isfile(cbom_path):
        os.remove(cbom_path)

    env = dict(os.environ)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (BOOTSTRAP, env.get("PYTHONPATH")) if p)
    env.update(IAST_ENABLED="1", IAST_MODE=args.mode, IAST_OUTPUT=output, IAST_LAUNCHER="1")
    if args.no_cbom:
        env["IAST_CBOM"] = "0"
        env.pop("IAST_CBOM_OUTPUT", None)
    elif cbom_path:
        env["IAST_CBOM"] = "1"
        env["IAST_CBOM_OUTPUT"] = cbom_path
    if args.service:
        env["IAST_SERVICE"] = args.service
    if args.collector:
        env["IAST_COLLECTOR"] = args.collector
    if args.token:
        env["IAST_TOKEN"] = args.token
    if args.environment:
        env["IAST_ENV"] = args.environment
    if args.release:
        env["IAST_RELEASE"] = args.release
    if args.block_rules:
        env["IAST_BLOCK_RULES"] = args.block_rules
    if args.unblock_rules:
        env["IAST_UNBLOCK_RULES"] = args.unblock_rules
    if args.exclude_paths:
        env["IAST_EXCLUDE_PATHS"] = args.exclude_paths

    try:
        child = subprocess.Popen(command, env=env)
    except OSError as exc:
        sys.stderr.write(f"kova: cannot start {command[0]!r}: {exc}\n")
        return 127
    code = _wait(child)
    if code < 0:
        code = 128 - code

    if not kept:
        sys.stderr.write(f"[kova] {output} is not a regular file: no summary or SARIF.\n")
        return code
    findings = sarif.load(output)
    sarif.write(findings, sarif_path)
    sys.stderr.write(f"[kova] {len(findings) or 'no'} finding(s). SARIF: {reporter.short_path(sarif_path)}\n")
    for finding in findings:
        sys.stderr.write("  " + reporter.describe(finding) + "\n")
    if args.collector and findings:
        sys.stderr.write(f"[kova] also sent to {args.collector}\n")
    if cbom_path and os.path.isfile(cbom_path):
        try:
            with open(cbom_path, encoding="utf-8") as fh:
                cbom_doc = json.load(fh)
            count = len(cbom_doc.get("components") or [])
        except Exception:
            count = 0
        sys.stderr.write(f"[kova] CBOM (CycloneDX 1.6): {reporter.short_path(cbom_path)} ({count} asset(s))\n")

    if args.fail_on and code == 0:
        rank = {severity: i for i, severity in enumerate(sarif.SEVERITY_ORDER)}
        threshold = rank[args.fail_on]
        if any(rank.get(f.get("severity"), len(rank)) <= threshold for f in findings):
            return 1
    return code


def _wait(child: subprocess.Popen) -> int:
    """Wait for the command. Ctrl-C already reaches it; a second one stops it and a third kills it.

    SIGTERM and SIGHUP (docker stop, kill, a process manager) are passed on to the command, so the
    app shuts down cleanly instead of being left running without the launcher.
    """
    previous = {}
    for name in ("SIGTERM", "SIGHUP"):
        signum = getattr(signal, name, None)
        if signum is None:
            continue
        try:
            previous[signum] = signal.signal(signum, lambda received, _frame: _forward(child, received))
        except (ValueError, OSError):  # not the main thread, or not allowed here
            pass
    interrupts = 0
    try:
        while True:
            try:
                return child.wait()
            except KeyboardInterrupt:
                interrupts += 1
                if interrupts == 2:
                    child.terminate()
                elif interrupts > 2:
                    child.kill()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)


def _forward(child: subprocess.Popen, signum: int) -> None:
    try:
        child.send_signal(signum)
    except OSError:
        pass
