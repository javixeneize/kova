"""Send a findings file to the collector afterwards, for example from CI:

    python -m iast_agent.upload iast-findings.jsonl --collector http://iast.example.internal:8800 --token ...
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import sarif, sender


_CHUNK = 200


def upload(findings: List[dict], collector: str, token: str = "", chunk_size: int = _CHUNK) -> dict:
    """Send findings to the collector in chunks so large files never hit the per-request limit."""
    url = sender.endpoint(collector)
    totals = {"new": 0, "updated": 0, "rejected": 0}
    step = max(1, chunk_size)
    for start in range(0, len(findings), step):
        answer = sender.post(findings[start:start + step], url=url, token=token)
        for key in totals:
            totals[key] += int(answer.get(key, 0))
    return totals


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m iast_agent.upload", description="Send findings to kova-server.")
    parser.add_argument("findings", help="JSON lines file written by the agent")
    parser.add_argument("--collector", default=os.environ.get("IAST_COLLECTOR"), help="URL of kova-server")
    parser.add_argument("--token", default=os.environ.get("IAST_TOKEN", ""), help="token for the collector")
    args = parser.parse_args(argv)
    if not args.collector:
        parser.error("say where the collector is with --collector or IAST_COLLECTOR")
    findings = sarif.load(args.findings)
    if not findings:
        print("no findings to send")
        return 0
    answer = upload(findings, args.collector, token=args.token)
    print(f"sent {len(findings)} finding(s): {answer}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
