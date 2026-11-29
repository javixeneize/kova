"""Turn the JSON lines the agent writes into one SARIF 2.1.0 file, for CI and code scanning.

    python -m iast_agent.sarif iast-findings.jsonl [-o findings.sarif]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Iterable, List, Optional

from . import __version__
from .reporter import key
from .rules import RULES

SEVERITY_ORDER = ("critical", "high", "medium", "low")
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def load(path: str) -> List[dict]:
    """Findings from a JSON lines file, most severe first, without the duplicates of other processes."""
    findings, seen = [], set()
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    finding = json.loads(line)
                except ValueError:
                    continue
                k = key(finding)
                if k not in seen:
                    seen.add(k)
                    findings.append(finding)
    except FileNotFoundError:
        return []
    rank = {severity: i for i, severity in enumerate(SEVERITY_ORDER)}
    findings.sort(key=lambda f: (rank.get(f.get("severity"), len(rank)),
                                 str((f.get("location") or {}).get("file")),
                                 (f.get("location") or {}).get("line") or 0))
    return findings


def to_sarif(findings: Iterable[dict], base_dir: Optional[str] = None) -> dict:
    base_dir = base_dir or os.getcwd()
    rules = [{
        "id": rule_id,
        "name": "".join(word.capitalize() for word in rule_id.split("-")),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": f"{rule.summary} Found at runtime by the IAST agent (CWE-{rule.cwe})."},
        "helpUri": f"https://cwe.mitre.org/data/definitions/{rule.cwe}.html",
        "defaultConfiguration": {"level": _LEVEL[rule.severity]},
        "properties": {"tags": ["security", f"external/cwe/cwe-{rule.cwe}"],
                       "security-severity": _SCORE[rule.severity]},
    } for rule_id, rule in RULES.items()]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "iast-agent", "version": __version__, "rules": rules}},
            "results": [_result(f, base_dir) for f in findings],
        }],
    }


def _fingerprint(finding: dict, uri: str) -> str:
    """Stays the same while the rule, kind, input, sink, file and function do: not the line, and
    not the folder the repository is checked out in, so code scanning keeps one alert."""
    location = finding.get("location") or {}
    source = finding.get("source") or {}
    parts = [finding.get("rule"), finding.get("kind"), uri, location.get("function"), finding.get("sink"),
             source.get("origin"), source.get("name")]
    return hashlib.sha256(json.dumps(parts, default=str).encode()).hexdigest()[:32]


def _result(finding: dict, base_dir: str) -> dict:
    location = finding.get("location") or {}
    source = finding.get("source") or {}
    uri = _uri(location.get("file") or "", base_dir)
    text = (f"{finding.get('message')}: {source.get('origin')} value '{source.get('name')}' "
            f"reached {finding.get('sink')}")
    if finding.get("blocked"):
        text += " (blocked)"
    return {
        "ruleId": finding.get("rule"),
        "level": _LEVEL.get(finding.get("severity"), "warning"),
        "message": {"text": text},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": max(1, int(location.get("line") or 1))},
        }}],
        "partialFingerprints": {"iastFinding/v2": _fingerprint(finding, uri)},
        "properties": {k: finding.get(k) for k in ("kind", "severity", "confidence", "cwe", "sink", "sink_value",
                                                    "source", "request", "blocked", "service", "stack")},
    }


def _uri(path: str, base_dir: str) -> str:
    if not path:
        return "unknown"
    try:
        relative = os.path.relpath(os.path.realpath(path), os.path.realpath(base_dir))
    except ValueError:
        relative = ".."
    if relative != ".." and not relative.startswith(".." + os.sep):
        return Path(relative).as_posix()
    return Path(path).as_uri() if os.path.isabs(path) else Path(path).as_posix()


def write(findings: List[dict], path: str, base_dir: Optional[str] = None) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(to_sarif(findings, base_dir), handle, indent=2, ensure_ascii=False)
        handle.write("\n")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m iast_agent.sarif", description="Convert IAST findings to SARIF.")
    parser.add_argument("findings", help="JSON lines file written by the agent")
    parser.add_argument("-o", "--output", help="SARIF file (default: next to the findings)")
    args = parser.parse_args(argv)
    output = args.output or os.path.splitext(args.findings)[0] + ".sarif"
    findings = load(args.findings)
    write(findings, output)
    print(f"{len(findings)} finding(s) -> {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
