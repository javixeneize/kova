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
from urllib.parse import quote

from . import __version__
from .reporter import key
from .rules import RULES

SEVERITY_ORDER = ("critical", "high", "medium", "low")
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}


def _safe_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _escape_sarif_text(value) -> str:
    """Escape SARIF 2.1.0 §3.11.6 inline markdown/link/placeholder metacharacters."""
    text = "" if value is None else str(value)
    for ch in ("\\", "[", "]", "{", "}"):
        text = text.replace(ch, "\\" + ch)
    return text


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
                if not isinstance(finding, dict):
                    continue
                k = key(finding)
                if k not in seen:
                    seen.add(k)
                    findings.append(finding)
    except FileNotFoundError:
        return []
    rank = {severity: i for i, severity in enumerate(SEVERITY_ORDER)}
    findings.sort(key=lambda f: (rank.get(f.get("severity"), len(rank)),
                                 str((f.get("location") or {}).get("file") or ""),
                                 _safe_int((f.get("location") or {}).get("line"), 0)))
    return findings


def to_sarif(findings: Iterable[dict], base_dir: Optional[str] = None) -> dict:
    base_dir = base_dir or os.getcwd()
    finding_list = [f for f in findings if isinstance(f, dict)]
    rules_map = {rule_id: {
        "id": rule_id,
        "name": "".join(word.capitalize() for word in rule_id.split("-")),
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": f"{rule.summary} Found at runtime by Kova (CWE-{rule.cwe})."},
        "helpUri": f"https://cwe.mitre.org/data/definitions/{rule.cwe}.html",
        "defaultConfiguration": {"level": _LEVEL[rule.severity]},
        "properties": {"tags": ["security", f"external/cwe/cwe-{rule.cwe}"],
                       "security-severity": _SCORE[rule.severity]},
    } for rule_id, rule in RULES.items()}
    for f in finding_list:
        rule_id = str(f.get("rule") or "finding")
        if rule_id not in rules_map:
            sev = f.get("severity") if f.get("severity") in _LEVEL else "medium"
            rules_map[rule_id] = {
                "id": rule_id,
                "name": "".join(w.capitalize() for w in rule_id.split("-")) or "Finding",
                "shortDescription": {"text": rule_id.replace("-", " ").title()},
                "defaultConfiguration": {"level": _LEVEL[sev]},
                "properties": {"tags": ["security"], "security-severity": _SCORE[sev]},
            }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "kova", "version": __version__, "rules": list(rules_map.values())}},
            "results": [_result(f, base_dir) for f in finding_list],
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
    rule_id = str(finding.get("rule") or "finding")
    uri = _uri(location.get("file") or "", base_dir)
    text = (f"{_escape_sarif_text(finding.get('message') or rule_id)}: "
            f"{_escape_sarif_text(source.get('origin'))} value '{_escape_sarif_text(source.get('name'))}' "
            f"reached {_escape_sarif_text(finding.get('sink'))}")
    if finding.get("blocked"):
        text += " (blocked)"
    return {
        "ruleId": rule_id,
        "level": _LEVEL.get(finding.get("severity"), "warning"),
        "message": {"text": text},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": max(1, _safe_int(location.get("line"), 1))},
        }}],
        "partialFingerprints": {"iastFinding/v2": _fingerprint(finding, uri)},
        "properties": {k: finding.get(k) for k in ("kind", "severity", "confidence", "cwe", "sink", "sink_value",
                                                    "source", "request", "blocked", "service", "stack")},
    }


def _uri(path: str, base_dir: str) -> str:
    if not path or path == "?" or (path.startswith("<") and path.endswith(">")):
        return "unknown"
    try:
        relative = os.path.relpath(os.path.realpath(path), os.path.realpath(base_dir))
    except (ValueError, OSError):
        relative = ".."
    if relative != ".." and not relative.startswith(".." + os.sep):
        return quote(Path(relative).as_posix(), safe="/:@-._~!$&'()*+,;=")
    if os.path.isabs(path):
        return Path(path).as_uri()
    return quote(Path(path).as_posix(), safe="/:@-._~!$&'()*+,;=")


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
