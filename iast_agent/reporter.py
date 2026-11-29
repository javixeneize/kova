"""Findings: kept once per process and appended as JSON lines to the output file."""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Set, Tuple

from . import frames, log, sender

_lock = threading.Lock()
_seen: Set[Tuple] = set()
_total = 0


def key(finding: dict) -> Tuple:
    """What makes two reports one finding: the rule and kind, the input, the sink, and the file and
    function it happens in. Not the line, so moving the code does not make it a new finding."""
    location = finding.get("location") or {}
    source = finding.get("source") or {}
    return (finding.get("rule"), finding.get("kind"), location.get("file"), location.get("function"),
            finding.get("sink"), source.get("origin"), source.get("name"))


def record(finding: dict, output: str, quiet: bool = False, location=None, repeat: bool = True) -> bool:
    """Add where it happened and send it to the collector every time; write it to the file and to
    stderr only the first time this process sees it. True if it is new for this process.

    `location` (file, line, function) replaces the frame walk, for findings about a whole response.
    """
    global _total
    if location is None:
        (path, line, function), stack = frames.app_location()
    else:
        (path, line, function), stack = location, []
    finding["location"] = {"file": path, "relative": short_path(path), "line": line, "function": function}
    finding["stack"] = stack
    finding["time"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    finding["pid"] = os.getpid()
    with _lock:
        k = key(finding)
        new = k not in _seen
        if new:
            _seen.add(k)
            _total += 1
    if new or repeat:  # every occurrence, so the collector counts them and draws the activity
        sender.send(finding)
    if new:
        _append(output, finding)
        if not quiet:
            log.info(describe(finding))
    return new


def describe(finding: dict) -> str:
    location = finding.get("location") or {}
    source = finding.get("source") or {}
    # Said as the dashboard says it: an exploit report is an attack, blocked or not.
    kind = "attack" if finding.get("kind") == "exploit" else finding.get("kind")
    text = (f"{str(finding.get('severity', '?')).upper():<8} {finding.get('rule')} ({kind}) "
            f"at {short_path(location.get('file') or '?')}:{location.get('line', '?')}: "
            f"{source.get('origin')} '{source.get('name')}' reached {finding.get('sink')}")
    if finding.get("blocked"):
        text += " [blocked]"
    return text


def short_path(path: str) -> str:
    return frames.display_path(path)


def summary(output: str) -> None:
    if _total:
        log.info("%d finding(s) written to %s", _total, output)


def _append(path: str, finding: dict) -> None:
    line = json.dumps(finding, ensure_ascii=False, default=str) + "\n"
    try:
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with _lock:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(line)
    except OSError:
        log.exception("could not write a finding to %s", path)
