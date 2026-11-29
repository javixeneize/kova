"""Findings: kept once per process and appended as JSON lines to the output file."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Dict, Tuple

try:
    import fcntl
except ImportError:  # Windows
    fcntl = None

from . import frames, log, sender

_MAX_SEEN = 10_000
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_lock = threading.Lock()
_seen: Dict[Tuple, None] = {}
_total = 0


def _clean_log(value) -> str:
    return _CTRL.sub(" ", str(value))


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
            if len(_seen) >= _MAX_SEEN:
                _seen.pop(next(iter(_seen)), None)
            _seen[k] = None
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
    text = (f"{_clean_log(finding.get('severity', '?')).upper():<8} {_clean_log(finding.get('rule'))} ({_clean_log(kind)}) "
            f"at {_clean_log(short_path(location.get('file') or '?'))}:{_clean_log(location.get('line', '?'))}: "
            f"{_clean_log(source.get('origin'))} '{_clean_log(source.get('name'))}' reached {_clean_log(finding.get('sink'))}")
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
                if fcntl is not None:
                    try:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                    except OSError:
                        pass
                try:
                    handle.write(line)
                    handle.flush()
                finally:
                    if fcntl is not None:
                        try:
                            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                        except OSError:
                            pass
    except OSError:
        log.exception("could not write a finding to %s", path)


def _after_fork_in_child() -> None:
    global _lock
    _lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
