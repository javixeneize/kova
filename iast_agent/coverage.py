"""Which routes the app actually served, so the dashboard can tell the endpoints a request has run
from the ones none has reached yet (the agent only sees the code that requests execute).

Each finished request is counted by method and route: the framework's template (/user/<name>)
when it has one, the raw path otherwise. A background thread sends the counts to the collector
every few seconds, and once more when the process exits.
"""

from __future__ import annotations

import atexit
import os
import sys
import threading
import time
from typing import Dict, List, Optional, Tuple

from . import log, sender
from .agent import config

_INTERVAL = 10.0  # seconds between two reports
_MAX_KEYS = 1000  # distinct method + path pairs kept between two reports; scanners must not grow it
_MAX_UNMATCHED = 200  # cap unmatched raw paths (e.g. 404 floods) so matched routes are never starved

_lock = threading.Lock()
_counts: Dict[Tuple[str, str], int] = {}
_unmatched_keys: set = set()
_thread: Optional[threading.Thread] = None
_atexit_registered = False


def _is_matched_route(ctx) -> bool:
    resolver = getattr(ctx, "_route", None)
    if resolver is None:
        return True
    try:
        resolved = resolver()
        return isinstance(resolved, str) and bool(resolved)
    except Exception:
        return False


def record(ctx) -> None:
    """Count one finished request. Called for the outermost request context only."""
    cfg = config()
    if sys.is_finalizing() or not cfg.collector:
        return
    matched = _is_matched_route(ctx)
    key = ((ctx.method or "GET").upper(), ctx.path or "/")
    with _lock:
        _start_locked()
        if key in _counts:
            _counts[key] += 1
        elif matched:
            if len(_counts) >= _MAX_KEYS and _unmatched_keys:
                victim = next(iter(_unmatched_keys))
                _unmatched_keys.discard(victim)
                _counts.pop(victim, None)
            if len(_counts) < _MAX_KEYS:
                _counts[key] = 1
        elif len(_unmatched_keys) < _MAX_UNMATCHED and len(_counts) < _MAX_KEYS:
            _counts[key] = 1
            _unmatched_keys.add(key)


def take() -> List[dict]:
    """The counts since the last call, as the collector's /api/hits expects them."""
    global _counts, _unmatched_keys
    with _lock:
        counts, _counts = _counts, {}
        _unmatched_keys = set()
    return [{"method": method, "path": path, "count": n} for (method, path), n in counts.items()]


def _put_back(hits: List[dict]) -> None:
    with _lock:
        for h in hits:
            key = (h["method"], h["path"])
            if key in _counts:
                _counts[key] += h["count"]
            elif len(_counts) < _MAX_KEYS:
                _counts[key] = h["count"]


def report(timeout: Optional[float] = None) -> None:
    hits = take()
    if not hits:
        return
    from .sinks import _script_name

    cfg = config()
    budget = 5.0 if timeout is None else max(0.0, float(timeout))
    deadline = time.monotonic() + budget
    try:
        sender.wait_for_routes(max(0.0, deadline - time.monotonic()))
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _put_back(hits)
            return
        sender.post_hits(cfg.service or _script_name(), hits, timeout=remaining)
    except Exception:
        _put_back(hits)
        log.exception("could not send the request counts of %d route(s)", len(hits))


def _start_locked() -> None:
    global _thread, _atexit_registered
    if sys.is_finalizing():
        return
    if not config().flush_on_request and (_thread is None or not _thread.is_alive()):
        _thread = threading.Thread(target=_loop, name="iast-coverage", daemon=True)
        _thread.start()
    if not _atexit_registered:
        atexit.register(report)
        _atexit_registered = True


def reset() -> None:
    """Clear accumulated route counts (primarily for tests)."""
    global _counts, _unmatched_keys
    with _lock:
        _counts = {}
        _unmatched_keys = set()


def _loop() -> None:
    while True:
        time.sleep(_INTERVAL)
        report()


def _after_fork_in_child() -> None:
    # A fork copies the lock as it was (perhaps held by another thread) and no thread: start clean.
    global _lock, _counts, _unmatched_keys, _thread
    _lock = threading.Lock()
    _counts = {}
    _unmatched_keys = set()
    _thread = None


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
