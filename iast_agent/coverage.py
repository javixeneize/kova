"""Which routes the app actually served, so the dashboard can tell the endpoints a request has run
from the ones none has reached yet (the agent only sees the code that requests execute).

Each finished request is counted by method and route: the framework's template (/user/<name>)
when it has one, the raw path otherwise. A background thread sends the counts to the collector
every few seconds, and once more when the process exits.
"""

from __future__ import annotations

import atexit
import os
import threading
import time
from typing import Dict, List, Optional, Tuple

from . import log, sender
from .agent import config

_INTERVAL = 10.0  # seconds between two reports
_MAX_KEYS = 1000  # distinct method + path pairs kept between two reports; scanners must not grow it

_lock = threading.Lock()
_counts: Dict[Tuple[str, str], int] = {}
_thread: Optional[threading.Thread] = None
_atexit_registered = False


def record(ctx) -> None:
    """Count one finished request. Called for the outermost request context only."""
    if not config().collector:
        return
    key = ((ctx.method or "GET").upper(), ctx.path or "/")
    with _lock:
        _start_locked()
        if key in _counts:
            _counts[key] += 1
        elif len(_counts) < _MAX_KEYS:
            _counts[key] = 1


def take() -> List[dict]:
    """The counts since the last call, as the collector's /api/hits expects them."""
    global _counts
    with _lock:
        counts, _counts = _counts, {}
    return [{"method": method, "path": path, "count": n} for (method, path), n in counts.items()]


def report() -> None:
    hits = take()
    if not hits:
        return
    from .sinks import _script_name

    cfg = config()
    try:
        sender.wait_for_routes()
        sender.post_hits(cfg.service or _script_name(), hits)
    except Exception:
        log.exception("could not send the request counts of %d route(s)", len(hits))


def _start_locked() -> None:
    global _thread, _atexit_registered
    if _thread is None or not _thread.is_alive():
        _thread = threading.Thread(target=_loop, name="iast-coverage", daemon=True)
        _thread.start()
    if not _atexit_registered:
        atexit.register(report)
        _atexit_registered = True


def _loop() -> None:
    while True:
        time.sleep(_INTERVAL)
        report()


def _after_fork_in_child() -> None:
    # A fork copies the lock as it was (perhaps held by another thread) and no thread: start clean.
    global _lock, _counts, _thread
    _lock = threading.Lock()
    _counts = {}
    _thread = None


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
