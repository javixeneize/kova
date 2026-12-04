"""Background live-policy poller (stdlib-only, ETag/304, fail-open, re-entrancy guarded)."""

from __future__ import annotations

import json
import os
import sys
import threading
import urllib.error
import urllib.request
from typing import Callable, Optional
from urllib.parse import quote

from . import log, sender
from .context import guard

_MAX_POLICY_BYTES = 65536
_POLL_TIMEOUT = 3.0

_lock = threading.Lock()
_stop_event = threading.Event()
_thread: Optional[threading.Thread] = None
_target_url: Optional[str] = None
_token = ""
_poll_seconds = 0
_etag = ""
_on_policy: Optional[Callable[[dict], None]] = None


def policy_endpoint(collector: str, service: str) -> str:
    base = sender._validate_url(collector).rstrip("/")
    svc = quote((service or "*").strip() or "*", safe="")
    return f"{base}/api/policy?service={svc}"


def configure(collector: str, token: str, service: str, poll_seconds: int,
              on_policy: Callable[[dict], None]) -> None:
    """Configure live policy polling and start/restart the daemon poller when enabled."""
    global _target_url, _token, _poll_seconds, _etag, _on_policy, _thread, _stop_event
    stop()
    with _lock:
        _etag = ""
        _on_policy = on_policy
        _token = (token or "").strip()
        _poll_seconds = max(0, int(poll_seconds))
        if collector:
            try:
                _target_url = policy_endpoint(collector, service)
            except ValueError:
                log.exception("ignoring invalid collector URL for policy polling %r", collector)
                _target_url = None
        else:
            _target_url = None
        if _target_url and _poll_seconds > 0 and not sys.is_finalizing():
            ev = threading.Event()
            _stop_event = ev
            t = threading.Thread(target=_poll_loop, args=(ev, _poll_seconds), name="iast-policy", daemon=True)
            _thread = t
            t.start()


def sync_once(timeout: float = _POLL_TIMEOUT) -> bool:
    """Fetch GET /api/policy once with If-None-Match. Returns True if a new policy was applied.
    Fail-open: network errors, 404s, timeouts, and malformed responses keep the current config."""
    global _etag
    with _lock:
        url = _target_url
        secret = _token
        etag = _etag
        callback = _on_policy
    if not url or callback is None:
        return False

    headers = {"Accept": "application/json"}
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    if etag:
        headers["If-None-Match"] = etag

    req = urllib.request.Request(url, headers=headers, method="GET")
    req_timeout = max(0.05, min(5.0, float(timeout)))
    try:
        with guard():
            with sender._make_opener().open(req, timeout=req_timeout) as resp:
                raw = resp.read(_MAX_POLICY_BYTES)
                new_etag = (resp.headers.get("ETag") or "").strip()
    except urllib.error.HTTPError as exc:
        code = exc.code
        try:
            exc.close()
        except Exception:
            pass
        if code == 304:
            return False
        log.debug("policy poll HTTP %s from %s", code, url)
        return False
    except Exception:
        log.debug("policy poll failed for %s", url)
        return False

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        log.debug("invalid JSON from policy endpoint %s", url)
        return False
    if not isinstance(parsed, dict):
        return False

    with _lock:
        if _target_url != url:
            return False  # reconfigured while request was in flight
        if new_etag:
            _etag = new_etag
    try:
        callback(parsed)
    except Exception:
        log.exception("failed to apply live policy")
        return False
    return True


def _poll_loop(ev: threading.Event, interval: int) -> None:
    # Immediate non-blocking sync on startup, then every `interval` seconds.
    while not ev.is_set() and not sys.is_finalizing():
        try:
            sync_once()
        except Exception:
            log.debug("policy poll iteration failed")
        if ev.wait(interval):
            break


def stop() -> None:
    """Stop the background policy poller thread (if running)."""
    global _thread
    with _lock:
        ev = _stop_event
        t = _thread
        _thread = None
    ev.set()
    if t is not None and t.is_alive() and t is not threading.current_thread():
        t.join(timeout=0.5)


def reset() -> None:
    """Stop polling and clear state (primarily for tests)."""
    global _target_url, _token, _poll_seconds, _etag, _on_policy
    stop()
    with _lock:
        _target_url = None
        _token = ""
        _poll_seconds = 0
        _etag = ""
        _on_policy = None


def _after_fork_in_child() -> None:
    global _lock, _stop_event, _thread
    _lock = threading.Lock()
    _stop_event = threading.Event()
    _thread = None
    if _target_url and _poll_seconds > 0 and not sys.is_finalizing():
        ev = _stop_event
        t = threading.Thread(target=_poll_loop, args=(ev, _poll_seconds), name="iast-policy", daemon=True)
        _thread = t
        t.start()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
