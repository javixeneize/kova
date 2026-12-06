"""Sends findings to the collector (kova-server) from a background thread, so the app never waits for it.

If the collector is down, findings are dropped here; they are still in the JSON lines file.
"""

from __future__ import annotations

import atexit
import json
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.request
from typing import List, Optional
from urllib.parse import urlsplit

from . import identity, log
from .context import guard

_BATCH = 50
_MAX_RESPONSE_BYTES = 65536
_DEFAULT_TIMEOUT = 5.0
_lock = threading.Lock()
_idle_cond = threading.Condition(_lock)
_pending_findings = 0
_queue: "queue.Queue[dict]" = queue.Queue(maxsize=1000)
_url: Optional[str] = None
_token = ""
_environment = ""
_release = ""
_request_timeout = _DEFAULT_TIMEOUT
_thread: Optional[threading.Thread] = None
_pid = 0
_atexit_registered = False
_hits_unsupported = False
_crypto_unsupported = False
_route_threads: List[threading.Thread] = []


class _NoRedirect(urllib.request.HTTPErrorProcessor):
    """Never follow redirects when sending telemetry: prevents Bearer token leakage across origins."""

    def http_response(self, request, response):
        if 300 <= response.code < 400:
            raise urllib.error.HTTPError(
                request.full_url, response.code, f"unexpected redirect ({response.code})", response.headers, response
            )
        return super().http_response(request, response)

    https_response = http_response


def _make_opener() -> urllib.request.OpenerDirector:
    """Build a per-call OpenerDirector (thread-safe, http/https only, no redirects)."""
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPHandler())
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoRedirect())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    return opener


def _validate_url(url: str) -> str:
    parsed = urlsplit((url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"collector URL must be http:// or https:// (got {url!r})")
    return url.strip()


def endpoint(collector: str) -> str:
    return _validate_url(collector).rstrip("/") + "/api/findings"


def routes_endpoint(collector: str) -> str:
    return _validate_url(collector).rstrip("/") + "/api/routes"


def crypto_endpoint(collector: str) -> str:
    return _validate_url(collector).rstrip("/") + "/api/crypto"


def _effective_timeout(timeout: Optional[float] = None) -> float:
    base = _request_timeout if timeout is None else float(timeout)
    return max(0.05, min(_DEFAULT_TIMEOUT, base))


def configure(collector: str, token: str = "", request_timeout: Optional[float] = None,
              environment: str = "", release: str = "") -> None:
    global _url, _token, _environment, _release, _request_timeout, _atexit_registered
    global _hits_unsupported, _crypto_unsupported
    _hits_unsupported = False
    _crypto_unsupported = False
    if collector:
        try:
            _url = endpoint(collector)
        except ValueError:
            log.exception("ignoring invalid collector URL %r", collector)
            _url = None
    else:
        _url = None
    _token = (token or "").strip()
    _environment = (environment or "").strip()
    _release = (release or "").strip()
    _request_timeout = _DEFAULT_TIMEOUT if request_timeout is None else max(0.05, min(_DEFAULT_TIMEOUT, float(request_timeout)))
    if _url and not _atexit_registered:
        atexit.register(flush)
        _atexit_registered = True


def send_routes(service: str, framework: str, routes: List[dict], timeout: Optional[float] = None) -> None:
    """Report the app's exposed HTTP routes in a daemon thread without blocking startup."""
    if not _url or not routes or sys.is_finalizing():
        return
    target = _url[: -len("/api/findings")] + "/api/routes" if _url.endswith("/api/findings") else _url
    payload = {"service": service, "framework": framework, **identity.fields(), "routes": routes}
    if _environment:
        payload["environment"] = _environment
    if _release:
        payload["release"] = _release
    req_timeout = _effective_timeout(timeout)

    def _deliver() -> None:
        try:
            headers = {"Content-Type": "application/json"}
            if _token:
                headers["Authorization"] = f"Bearer {_token}"
            data = json.dumps(payload, default=str).encode("utf-8")
            req = urllib.request.Request(target, data=data, headers=headers, method="POST")
            with guard():
                with _make_opener().open(req, timeout=req_timeout) as resp:
                    resp.read(_MAX_RESPONSE_BYTES)
        except Exception:
            log.exception("could not send %d route(s) to %s", len(routes), target)

    thread = threading.Thread(target=_deliver, name="iast-routes", daemon=True)
    with _lock:
        _route_threads[:] = [t for t in _route_threads if t.is_alive()]
        thread.start()
        _route_threads.append(thread)


def wait_for_routes(timeout: float = 5.0) -> None:
    """Let route reports still on their way land first: the collector drops counts for routes it
    has not heard of, which happens when a short-lived process exits right after its requests."""
    deadline = time.monotonic() + max(0.0, timeout)
    with _lock:
        pending = [t for t in _route_threads if t.is_alive()]
    for thread in pending:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        thread.join(rem)


def post_hits(service: str, hits: List[dict], timeout: Optional[float] = None) -> None:
    """POST how many requests each route served to the collector. A collector too old to count
    requests (404) is not asked again."""
    global _hits_unsupported
    if not _url or not hits or _hits_unsupported:
        return
    target = _url[: -len("/api/findings")] + "/api/hits" if _url.endswith("/api/findings") else _url
    headers = {"Content-Type": "application/json"}
    if _token:
        headers["Authorization"] = f"Bearer {_token}"
    data = json.dumps({"service": service, "hits": hits}).encode("utf-8")
    req = urllib.request.Request(target, data=data, headers=headers, method="POST")
    try:
        with guard():
            with _make_opener().open(req, timeout=_effective_timeout(timeout)) as resp:
                resp.read(_MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            _hits_unsupported = True
            return
        raise


def post_crypto(service: str, assets: List[dict], timeout: Optional[float] = None) -> None:
    """POST observed runtime cryptographic assets (CBOM) to the collector. Older collectors (404)
    are not asked again."""
    global _crypto_unsupported
    if not _url or not assets or _crypto_unsupported:
        return
    target = _url[: -len("/api/findings")] + "/api/crypto" if _url.endswith("/api/findings") else _url
    headers = {"Content-Type": "application/json"}
    if _token:
        headers["Authorization"] = f"Bearer {_token}"
    payload: dict = {"service": service, "language": identity.LANGUAGE, "assets": assets}
    if _environment:
        payload["environment"] = _environment
    if _release:
        payload["release"] = _release
    data = json.dumps(payload, default=str).encode("utf-8")
    req = urllib.request.Request(target, data=data, headers=headers, method="POST")
    try:
        with guard():
            with _make_opener().open(req, timeout=_effective_timeout(timeout)) as resp:
                resp.read(_MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            _crypto_unsupported = True
            return
        raise


def send(finding: dict) -> None:
    global _pending_findings
    if not _url:
        return
    q = _ensure_worker()
    with _idle_cond:
        try:
            q.put_nowait(finding)
            _pending_findings += 1
        except queue.Full:
            log.exception("too many findings waiting for the collector; one was dropped")


def flush(timeout: float = 3.0) -> None:
    """Wait up to `timeout` seconds for queued/in-flight findings and route reports to finish."""
    deadline = time.monotonic() + max(0.0, timeout)
    with _idle_cond:
        while _pending_findings > 0 and _thread is not None and _thread.is_alive():
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            _idle_cond.wait(rem)
    remaining = max(0.0, deadline - time.monotonic())
    if remaining > 0:
        wait_for_routes(remaining)


def post(findings: List[dict], url: Optional[str] = None, token: Optional[str] = None,
         timeout: Optional[float] = None) -> dict:
    """POST findings to the collector and return its answer."""
    target = url or _url
    if not target:
        raise ValueError("no collector configured")
    target = _validate_url(target)
    headers = {"Content-Type": "application/json"}
    secret = (token if token is not None else _token).strip()
    if secret:
        headers["Authorization"] = f"Bearer {secret}"
    data = json.dumps(findings, default=str).encode("utf-8")
    req = urllib.request.Request(target, data=data, headers=headers, method="POST")
    with guard():
        with _make_opener().open(req, timeout=_effective_timeout(timeout)) as response:
            return json.loads(response.read(_MAX_RESPONSE_BYTES) or b"{}")


def _ensure_worker() -> "queue.Queue[dict]":
    global _thread, _pid, _queue, _pending_findings
    with _lock:
        pid = os.getpid()
        if _pid != pid:
            # After a fork (e.g. gunicorn workers), replace the queue so no parent items or locks carry over.
            _queue = queue.Queue(maxsize=1000)
            _pending_findings = 0
            _thread = None
            _pid = pid
        if (_thread is None or not _thread.is_alive()) and not sys.is_finalizing():
            q = _queue
            _thread = threading.Thread(target=_work, args=(q,), name="iast-sender", daemon=True)
            _thread.start()
        return _queue


def _work(q: "queue.Queue[dict]") -> None:
    global _pending_findings
    while True:
        batch = [q.get()]
        while len(batch) < _BATCH:
            try:
                batch.append(q.get_nowait())
            except queue.Empty:
                break
        try:
            post(batch)
        except Exception:
            log.exception("could not send %d finding(s) to %s", len(batch), _url)
        finally:
            for _ in batch:
                q.task_done()
            with _idle_cond:
                _pending_findings = max(0, _pending_findings - len(batch))
                if _pending_findings == 0:
                    _idle_cond.notify_all()


def reset() -> None:
    """Clear sender configuration and pending state (primarily for tests)."""
    global _url, _token, _environment, _release, _request_timeout
    global _hits_unsupported, _crypto_unsupported, _pending_findings, _route_threads
    with _idle_cond:
        _url = None
        _token = ""
        _environment = ""
        _release = ""
        _request_timeout = _DEFAULT_TIMEOUT
        _hits_unsupported = False
        _crypto_unsupported = False
        _route_threads = []
        while True:
            try:
                _queue.get_nowait()
                _queue.task_done()
            except queue.Empty:
                break
        _pending_findings = 0
        _idle_cond.notify_all()


def _after_fork_in_child() -> None:
    global _lock, _idle_cond, _pending_findings, _queue, _thread, _pid, _route_threads
    _lock = threading.Lock()
    _idle_cond = threading.Condition(_lock)
    _pending_findings = 0
    _queue = queue.Queue(maxsize=1000)
    _thread = None
    _pid = os.getpid()
    _route_threads = []


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
