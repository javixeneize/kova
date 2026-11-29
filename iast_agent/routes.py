"""Discover the HTTP routes an app registers (Flask, Django, Starlette/FastAPI) and report them
once per app instance to the collector so the dashboard can map every exposed endpoint."""

from __future__ import annotations

import os
import threading
import weakref
from typing import Dict, List, Set

from . import frames, log, sender
from .agent import config

_lock = threading.Lock()
_reported_weak: "weakref.WeakSet[object]" = weakref.WeakSet()
_reported_ids: Set[int] = set()
_SKIP_METHODS = frozenset({"HEAD", "OPTIONS"})
_MAX_ROUTES = 500


def _is_reported(app_obj) -> bool:
    if not config().collector:
        return True
    with _lock:
        try:
            return app_obj in _reported_weak
        except TypeError:
            return id(app_obj) in _reported_ids


def _mark_reported(app_obj) -> None:
    with _lock:
        try:
            _reported_weak.add(app_obj)
        except TypeError:
            _reported_ids.add(id(app_obj))


def _send(framework: str, routes: List[dict]) -> None:
    if not routes:
        return
    cfg = config()
    if not cfg.collector:
        return
    from .sinks import _script_name

    service = cfg.service or _script_name()
    sender.send_routes(service, framework, routes[:_MAX_ROUTES])


def _entry(method: str, path: str, func=None, handler: str = "") -> dict:
    loc = frames.code_location(func) if func is not None else None
    file_path = frames.display_path(loc[0]) if loc else ""
    line = loc[1] if loc else 0
    fn = loc[2] if loc else handler
    return {
        "method": (method or "ANY").upper(),
        "path": path or "/",
        "handler": handler or fn or "",
        "file": file_path,
        "line": line,
    }


def report_flask(app) -> None:
    if _is_reported(app):
        return
    try:
        items: List[dict] = []
        for rule in app.url_map.iter_rules():
            if rule.endpoint == "static":
                continue
            view = app.view_functions.get(rule.endpoint)
            methods = sorted(m for m in (rule.methods or ()) if m not in _SKIP_METHODS) or ["GET"]
            for method in methods:
                items.append(_entry(method, rule.rule, view, rule.endpoint))
        _mark_reported(app)
        _send("flask", items)
    except Exception:
        log.exception("could not collect Flask routes")


def report_django(resolver) -> None:
    if _is_reported(resolver):
        return
    try:
        items: List[dict] = []
        visited: Set[int] = set()

        def walk(patterns, prefix: str = "") -> None:
            for pattern in patterns:
                if len(items) >= _MAX_ROUTES:
                    return
                pid = id(pattern)
                if pid in visited:
                    continue
                visited.add(pid)
                part = str(getattr(pattern, "pattern", ""))
                # Match Django resolver_match.route: strip nested inner '^' from re_path includes.
                if prefix and part.startswith("^"):
                    part = part[1:]
                combined = prefix + part
                full = "/" + combined.lstrip("/")
                nested = getattr(pattern, "url_patterns", None)
                if nested is not None:
                    walk(nested, combined)
                else:
                    cb = getattr(pattern, "callback", None)
                    name = getattr(pattern, "name", "") or ""
                    items.append(_entry("ANY", full, cb, name))

        walk(getattr(resolver, "url_patterns", ()))
        _mark_reported(resolver)
        _send("django", items)
    except Exception:
        log.exception("could not collect Django routes")


def report_starlette(app) -> None:
    if _is_reported(app):
        return
    try:
        items: List[dict] = []

        def walk(routes, prefix: str = "") -> None:
            for route in routes:
                if len(items) >= _MAX_ROUTES:
                    return
                path = getattr(route, "path", "") or ""
                full = (prefix.rstrip("/") + "/" + path.lstrip("/")) if prefix else (path or "/")
                sub_routes = getattr(route, "routes", None)
                if sub_routes is None:
                    sub_routes = getattr(getattr(route, "app", None), "routes", None)
                if sub_routes is not None:
                    walk(sub_routes, full)
                    continue
                methods = getattr(route, "methods", None)
                if methods is None:
                    continue  # WebSocketRoute or similar non-HTTP route
                endpoint = getattr(route, "endpoint", None)
                name = getattr(route, "name", "") or ""
                active = sorted(m for m in methods if m not in _SKIP_METHODS) or ["GET"]
                for method in active:
                    items.append(_entry(method, full, endpoint, name))

        walk(getattr(app, "routes", ()))
        _mark_reported(app)
        _send("starlette", items)
    except Exception:
        log.exception("could not collect Starlette routes")


def _after_fork_in_child() -> None:
    global _lock
    _lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
