"""Starts the agent: patches what is already loaded and hooks the rest when the app imports it."""

from __future__ import annotations

import atexit
import os
import threading
import time
from typing import Optional

from . import log, reporter, sender
from .config import Config

_lock = threading.RLock()
_config: Optional[Config] = None
_started = False


def config() -> Config:
    global _config
    if _config is None:
        _config = Config.from_env()
    return _config


def flush(timeout_ms: Optional[int] = None) -> None:
    """Deterministically drain queued findings, route discovery, and route hits within a strict
    fail-open budget. Used automatically on request end in serverless / flush_on_request mode."""
    cfg = config()
    if not cfg.collector:
        return
    budget_ms = cfg.flush_timeout_ms if timeout_ms is None else max(50, int(timeout_ms))
    deadline = time.monotonic() + (budget_ms / 1000.0)
    try:
        from . import coverage

        rem = deadline - time.monotonic()
        if rem > 0:
            sender.wait_for_routes(rem)
        rem = deadline - time.monotonic()
        if rem > 0:
            sender.flush(timeout=rem)
        rem = deadline - time.monotonic()
        if rem > 0:
            coverage.report(timeout=rem)
    except Exception:
        log.exception("flush failed")


def _on_request_end(ctx) -> None:
    from . import coverage

    coverage.record(ctx)
    cfg = config()
    if cfg.collector and cfg.flush_on_request:
        flush(cfg.flush_timeout_ms)


def start(**overrides) -> Config:
    global _config, _started
    with _lock:
        if _started and _config is not None:
            return _config
        cfg = Config.from_env(**overrides)
        _config = cfg
        if not cfg.enabled:
            return cfg
        _started = True

        from .frameworks import django_hooks, flask_hooks, lambda_hooks, starlette_hooks
        from .sinks import (code, commands, deserialize, files, hashes, ldap, mongo, mysql, network, postgres, regexes,
                            sqlite, templates, xmlparsers)

        installers = [commands.install, sqlite.install, mysql.install, postgres.install, mongo.install, ldap.install,
                      files.install, network.install, code.install, templates.install, deserialize.install,
                      xmlparsers.install, hashes.install,
                      flask_hooks.install, django_hooks.install, starlette_hooks.install, lambda_hooks.install]
        if "regex-injection" not in cfg.disabled:  # the regex hook sits on a hot path: skip it when unused
            installers.append(regexes.install)
        for install in installers:
            try:
                install()
            except Exception:
                log.exception("could not install %s", install.__module__)
        if cfg.collector:
            req_timeout = min(5.0, cfg.flush_timeout_ms / 1000.0) if cfg.flush_on_request else 5.0
            sender.configure(cfg.collector, cfg.token, request_timeout=req_timeout)
            from . import context

            context.on_request_end(_on_request_end)
        if not cfg.launched:
            atexit.register(reporter.summary, cfg.output)
        return cfg


def _after_fork_in_child() -> None:
    global _lock
    _lock = threading.RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
