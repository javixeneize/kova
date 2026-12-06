"""Starts the agent: patches what is already loaded and hooks the rest when the app imports it."""

from __future__ import annotations

import atexit
import os
import threading
import time
from typing import Optional

from . import cbom, log, policy, reporter, sender
from .config import Config

_lock = threading.RLock()
_base_config: Optional[Config] = None
_config: Optional[Config] = None
_started = False


def config() -> Config:
    global _config, _base_config
    if _config is None:
        _base_config = Config.from_env()
        _config = _base_config
    return _config


def apply_policy(policy_data: Optional[dict]) -> Config:
    """Overlay a live policy onto the baseline startup configuration atomically."""
    global _config, _base_config
    with _lock:
        base = _base_config if _base_config is not None else config()
        _base_config = base
        _config = base.with_policy(policy_data)
        return _config


def sync_policy(timeout: float = 3.0) -> bool:
    """Synchronously poll the collector's live policy endpoint once."""
    return policy.sync_once(timeout=timeout)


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
        rem = deadline - time.monotonic()
        if rem > 0 and cfg.cbom_enabled:
            cbom.report(timeout=rem)
    except Exception:
        log.exception("flush failed")


def _on_request_end(ctx) -> None:
    from . import coverage

    coverage.record(ctx)
    cfg = config()
    if cfg.collector and cfg.flush_on_request:
        flush(cfg.flush_timeout_ms)


def start(**overrides) -> Config:
    global _config, _base_config, _started
    with _lock:
        if _started and _config is not None:
            return _config
        cfg = Config.from_env(**overrides)
        _base_config = cfg
        _config = cfg
        if not cfg.enabled:
            return cfg
        _started = True

        from .frameworks import django_hooks, flask_hooks, lambda_hooks, starlette_hooks
        from .sinks import (code, commands, deserialize, files, hashes, ldap, mongo, mysql, network, postgres, regexes,
                            sqlite, templates, xmlparsers, _script_name)

        installers = [commands.install, sqlite.install, mysql.install, postgres.install, mongo.install, ldap.install,
                      files.install, network.install, code.install, templates.install, deserialize.install,
                      xmlparsers.install, hashes.install,
                      flask_hooks.install, django_hooks.install, starlette_hooks.install, lambda_hooks.install]
        if "regex-injection" not in cfg.disabled:  # the regex hook sits on a hot path: skip it when unused
            installers.append(regexes.install)
        if cfg.cbom_enabled:
            installers.append(cbom.install)
        for install in installers:
            try:
                install()
            except Exception:
                log.exception("could not install %s", install.__module__)
        service_name = cfg.service or _script_name()
        if cfg.cbom_enabled:
            cbom.configure(
                service=service_name,
                environment=cfg.environment,
                release=cfg.release,
                output=cfg.cbom_output,
                collector=cfg.collector,
                flush_on_request=cfg.flush_on_request,
            )
        if cfg.collector:
            req_timeout = min(5.0, cfg.flush_timeout_ms / 1000.0) if cfg.flush_on_request else 5.0
            sender.configure(
                cfg.collector,
                cfg.token,
                request_timeout=req_timeout,
                environment=cfg.environment,
                release=cfg.release,
            )
            policy.configure(
                cfg.collector,
                cfg.token,
                service_name,
                cfg.policy_poll_seconds,
                apply_policy,
            )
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
