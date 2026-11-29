"""Starts the agent: patches what is already loaded and hooks the rest when the app imports it."""

from __future__ import annotations

import atexit
import os
import threading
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

        from .frameworks import django_hooks, flask_hooks, starlette_hooks
        from .sinks import (code, commands, deserialize, files, hashes, ldap, mongo, mysql, network, postgres, regexes,
                            sqlite, templates, xmlparsers)

        installers = [commands.install, sqlite.install, mysql.install, postgres.install, mongo.install, ldap.install,
                      files.install, network.install, code.install, templates.install, deserialize.install,
                      xmlparsers.install, hashes.install,
                      flask_hooks.install, django_hooks.install, starlette_hooks.install]
        if "regex-injection" not in cfg.disabled:  # the regex hook sits on a hot path: skip it when unused
            installers.append(regexes.install)
        for install in installers:
            try:
                install()
            except Exception:
                log.exception("could not install %s", install.__module__)
        if cfg.collector:
            sender.configure(cfg.collector, cfg.token)
            from . import context, coverage

            context.on_request_end(coverage.record)
        if not cfg.launched:
            atexit.register(reporter.summary, cfg.output)
        return cfg


def _after_fork_in_child() -> None:
    global _lock
    _lock = threading.RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)
