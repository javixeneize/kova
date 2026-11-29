"""sqlite3: connections and cursors become subclasses that check the SQL before running it."""

from __future__ import annotations

import functools

from .. import importhook, log
from ..context import guard
from ..detection.sql import SQLITE
from .dbapi import check, subclass


def install() -> None:
    importhook.when_imported("sqlite3", _patch)


def _patch(module) -> None:
    if getattr(module, "_iast_patched", False):
        return
    from sqlite3 import dbapi2

    original = module.connect

    @functools.wraps(original)
    def connect(*args, **kwargs):
        try:
            if len(args) > 5:  # factory passed by position
                args = (*args[:5], subclass(args[5], _ConnectionChecks, module.Connection), *args[6:])
            else:
                kwargs["factory"] = subclass(kwargs.get("factory"), _ConnectionChecks, module.Connection)
        except Exception:
            log.exception("could not instrument sqlite3.connect")
        return original(*args, **kwargs)

    module.connect = dbapi2.connect = connect
    module._iast_patched = True


def _check(statement, sink: str) -> None:
    check(statement, sink, SQLITE)


class _CursorChecks:
    def execute(self, sql, *args, **kwargs):
        _check(sql, "sqlite3.Cursor.execute")
        return super().execute(sql, *args, **kwargs)

    def executemany(self, sql, *args, **kwargs):
        _check(sql, "sqlite3.Cursor.executemany")
        return super().executemany(sql, *args, **kwargs)

    def executescript(self, sql, *args, **kwargs):
        _check(sql, "sqlite3.Cursor.executescript")
        return super().executescript(sql, *args, **kwargs)


class _ConnectionChecks:
    def cursor(self, factory=None):
        import sqlite3

        return super().cursor(subclass(factory, _CursorChecks, sqlite3.Cursor))

    # The cursor sqlite3 creates inside these calls must not check the same SQL again.
    def execute(self, sql, *args, **kwargs):
        _check(sql, "sqlite3.Connection.execute")
        with guard():
            return super().execute(sql, *args, **kwargs)

    def executemany(self, sql, *args, **kwargs):
        _check(sql, "sqlite3.Connection.executemany")
        with guard():
            return super().executemany(sql, *args, **kwargs)

    def executescript(self, sql, *args, **kwargs):
        _check(sql, "sqlite3.Connection.executescript")
        with guard():
            return super().executescript(sql, *args, **kwargs)
