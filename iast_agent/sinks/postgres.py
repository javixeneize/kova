"""PostgreSQL drivers.

psycopg 3 and asyncpg are plain Python, so their methods are wrapped in place, sync and async.
psycopg2 is written in C and its classes cannot be changed: as with sqlite3, its connections and
cursors become subclasses that check the SQL, through connection_factory and cursor_factory.
"""

from __future__ import annotations

import functools

from .. import importhook, log
from ..context import guard
from ..detection.sql import POSTGRES
from .dbapi import check, has_params, patch_methods, query_arg, remember, subclass

_PSYCOPG = ("execute", "executemany", "stream", "copy")
# Pools and SQLAlchemy reach the server through these too.
_ASYNCPG = ("execute", "executemany", "fetch", "fetchrow", "fetchval", "fetchmany", "prepare", "cursor",
            "copy_from_query")


def install() -> None:
    importhook.when_imported("psycopg", _patch_psycopg)
    importhook.when_imported("psycopg2", _patch_psycopg2)
    importhook.when_imported("psycopg2.extras", _patch_psycopg2_extras)
    importhook.when_imported("asyncpg.connection", _patch_asyncpg)


# psycopg 3 ----------------------------------------------------------------------------------

def _patch_psycopg(psycopg) -> None:
    # ClientCursor and RawCursor inherit from Cursor; the server-side cursors have their own execute.
    for name in ("Cursor", "ServerCursor", "AsyncCursor", "AsyncServerCursor"):
        cls = getattr(psycopg, name, None)
        if cls is not None:
            patch_methods(cls, _PSYCOPG, "psycopg", POSTGRES)
    for base in getattr(getattr(psycopg, "ClientCursor", None), "__mro__", ()):
        if "mogrify" in base.__dict__:
            patch_methods(base, ("mogrify",), "psycopg", POSTGRES)
            break


# asyncpg ------------------------------------------------------------------------------------

def _patch_asyncpg(module) -> None:
    cls = getattr(module, "Connection", None)
    if cls is not None:
        patch_methods(cls, _ASYNCPG, "asyncpg", POSTGRES)


# psycopg2 -----------------------------------------------------------------------------------

def _patch_psycopg2(psycopg2) -> None:
    if getattr(psycopg2, "_iast_patched", False):
        return
    from psycopg2 import extensions

    original = psycopg2.connect

    @functools.wraps(original)
    def connect(*args, **kwargs):
        try:
            if len(args) > 1:  # connection_factory passed by position
                args = (args[0], subclass(args[1], _Pg2Connection, extensions.connection), *args[2:])
            else:
                kwargs["connection_factory"] = subclass(kwargs.get("connection_factory"), _Pg2Connection,
                                                        extensions.connection)
        except Exception:
            log.exception("could not instrument psycopg2.connect")
        return original(*args, **kwargs)

    psycopg2.connect = connect
    psycopg2._iast_patched = True


class _Pg2Connection:
    def cursor(self, *args, **kwargs):
        try:
            from psycopg2 import extensions

            if len(args) > 1:  # cursor(name, cursor_factory, ...)
                factory = args[1] or self.cursor_factory
                args = (args[0], subclass(factory, _Pg2Cursor, extensions.cursor), *args[2:])
            else:
                factory = kwargs.get("cursor_factory") or self.cursor_factory
                kwargs["cursor_factory"] = subclass(factory, _Pg2Cursor, extensions.cursor)
        except Exception:
            log.exception("could not instrument a psycopg2 cursor")
        return super().cursor(*args, **kwargs)


class _Pg2Cursor:
    def execute(self, *args, **kwargs):
        check(query_arg(args, kwargs), "psycopg2.cursor.execute", POSTGRES)
        return super().execute(*args, **kwargs)

    def executemany(self, *args, **kwargs):
        check(query_arg(args, kwargs), "psycopg2.cursor.executemany", POSTGRES)
        return super().executemany(*args, **kwargs)

    def copy_expert(self, *args, **kwargs):
        check(query_arg(args, kwargs), "psycopg2.cursor.copy_expert", POSTGRES)
        return super().copy_expert(*args, **kwargs)

    def mogrify(self, *args, **kwargs):
        bound = super().mogrify(*args, **kwargs)
        if has_params(args, kwargs):
            remember(query_arg(args, kwargs), bound)
        return bound


def _patch_psycopg2_extras(extras) -> None:
    for name in ("execute_values", "execute_batch"):
        original = getattr(extras, name, None)
        if original is not None and not getattr(original, "_iast_wrapped", False):
            setattr(extras, name, _bulk(original, f"psycopg2.extras.{name}"))


def _bulk(original, sink: str):
    @functools.wraps(original)
    def wrapper(*args, **kwargs):
        check(args[1] if len(args) > 1 else kwargs.get("sql"), sink, POSTGRES)
        with guard():  # it binds each page of rows into the SQL and runs that through cursor.execute
            return original(*args, **kwargs)

    wrapper._iast_wrapped = True
    return wrapper
