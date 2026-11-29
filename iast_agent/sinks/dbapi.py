"""What the database drivers share: the SQL check for the current request, the SQL text of a
query object, and subclasses of driver classes written in C, which cannot be patched in place."""

from __future__ import annotations

import functools
import inspect
from typing import Dict, Iterable, List, Optional

from .. import log
from ..context import busy, current, guard
from ..detection import sql
from ..errors import IastBlocked
from . import analyze_sql

_subclasses: Dict[tuple, type] = {}
_QUERY_NAMES = ("query", "sql", "statement", "operation", "command")
_PARAM_NAMES = ("params", "vars", "args")
_BOUND = "bound statements"
_KEEP = 256


def check(query, sink: str, dialect: str = sql.SQLITE) -> None:
    """Check `query` for the current request. Raises IastBlocked when it must not run."""
    if busy():
        return
    ctx = current()
    if ctx is None:
        return
    try:
        with guard():
            text = statement_text(query)
            # A statement the driver bound for the app (mogrify) is checked as the app wrote it:
            # the values in it were escaped by the driver.
            text = ctx.notes.get(_BOUND, {}).get(text, text)
            finding = analyze_sql(ctx, text, sink, dialect) if text else None
    except Exception:
        log.exception("SQL analysis failed")
        return
    if finding is not None and finding["blocked"]:
        raise IastBlocked(finding)


def remember(template, bound) -> None:
    """Note that the driver turned `template` into `bound` by escaping the parameters into it."""
    if busy():
        return
    ctx = current()
    if ctx is None:
        return
    try:
        with guard():
            template, bound = statement_text(template), statement_text(bound)
            notes = ctx.notes.setdefault(_BOUND, {})
            if template and bound and len(notes) < _KEEP:
                notes[bound] = template
    except Exception:
        log.exception("could not note a bound statement")


def patch_cursors(module, prefix: str, dialect: str, names: Iterable[str] = ("execute", "executemany", "mogrify")) -> None:
    """Wraps the SQL methods of every cursor class `module` defines, for drivers written in Python."""
    for cls in list(vars(module).values()):
        if isinstance(cls, type) and cls.__module__ == module.__name__ and "Cursor" in cls.__name__:
            patch_methods(cls, names, prefix, dialect)


def patch_methods(cls: type, names: Iterable[str], prefix: str, dialect: str) -> None:
    """Wraps the methods in `names` that `cls` defines itself. Inherited ones are wrapped on the
    class that defines them; a method that calls the one it overrides is checked once."""
    for name in names:
        original = cls.__dict__.get(name)
        if not callable(original) or getattr(original, "_iast_wrapped", False):
            continue
        if name == "mogrify":
            setattr(cls, name, noted_mogrify(original))
        else:
            setattr(cls, name, checked(original, f"{prefix}.{cls.__name__}.{name}", dialect))


def checked(original, sink: str, dialect: str):
    """`original`, a method that takes the SQL first, with the check before it. What runs inside is
    not checked again: drivers bind the parameters into that same statement, or batch the rows into
    one, and send it through their own execute."""
    if inspect.isasyncgenfunction(original):
        @functools.wraps(original)
        async def wrapper(self, *args, **kwargs):
            check(query_arg(args, kwargs), sink, dialect)
            with guard():
                gen = original(self, *args, **kwargs)
            try:
                while True:
                    with guard():
                        item = await gen.__anext__()
                    yield item
            except StopAsyncIteration:
                return
            finally:
                with guard():
                    await gen.aclose()
    elif inspect.isgeneratorfunction(original):
        @functools.wraps(original)
        def wrapper(self, *args, **kwargs):
            check(query_arg(args, kwargs), sink, dialect)
            with guard():
                gen = original(self, *args, **kwargs)
            try:
                while True:
                    with guard():
                        item = next(gen)
                    yield item
            except StopIteration:
                return
            finally:
                with guard():
                    gen.close()
    elif inspect.iscoroutinefunction(original):
        @functools.wraps(original)
        async def wrapper(self, *args, **kwargs):
            check(query_arg(args, kwargs), sink, dialect)
            with guard():
                return await original(self, *args, **kwargs)
    else:
        @functools.wraps(original)
        def wrapper(self, *args, **kwargs):
            check(query_arg(args, kwargs), sink, dialect)
            with guard():
                return original(self, *args, **kwargs)

    wrapper._iast_wrapped = True
    return wrapper


def noted_mogrify(original):
    """mogrify, noting what it returns: the app may run it next."""
    @functools.wraps(original)
    def wrapper(self, *args, **kwargs):
        bound = original(self, *args, **kwargs)
        if has_params(args, kwargs):
            remember(query_arg(args, kwargs), bound)
        return bound

    wrapper._iast_wrapped = True
    return wrapper


def query_arg(args: tuple, kwargs: dict):
    """The SQL argument of a cursor method, given by position or by name."""
    if args:
        return args[0]
    for name in _QUERY_NAMES:
        if name in kwargs:
            return kwargs[name]
    return None


def has_params(args: tuple, kwargs: dict) -> bool:
    if len(args) > 1:
        return args[1] is not None
    return any(kwargs.get(name) is not None for name in _PARAM_NAMES)


def statement_text(query) -> str:
    """The SQL of a query given as str, bytes, or a psycopg sql object. In sql objects only the
    SQL parts count: the driver quotes Literal and Identifier parts, so they become placeholders."""
    if isinstance(query, str):
        return query
    if isinstance(query, (bytes, bytearray, memoryview)):
        raw = bytes(query)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return raw.decode("latin-1")
    parts = _sql_parts(query, 0)
    return "".join(parts) if parts else ""


def _sql_parts(obj, depth: int) -> Optional[List[str]]:
    module = getattr(type(obj), "__module__", "") or ""
    if module not in ("psycopg.sql", "psycopg2.sql") or depth > 32:
        return None
    name = type(obj).__name__
    if name == "SQL":
        text = getattr(obj, "string", None)       # psycopg2
        if text is None:
            text = getattr(obj, "_obj", None)     # psycopg 3
        return [text] if isinstance(text, str) else None
    if name == "Composed":
        seq = getattr(obj, "seq", None)           # psycopg2
        if seq is None:
            seq = getattr(obj, "_obj", None)      # psycopg 3
        if not isinstance(seq, (list, tuple)):
            return None
        parts: List[str] = []
        for part in seq:
            parts.extend(_sql_parts(part, depth + 1) or ["%s"])
        return parts
    return ["%s"]  # Identifier, Literal, Placeholder


def subclass(factory, checks: type, default: type):
    """`factory` (or `default`) with the checks mixed in, or the factory unchanged if it is not a
    subclass of `default`, as a function returning a connection would not be."""
    base = default if factory is None else factory
    if not isinstance(base, type) or not issubclass(base, default) or issubclass(base, checks):
        return base
    key = (checks, base)
    cls = _subclasses.get(key)
    if cls is None:
        cls = type(f"Iast{base.__name__}", (checks, base), {"__module__": checks.__module__})
        _subclasses[key] = cls
    return cls
