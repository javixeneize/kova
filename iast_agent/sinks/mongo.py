"""MongoDB through pymongo, sync and async: the filters, updates and pipelines that Collection
methods get. Motor runs pymongo in worker threads, where the request is not known, so it is not
covered; pymongo's own async API is.
"""

from __future__ import annotations

import functools
import inspect

from .. import importhook
from ..context import guard
from . import analyze_mongo, guarded

_METHODS = ("find", "find_one", "find_one_and_delete", "find_one_and_replace", "find_one_and_update",
            "find_raw_batches", "count_documents", "distinct", "update_one", "update_many", "replace_one",
            "delete_one", "delete_many", "aggregate", "aggregate_raw_batches", "watch")


def install() -> None:
    importhook.when_imported("pymongo.synchronous.collection",
                             lambda module: _patch(getattr(module, "Collection", None), "pymongo.Collection"))
    importhook.when_imported("pymongo.asynchronous.collection",
                             lambda module: _patch(getattr(module, "AsyncCollection", None), "pymongo.AsyncCollection"))
    importhook.when_imported("pymongo.collection",  # pymongo before 4.9
                             lambda module: _patch(getattr(module, "Collection", None), "pymongo.Collection"))


def _patch(cls, prefix: str) -> None:
    if cls is None:
        return
    for name in _METHODS:
        original = cls.__dict__.get(name)
        if callable(original) and not getattr(original, "_iast_wrapped", False):
            setattr(cls, name, _checked(original, f"{prefix}.{name}"))


def _documents(args: tuple, kwargs: dict) -> list:
    return [value for value in (*args, *kwargs.values()) if isinstance(value, (dict, list, tuple))]


def _checked(original, sink: str):
    # Inside, find_one calls find and the async methods call each other: one check is enough.
    if inspect.iscoroutinefunction(original):
        @functools.wraps(original)
        async def wrapper(self, *args, **kwargs):
            documents = _documents(args, kwargs)
            if documents:
                guarded(lambda ctx: analyze_mongo(ctx, documents, sink))
            with guard():
                return await original(self, *args, **kwargs)
    else:
        @functools.wraps(original)
        def wrapper(self, *args, **kwargs):
            documents = _documents(args, kwargs)
            if documents:
                guarded(lambda ctx: analyze_mongo(ctx, documents, sink))
            with guard():
                return original(self, *args, **kwargs)

    wrapper._iast_wrapped = True
    return wrapper
