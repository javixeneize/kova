"""pickle.loads: unpickling request data runs whatever the data asks for."""

from __future__ import annotations

import functools

from .. import importhook
from . import analyze_pickle, guarded


def install() -> None:
    importhook.when_imported("pickle", _patch)


def _patch(pickle) -> None:
    original = pickle.loads
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def loads(data, *args, **kwargs):
        if isinstance(data, (bytes, bytearray, memoryview)):
            guarded(lambda ctx: analyze_pickle(ctx, bytes(data), "pickle.loads"))
        return original(data, *args, **kwargs)

    loads._iast_wrapped = True
    pickle.loads = loads
