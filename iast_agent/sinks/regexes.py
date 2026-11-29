"""Regular expressions: every function of the re module compiles its pattern through re._compile."""

from __future__ import annotations

import functools

from .. import importhook
from . import analyze_regex, guarded


def install() -> None:
    importhook.when_imported("re", _patch)


def _patch(module) -> None:
    original = getattr(module, "_compile", None)
    if original is None or getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def _compile(pattern, *args, **kwargs):
        if isinstance(pattern, str) and len(pattern) >= 3:
            guarded(lambda ctx: analyze_regex(ctx, pattern, "re"))
        return original(pattern, *args, **kwargs)

    _compile._iast_wrapped = True
    module._compile = _compile
