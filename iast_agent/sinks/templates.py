"""Jinja2 template sources: Environment.from_string (behind Flask's render_template_string) and Template()."""

from __future__ import annotations

import functools

from .. import importhook
from ..context import guard
from . import analyze_template, guarded


def install() -> None:
    importhook.when_imported("jinja2", _patch)


def _patch(jinja2) -> None:
    environment = jinja2.Environment
    original = environment.from_string
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def from_string(self, source, *args, **kwargs):
        if isinstance(source, str):
            guarded(lambda ctx: analyze_template(ctx, source, "jinja2.Environment.from_string"))
        return original(self, source, *args, **kwargs)

    from_string._iast_wrapped = True
    environment.from_string = from_string

    template_class = jinja2.Template
    original_new = template_class.__new__

    def __new__(cls, source, *args, **kwargs):
        if isinstance(source, str):
            guarded(lambda ctx: analyze_template(ctx, source, "jinja2.Template"))
        with guard():  # Template() goes through from_string, which must not report it again
            return original_new(cls, source, *args, **kwargs)

    template_class.__new__ = staticmethod(__new__)
