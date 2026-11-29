"""LDAP through ldap3: the filter and base of searches, and the DN that the other operations take.
A request value the app escapes with ldap3's helpers is noted, so that escaped input, which looks
the same as raw input when it has nothing to escape, is not reported.
"""

from __future__ import annotations

import functools

from .. import importhook
from ..context import current, guard
from ..frames import caller_is_app
from . import LDAP_DN_ESCAPED, LDAP_FILTER_ESCAPED, analyze_ldap_dn, analyze_ldap_filter, guarded

_DN_METHODS = ("add", "delete", "modify", "modify_dn", "compare")


def install() -> None:
    importhook.when_imported("ldap3.core.connection", _patch_connection)
    importhook.when_imported("ldap3.utils.conv",
                             lambda module: _patch_escape(module, "escape_filter_chars", LDAP_FILTER_ESCAPED))
    importhook.when_imported("ldap3.utils.dn",
                             lambda module: _patch_escape(module, "escape_rdn", LDAP_DN_ESCAPED))


def _patch_connection(module) -> None:
    cls = getattr(module, "Connection", None)
    if cls is None:
        return
    search = cls.__dict__.get("search")
    if search is not None and not getattr(search, "_iast_wrapped", False):
        cls.search = _search(search)
    for name in _DN_METHODS:
        original = cls.__dict__.get(name)
        if original is not None and not getattr(original, "_iast_wrapped", False):
            setattr(cls, name, _with_dn(original, f"ldap3.Connection.{name}"))


def _search(original):
    @functools.wraps(original)
    def search(self, *args, **kwargs):
        base = args[0] if args else kwargs.get("search_base")
        search_filter = args[1] if len(args) > 1 else kwargs.get("search_filter")
        if isinstance(search_filter, str):
            guarded(lambda ctx: analyze_ldap_filter(ctx, search_filter, "ldap3.Connection.search"))
        if isinstance(base, str):
            guarded(lambda ctx: analyze_ldap_dn(ctx, base, "ldap3.Connection.search"))
        with guard():  # paged searches and the like come back through here
            return original(self, *args, **kwargs)

    search._iast_wrapped = True
    return search


def _with_dn(original, sink: str):
    @functools.wraps(original)
    def wrapper(self, *args, **kwargs):
        dn = args[0] if args else kwargs.get("dn")
        if isinstance(dn, str):
            guarded(lambda ctx: analyze_ldap_dn(ctx, dn, sink))
        with guard():
            return original(self, *args, **kwargs)

    wrapper._iast_wrapped = True
    return wrapper


def _patch_escape(module, name: str, bucket: str) -> None:
    original = getattr(module, name, None)
    if original is None or getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def escape(text, *args, **kwargs):
        escaped = original(text, *args, **kwargs)
        ctx = current()
        # Only record when escaping left the value unchanged (harmless input). If metacharacters
        # were escaped (escaped != text) and raw `text` still reaches a sink, the app forgot to
        # use the escaped return value and it MUST still be detected and blocked.
        if ctx is not None and isinstance(text, str) and escaped == text and caller_is_app():
            ctx.notes.setdefault(bucket, set()).add(text)
        return escaped

    escape._iast_wrapped = True
    setattr(module, name, escape)
