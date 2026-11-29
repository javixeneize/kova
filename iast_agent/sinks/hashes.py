"""hashlib.md5 and hashlib.sha1, also through hashlib.new, over request data (typically a password).

Calls with usedforsecurity=False are skipped: the caller says the hash is not for security. So are
calls that the standard library or a package makes for the app, such as hmac building an HMAC-SHA1:
only the app's own hashing counts. Outside a request, hashing runs without any copy or check.
"""

from __future__ import annotations

import functools

from .. import importhook
from ..context import busy, current
from ..frames import direct_caller_is_app
from . import analyze_hash, guarded

_WEAK = {"md5": "MD5", "sha1": "SHA-1"}
_MAX_BUFFER = 4096


class _HashProxy:
    """Wraps a weak hash object so incremental `.update(data)` calls are inspected too."""

    __slots__ = ("_inner", "_label", "_sink", "_buf")

    def __init__(self, inner, label: str, sink: str, initial: bytes = b""):
        self._inner = inner
        self._label = label
        self._sink = sink
        self._buf = bytearray(initial[:_MAX_BUFFER])

    def update(self, data) -> None:
        if current() is not None and not busy() and isinstance(data, (bytes, bytearray, memoryview)) \
                and len(data):
            chunk = data if isinstance(data, (bytes, bytearray)) else bytes(data)
            room = _MAX_BUFFER - len(self._buf)
            if room > 0:
                self._buf.extend(chunk[:room])
            # Check the combined buffer (catches split values) and this chunk.
            check_data = bytes(self._buf) if len(self._buf) >= len(chunk) else chunk
            guarded(lambda ctx: analyze_hash(ctx, check_data, self._label, self._sink)
                    if direct_caller_is_app() else None)
        return self._inner.update(data)

    def copy(self):
        return _HashProxy(self._inner.copy(), self._label, self._sink, bytes(self._buf))

    def __getattr__(self, name: str):
        return getattr(self._inner, name)


def install() -> None:
    importhook.when_imported("hashlib", _patch)


def _patch(hashlib) -> None:
    for name, label in _WEAK.items():
        original = getattr(hashlib, name, None)
        if original is not None and not getattr(original, "_iast_wrapped", False):
            setattr(hashlib, name, _wrap(original, label, f"hashlib.{name}"))

    original_new = hashlib.new
    if getattr(original_new, "_iast_wrapped", False):
        return

    @functools.wraps(original_new)
    def new(name, *args, **kwargs):
        label = _WEAK.get(str(name).lower().replace("-", "").replace("_", ""))
        initial = _check(label, f"hashlib.new('{name}')", args, kwargs) if label else None
        digest = original_new(name, *args, **kwargs)
        if label and current() is not None and not busy() and kwargs.get("usedforsecurity", True) is not False:
            return _HashProxy(digest, label, f"hashlib.new('{name}')", initial or b"")
        return digest

    new._iast_wrapped = True
    hashlib.new = new


def _wrap(original, label: str, sink: str):
    @functools.wraps(original)
    def constructor(*args, **kwargs):
        initial = _check(label, sink, args, kwargs)
        digest = original(*args, **kwargs)
        if current() is not None and not busy() and kwargs.get("usedforsecurity", True) is not False:
            return _HashProxy(digest, label, sink, initial or b"")
        return digest

    constructor._iast_wrapped = True
    return constructor


def _check(label: str, sink: str, args: tuple, kwargs: dict) -> bytes:
    """Checks the data a constructor got; returns its start, to seed the proxy's buffer."""
    if kwargs.get("usedforsecurity", True) is False or current() is None or busy():
        return b""
    data = args[0] if args else kwargs.get("data", kwargs.get("string"))
    if isinstance(data, (bytes, bytearray, memoryview)) and len(data):
        raw = data if isinstance(data, (bytes, bytearray)) else bytes(data)
        guarded(lambda ctx: analyze_hash(ctx, raw, label, sink) if direct_caller_is_app() else None)
        return bytes(raw[:_MAX_BUFFER])
    return b""
