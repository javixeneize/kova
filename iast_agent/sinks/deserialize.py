"""pickle.loads / pickle.load and unsafe yaml.load: deserializing request data can run arbitrary code."""

from __future__ import annotations

import functools

from .. import importhook
from . import _PICKLE, analyze_pickle, emit, guarded

_SAFE_YAML_LOADERS = frozenset({"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"})
_MAX_PICKLE_READ = 256 * 1024


def install() -> None:
    importhook.when_imported("pickle", _patch_pickle)
    importhook.when_imported("yaml", _patch_yaml)


def _read_stream(handle) -> bytes:
    getvalue = getattr(handle, "getvalue", None)
    if callable(getvalue):
        try:
            raw = getvalue()
            return bytes(raw[:_MAX_PICKLE_READ]) if isinstance(raw, (bytes, bytearray, memoryview)) else b""
        except Exception:
            return b""
    seekable = getattr(handle, "seekable", None)
    if callable(seekable) and callable(getattr(handle, "read", None)):
        try:
            if not seekable():
                return b""
            pos = handle.tell()
            raw = handle.read(_MAX_PICKLE_READ)
            handle.seek(pos)
            return bytes(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else b""
        except Exception:
            return b""
    return b""


def _patch_pickle(pickle) -> None:
    original = pickle.loads
    if not getattr(original, "_iast_wrapped", False):
        @functools.wraps(original)
        def loads(data, *args, **kwargs):
            if isinstance(data, (bytes, bytearray, memoryview)):
                guarded(lambda ctx: analyze_pickle(ctx, bytes(data), "pickle.loads"))
            return original(data, *args, **kwargs)

        loads._iast_wrapped = True
        pickle.loads = loads

    orig_load = getattr(pickle, "load", None)
    if orig_load is not None and not getattr(orig_load, "_iast_wrapped", False):
        @functools.wraps(orig_load)
        def load(file, *args, **kwargs):
            raw = _read_stream(file)
            if raw:
                guarded(lambda ctx: analyze_pickle(ctx, raw, "pickle.load"))
            return orig_load(file, *args, **kwargs)

        load._iast_wrapped = True
        pickle.load = load


def _analyze_yaml(ctx, text: str, sink: str):
    if not text:
        return None
    has_tag = "!!python/" in text or "tag:yaml.org,2002:python/" in text
    for s in ctx.sources:
        if s.value and len(s.value) >= 3 and s.value in text:
            verdict = "gadget" if (has_tag and ("!!python/" in s.value or "tag:yaml.org,2002:python/" in s.value)) else "data"
            return emit(ctx, _PICKLE[verdict], sink, text[:300], s)
    return None


def _patch_yaml(yaml) -> None:
    for name in ("load", "unsafe_load", "full_load"):
        original = getattr(yaml, name, None)
        if original is None or getattr(original, "_iast_wrapped", False):
            continue

        @functools.wraps(original)
        def wrapper(stream, *args, _orig=original, _name=name, **kwargs):
            loader = kwargs.get("Loader", args[0] if args else None)
            loader_name = getattr(loader, "__name__", "") if loader is not None else ""
            if _name == "unsafe_load" or (loader_name not in _SAFE_YAML_LOADERS):
                if isinstance(stream, str):
                    text = stream[:_MAX_PICKLE_READ]
                elif isinstance(stream, (bytes, bytearray, memoryview)):
                    text = bytes(stream[:_MAX_PICKLE_READ]).decode("utf-8", errors="replace")
                else:
                    text = _read_stream(stream).decode("utf-8", errors="replace")
                if text:
                    guarded(lambda ctx: _analyze_yaml(ctx, text, f"yaml.{_name}"))
            return _orig(stream, *args, **kwargs)

        wrapper._iast_wrapped = True
        setattr(yaml, name, wrapper)
