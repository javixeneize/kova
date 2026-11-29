"""Run a function right after a module is imported, without importing it ourselves."""

from __future__ import annotations

import sys
import threading
from importlib.abc import MetaPathFinder
from typing import Callable, Dict, List

from . import log

_lock = threading.RLock()
_pending: Dict[str, List[Callable]] = {}
_finder = None


def when_imported(name: str, hook: Callable) -> None:
    """Call hook(module) once `name` is imported, or right away if it already is."""
    with _lock:
        module = sys.modules.get(name)
        if module is None:
            _pending.setdefault(name, []).append(hook)
            _install_finder()
            return
    _call(hook, module)


def _call(hook: Callable, module) -> None:
    try:
        hook(module)
    except Exception:
        log.exception("patching %s failed", getattr(module, "__name__", "?"))


def _run_pending(name: str, module) -> None:
    with _lock:
        hooks = _pending.pop(name, [])
    for hook in hooks:
        _call(hook, module)


class _LoaderProxy:
    """Stands in for loaders we cannot patch, such as the class used for frozen modules."""

    def __init__(self, loader, name: str):
        self._loader = loader
        self._name = name

    def create_module(self, spec):
        return self._loader.create_module(spec)

    def exec_module(self, module):
        self._loader.exec_module(module)
        _run_pending(self._name, module)

    def __getattr__(self, attr):
        return getattr(self._loader, attr)


class _PostImportFinder(MetaPathFinder):
    """Finds hooked modules through the other finders and wraps their loader."""

    def __init__(self):
        self._busy = set()

    def find_spec(self, fullname, path=None, target=None):
        if fullname not in _pending or fullname in self._busy:
            return None
        self._busy.add(fullname)
        try:
            spec = None
            for finder in list(sys.meta_path):
                if finder is self or not hasattr(finder, "find_spec"):
                    continue
                spec = finder.find_spec(fullname, path, target)
                if spec is not None:
                    break
        finally:
            self._busy.discard(fullname)
        loader = getattr(spec, "loader", None)
        if loader is None or not hasattr(loader, "exec_module"):
            return spec
        if isinstance(loader, type):
            spec.loader = _LoaderProxy(loader, fullname)
            return spec
        original = loader.exec_module

        def exec_module(module):
            original(module)
            _run_pending(fullname, module)

        try:
            loader.exec_module = exec_module
        except (AttributeError, TypeError):
            spec.loader = _LoaderProxy(loader, fullname)
        return spec


def _install_finder() -> None:
    global _finder
    if _finder is None:
        _finder = _PostImportFinder()
        sys.meta_path.insert(0, _finder)
