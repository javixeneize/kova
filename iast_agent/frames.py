"""Tell the app's code apart from the agent's, the standard library's and other libraries', and find
where a call came from."""

from __future__ import annotations

import functools
import inspect
import os
import site
import sys
import sysconfig
from typing import Dict, Iterator, List, Optional, Tuple

AGENT_DIR = os.path.dirname(os.path.realpath(__file__))
AGENT, STDLIB, LIBRARY, APP = "agent", "stdlib", "library", "app"

_VENDOR_DIRS = (f"{os.sep}site-packages{os.sep}", f"{os.sep}dist-packages{os.sep}")
_kinds: Dict[str, str] = {}
_dirs: Optional[Tuple[Tuple[str, ...], Tuple[str, ...]]] = None


def _app_package_markers() -> Tuple[str, ...]:
    raw = os.environ.get("IAST_APP_PACKAGES", "")
    if not raw.strip():
        return ()
    markers = []
    for pkg in raw.split(","):
        clean = pkg.strip().replace(".", os.sep).strip(os.sep)
        if clean:
            markers.append(f"{os.sep}{clean}{os.sep}")
            markers.append(f"{os.sep}{clean}.py")
    return tuple(markers)


def _prefixes(paths) -> Tuple[str, ...]:
    return tuple(os.path.realpath(p).rstrip(os.sep) + os.sep for p in paths if p)


def _known_dirs() -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    """(standard library folders, third-party library folders)."""
    global _dirs
    if _dirs is None:
        paths = sysconfig.get_paths()
        stdlib = [paths.get("stdlib"), paths.get("platstdlib")]
        libraries = [paths.get("purelib"), paths.get("platlib")]
        for getter in (site.getsitepackages, lambda: [site.getusersitepackages()]):
            try:
                libraries.extend(getter())
            except Exception:
                pass
        _dirs = (_prefixes(stdlib), _prefixes(libraries))
    return _dirs


def kind(filename: str) -> str:
    """AGENT, STDLIB, LIBRARY or APP for the file a piece of code comes from."""
    cached = _kinds.get(filename)
    if cached is None:
        if not filename or filename.startswith("<"):
            cached = STDLIB  # frozen modules and generated code
        else:
            path = os.path.realpath(filename)
            stdlib, libraries = _known_dirs()
            app_markers = _app_package_markers()
            if path.startswith(AGENT_DIR + os.sep):
                cached = AGENT
            elif app_markers and any(m in path or path.endswith(m) for m in app_markers):
                cached = APP
            elif path.startswith(libraries) or any(part in path for part in _VENDOR_DIRS):
                cached = LIBRARY
            elif path.startswith(stdlib):
                cached = STDLIB
            else:
                cached = APP
        _kinds[filename] = cached
    return cached


def _frames() -> Iterator:
    frame = sys._getframe(1)
    while frame is not None:
        yield frame
        frame = frame.f_back


def is_code_constant(text: str, max_frames: int = 8) -> bool:
    """True if `text` is the exact literal object in co_consts of the calling code, so no request
    data can be in it. Short 1-char strings are skipped because CPython interns all Latin-1 chars."""
    if not isinstance(text, str) or len(text) <= 1:
        return False
    checked = 0
    for frame in _frames():
        if kind(frame.f_code.co_filename) == AGENT:
            continue
        if any(value is text for value in frame.f_code.co_consts):
            return True
        checked += 1
        if checked >= max_frames:
            break
    return False


def caller_is_app() -> bool:
    """True if the first caller outside the agent and the standard library is the app's own code,
    not a third-party library (a template engine, an HTTP server...)."""
    for frame in _frames():
        found = kind(frame.f_code.co_filename)
        if found in (AGENT, STDLIB):
            continue
        return found == APP
    return False


def direct_caller_is_app() -> bool:
    """True if the code that called into the agent is the app's own. False when it is the standard
    library or a package acting for the app, such as hmac hashing a request body to check a
    webhook signature: the app chose HMAC there, not a weak hash."""
    for frame in _frames():
        found = kind(frame.f_code.co_filename)
        if found == AGENT:
            continue
        return found == APP
    return False


def code_location(func) -> Optional[Tuple[str, int, str]]:
    """Where a view function or class-based view is defined, for findings about a whole response."""
    try:
        while isinstance(func, functools.partial):
            func = func.func
        target = inspect.unwrap(func)
        cls = getattr(target, "view_class", None) or getattr(target, "cls", None)
        if isinstance(cls, type):
            target = cls
        if isinstance(target, type):
            file_path = inspect.getsourcefile(target) or inspect.getfile(target)
            try:
                _, lineno = inspect.getsourcelines(target)
            except Exception:
                lineno = 1
            return file_path, lineno, getattr(target, "__qualname__", target.__name__)
        code = target.__code__
    except Exception:
        return None
    return code.co_filename, code.co_firstlineno, function_name(code)


def function_name(code) -> str:
    """The qualified name (Class.method, outer.<locals>.inner) where Python has it (3.11 and later),
    so that two methods called get are not the same place."""
    return getattr(code, "co_qualname", None) or code.co_name


def display_path(path: str) -> str:
    """The path relative to the current folder when it is inside it, else unchanged."""
    try:
        relative = os.path.relpath(os.path.realpath(path), os.path.realpath(os.getcwd()))
    except (ValueError, OSError):
        return path
    return path if relative == ".." or relative.startswith(".." + os.sep) else relative


def app_location(limit: int = 10) -> Tuple[Tuple[str, int, str], List[str]]:
    """The first frame of the app's own code, and the app frames above the sink."""
    frames = [(f.f_code.co_filename, f.f_lineno, function_name(f.f_code)) for f in _frames()]
    app = [fr for fr in frames if kind(fr[0]) == APP]
    outside_agent = [fr for fr in frames if kind(fr[0]) != AGENT]
    location = (app or outside_agent or frames or [("?", 0, "?")])[0]
    stack = [f"{display_path(path)}:{line} in {name}" for path, line, name in (app or outside_agent)[:limit]]
    return location, stack
