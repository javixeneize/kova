"""Tell the app's code apart from the agent's, the standard library's and other libraries', and find
where a call came from."""

from __future__ import annotations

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
            if path.startswith(AGENT_DIR + os.sep):
                cached = AGENT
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
    """True if `text` is the exact literal object of the calling code, so no request data can be in it."""
    checked = 0
    for frame in _frames():
        if kind(frame.f_code.co_filename) == AGENT:
            continue
        if any(value is text for value in frame.f_code.co_consts):
            return True
        try:
            if any(value is text for value in frame.f_globals.values()):
                return True
        except RuntimeError:  # the globals changed size in another thread
            pass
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
    """Where a view function is defined, for findings about a whole response."""
    try:
        code = inspect.unwrap(func).__code__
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
    except ValueError:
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
