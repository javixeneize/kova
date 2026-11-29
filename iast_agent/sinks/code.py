"""eval and exec, seen through Python's audit hooks.

Running a string compiles it first, and that raises the "compile" audit event with the source and
the name <string>. The hook leaves eval and exec untouched: replacing them put a frame between the
code and its caller, which broke code that looks at its caller, as .pth files do with
sys._getframe(1). Raising from the hook stops the compilation, which is how block mode stops it.
"""

from __future__ import annotations

import sys

from ..context import busy, current
from ..errors import IastBlocked
from . import analyze_code, guarded

_installed = False


def install() -> None:
    global _installed
    if not _installed and hasattr(sys, "addaudithook"):
        sys.addaudithook(_audit)
        _installed = True


def _audit(event: str, args: tuple) -> None:
    # Called for every audited event in the process: leave at once unless it is code to compile.
    if event != "compile":
        return
    try:
        if busy() or current() is None or len(args) < 2 or args[1] != "<string>":
            return  # imports, templates and the like compile under their own names
        source = args[0]
        if isinstance(source, (bytes, bytearray)):
            source = bytes(source).decode("utf-8", errors="replace")
        if not isinstance(source, str):
            return
    except Exception:  # whatever happens here, the app's code must still run
        return
    try:
        guarded(lambda ctx: analyze_code(ctx, source, "eval/exec"))
    except IastBlocked:
        raise
    except Exception:
        return
