"""os.system, and subprocess.Popen, which also covers run, call, check_output and os.popen.

Popen.__init__ is wrapped instead of replacing the class, so isinstance() and subclasses still work.
"""

from __future__ import annotations

import functools
import os

from .. import importhook, log
from ..context import busy, current, guard
from ..errors import IastBlocked
from . import analyze_argv, analyze_shell


def install() -> None:
    _patch_os(os)
    importhook.when_imported("subprocess", _patch_subprocess)


def _patch_os(module) -> None:
    original = module.system
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def system(command):
        _check(lambda ctx: _shell(ctx, command, "os.system"))
        return original(command)

    system._iast_wrapped = True
    module.system = system


def _patch_subprocess(module) -> None:
    original = module.Popen.__init__
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def __init__(self, args, *rest, **kwargs):
        use_shell = kwargs.get("shell", rest[7] if len(rest) > 7 else False)
        executable = kwargs.get("executable", rest[1] if len(rest) > 1 else None)
        _check(lambda ctx: _popen(ctx, args, use_shell, executable))
        return original(self, args, *rest, **kwargs)

    __init__._iast_wrapped = True
    module.Popen.__init__ = __init__


def _check(analyze) -> None:
    if busy():
        return
    ctx = current()
    if ctx is None:
        return
    try:
        with guard():
            finding = analyze(ctx)
    except Exception:
        log.exception("command analysis failed")
        return
    if finding is not None and finding["blocked"]:
        raise IastBlocked(finding)


def _text(value) -> str:
    if isinstance(value, (str, bytes, os.PathLike)):
        try:
            return os.fsdecode(value)
        except Exception:
            return ""
    return ""


def _shell(ctx, command, sink: str):
    text = _text(command)
    return analyze_shell(ctx, text, sink) if text else None


def _popen(ctx, args, use_shell, executable=None):
    if isinstance(args, (str, bytes, os.PathLike)):
        argv = [_text(args)]
    elif isinstance(args, (list, tuple)):
        argv = [_text(a) for a in args]
    else:
        return None  # another kind of iterable: reading it here would use it up
    if not argv or not argv[0]:
        return None
    if executable is not None:
        exe = _text(executable)
        if exe:
            finding = analyze_argv(ctx, [exe], "subprocess.Popen")
            if finding is not None:
                return finding
    if use_shell:
        return analyze_shell(ctx, argv[0], "subprocess.Popen(shell=True)")
    return analyze_argv(ctx, argv, "subprocess.Popen")
