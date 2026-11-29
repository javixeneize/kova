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


_SHELL_NAMES = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "cmd", "cmd.exe", "powershell", "pwsh"})
_SHELL_FLAGS = frozenset({"-c", "/c", "-command"})


def install() -> None:
    _patch_os(os)
    importhook.when_imported("subprocess", _patch_subprocess)
    importhook.when_imported("asyncio.subprocess", _patch_asyncio_subprocess)


def _patch_asyncio_subprocess(module) -> None:
    orig_shell = getattr(module, "create_subprocess_shell", None)
    if orig_shell is not None and not getattr(orig_shell, "_iast_wrapped", False):
        @functools.wraps(orig_shell)
        async def create_subprocess_shell(cmd, *args, **kwargs):
            _check(lambda ctx: _shell(ctx, cmd, "asyncio.create_subprocess_shell"))
            return await orig_shell(cmd, *args, **kwargs)

        create_subprocess_shell._iast_wrapped = True
        module.create_subprocess_shell = create_subprocess_shell

    orig_exec = getattr(module, "create_subprocess_exec", None)
    if orig_exec is not None and not getattr(orig_exec, "_iast_wrapped", False):
        @functools.wraps(orig_exec)
        async def create_subprocess_exec(program, *args, **kwargs):
            argv = [_text(program), *(_text(a) for a in args)]
            _check(lambda ctx: _check_argv_or_subshell(ctx, argv, "asyncio.create_subprocess_exec"))
            return await orig_exec(program, *args, **kwargs)

        create_subprocess_exec._iast_wrapped = True
        module.create_subprocess_exec = create_subprocess_exec

    # Also update re-exports on top-level asyncio if already imported.
    import sys

    asyncio_mod = sys.modules.get("asyncio")
    if asyncio_mod is not None:
        if hasattr(module, "create_subprocess_shell"):
            asyncio_mod.create_subprocess_shell = module.create_subprocess_shell
        if hasattr(module, "create_subprocess_exec"):
            asyncio_mod.create_subprocess_exec = module.create_subprocess_exec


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


def _check_argv_or_subshell(ctx, argv, sink: str):
    if not argv or not argv[0]:
        return None
    # Detect shell-wrapper invocations like ["sh", "-c", f"echo {user_input}"] when shell=False.
    base = os.path.basename(argv[0]).lower()
    if base in _SHELL_NAMES and len(argv) >= 3:
        for i, flag in enumerate(argv[1:-1], start=1):
            if flag.lower() in _SHELL_FLAGS and argv[i + 1]:
                finding = analyze_shell(ctx, argv[i + 1], f"{sink}({base} {flag})")
                if finding is not None:
                    return finding
                break
    return analyze_argv(ctx, argv, sink)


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
    return _check_argv_or_subshell(ctx, argv, "subprocess.Popen")
