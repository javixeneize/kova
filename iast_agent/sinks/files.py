"""Files: open() and io.open (which pathlib uses), os.remove and os.unlink, and Flask's send_file."""

from __future__ import annotations

import builtins
import functools
import io
import os

from .. import importhook
from ..context import guard
from . import analyze_path, guarded, text_of


def install() -> None:
    _patch_open()
    _patch_os()
    importhook.when_imported("flask", _patch_send_file)


def _patch_open() -> None:
    original = builtins.open
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def open(file, *args, **kwargs):
        if not isinstance(file, int):
            target = text_of(file)
            if target:
                guarded(lambda ctx: analyze_path(ctx, target, "open"))
        return original(file, *args, **kwargs)

    open._iast_wrapped = True
    builtins.open = io.open = open


def _patch_os() -> None:
    for name in ("remove", "unlink"):
        original = getattr(os, name)
        if not getattr(original, "_iast_wrapped", False):
            wrapper = _wrap_path_function(original, f"os.{name}")
            setattr(os, name, wrapper)
            _keep_capabilities(original, wrapper)


def _keep_capabilities(original, wrapper) -> None:
    """Code asks os what a function supports by looking for it in these sets. shutil.rmtree, for
    one, only uses its symlink-safe version when os.unlink is in supports_dir_fd."""
    for name in ("supports_dir_fd", "supports_fd", "supports_follow_symlinks", "supports_effective_ids"):
        capabilities = getattr(os, name, None)
        if isinstance(capabilities, set) and original in capabilities:
            capabilities.add(wrapper)


def _wrap_path_function(original, sink: str):
    @functools.wraps(original)
    def wrapper(path, *args, **kwargs):
        target = text_of(path)
        if target:
            guarded(lambda ctx: analyze_path(ctx, target, sink))
        return original(path, *args, **kwargs)

    wrapper._iast_wrapped = True
    return wrapper


def _patch_send_file(flask) -> None:
    original = getattr(flask, "send_file", None)
    if original is None or getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def send_file(path_or_file, *args, **kwargs):
        target = text_of(path_or_file)
        if target:
            guarded(lambda ctx: analyze_path(ctx, target, "flask.send_file"))
        with guard():  # the open() inside must not report the same path again
            return original(path_or_file, *args, **kwargs)

    send_file._iast_wrapped = True
    flask.send_file = send_file
