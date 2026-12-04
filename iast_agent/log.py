"""Messages on stderr. Agent errors stay silent unless IAST_DEBUG is set: the app must not notice the agent."""

from __future__ import annotations

import os
import sys
import traceback


def _debug() -> bool:
    return os.environ.get("IAST_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")


def info(message: str, *args) -> None:
    try:
        sys.stderr.write("[kova] " + (message % args if args else message) + "\n")
        sys.stderr.flush()
    except Exception:
        pass


def debug(message: str, *args) -> None:
    if _debug():
        info(message, *args)


def exception(message: str, *args) -> None:
    if _debug():
        info(message, *args)
        traceback.print_exc(file=sys.stderr)
