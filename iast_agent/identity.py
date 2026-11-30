"""Who is reporting: the language this agent is for, its version and the runtime it runs on. Sent
with every finding and route list (docs/protocol.md), so one collector can tell the agents of
different languages apart."""

from __future__ import annotations

import platform
from typing import Mapping, Optional

from . import __version__
from .config import detect_serverless_platform

LANGUAGE = "python"
AGENT_VERSION = __version__
RUNTIME = f"{platform.python_implementation()} {platform.python_version()}"


def runtime(env: Optional[Mapping[str, str]] = None) -> str:
    plat = detect_serverless_platform(env)
    text = f"{RUNTIME} ({plat})" if plat else RUNTIME
    return text[:80]


def fields(env: Optional[Mapping[str, str]] = None) -> dict:
    return {"language": LANGUAGE, "agent_version": AGENT_VERSION, "runtime": runtime(env)}
