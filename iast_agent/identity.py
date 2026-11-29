"""Who is reporting: the language this agent is for, its version and the runtime it runs on. Sent
with every finding and route list (docs/protocol.md), so one collector can tell the agents of
different languages apart."""

from __future__ import annotations

import platform

from . import __version__

LANGUAGE = "python"
AGENT_VERSION = __version__
RUNTIME = f"{platform.python_implementation()} {platform.python_version()}"


def fields() -> dict:
    return {"language": LANGUAGE, "agent_version": AGENT_VERSION, "runtime": RUNTIME}
