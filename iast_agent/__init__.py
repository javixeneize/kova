"""Kova's agent: IAST and RASP for Python web apps, injected without changing the app's code.

    kova python app.py                                    # launcher
    PYTHONPATH=<this package>/bootstrap python app.py     # environment only
    import iast_agent; iast_agent.start()                 # from code, as early as possible
"""

from __future__ import annotations

__version__ = "0.1.0"

from .errors import IastBlocked


def start(**overrides):
    """Start the agent in this process. Calling it again does nothing."""
    from . import agent

    return agent.start(**overrides)


__all__ = ["IastBlocked", "start", "__version__"]
