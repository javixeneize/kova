"""Kova's Python agent: IAST and RASP inside the app, injected without changing its code.

    kova python app.py                                    # launcher
    PYTHONPATH=<this package>/bootstrap python app.py     # environment only
    import iast_agent; iast_agent.start()                 # from code, as early as possible
"""

from __future__ import annotations

__version__ = "0.4.0"

from .errors import IastBlocked


def start(**overrides):
    """Start the agent in this process. Calling it again does nothing."""
    from . import agent

    return agent.start(**overrides)


def flush(timeout_ms=None):
    """Flush queued findings, routes, and route hits to the collector within a bounded timeout."""
    from . import agent

    return agent.flush(timeout_ms=timeout_ms)


def wrap_lambda(handler):
    """Wrap an AWS Lambda handler function with Kova IAST + RASP instrumentation."""
    from .frameworks import lambda_hooks

    return lambda_hooks.wrap_handler(handler)


def apply_policy(policy_data):
    """Apply a live policy dictionary on top of the startup configuration."""
    from . import agent

    return agent.apply_policy(policy_data)


def sync_policy(timeout=3.0):
    """Synchronously poll the collector's live policy endpoint once."""
    from . import agent

    return agent.sync_policy(timeout=timeout)


def write_cbom(path, service=None):
    """Write a CycloneDX 1.6 Runtime CBOM JSON file for cryptographic assets observed so far."""
    from . import cbom

    return cbom.write_cbom(path, service=service)


def cbom_snapshot():
    """Return a list of cryptographic assets observed at runtime so far."""
    from . import cbom

    return cbom.snapshot()


__all__ = [
    "IastBlocked",
    "start",
    "flush",
    "wrap_lambda",
    "apply_policy",
    "sync_policy",
    "write_cbom",
    "cbom_snapshot",
    "__version__",
]
