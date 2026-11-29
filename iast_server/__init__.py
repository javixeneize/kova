"""Collector and dashboard for the IAST agent: agents send findings here, people triage them here.

    python -m iast_server --port 8800 --db iast.db --token SECRET
"""

from __future__ import annotations

__version__ = "0.1.0"


def create_app(*args, **kwargs):
    from .app import create_app as _create_app

    return _create_app(*args, **kwargs)
