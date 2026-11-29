from __future__ import annotations


class IastBlocked(Exception):
    """Raised by a sink in block mode, before the dangerous call runs."""

    def __init__(self, finding: dict):
        self.finding = finding
        super().__init__(f"Blocked by the IAST agent: {finding.get('message', 'attack detected')}")
