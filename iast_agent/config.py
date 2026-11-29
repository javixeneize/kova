"""Settings come from environment variables, so the agent is configured without touching the app."""

from __future__ import annotations

import os
from dataclasses import dataclass, fields

MODES = ("report", "block")


def _flag(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _number(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


@dataclass
class Config:
    enabled: bool = True
    mode: str = "report"             # report: only record; block: also stop attacks (RASP)
    output: str = "iast-findings.jsonl"
    service: str = ""                # empty: the name of the running script
    min_length: int = 3              # shorter request values are ignored unless they carry syntax
    quiet: bool = False              # do not print each finding on stderr
    launched: bool = False           # started by kova, which prints the summary itself
    collector: str = ""              # URL of kova-server: findings are sent there as they happen
    token: str = ""                  # token for the collector
    disabled: frozenset = frozenset()  # rule ids that are not reported, e.g. {"regex-injection"}

    @classmethod
    def from_env(cls, **overrides) -> "Config":
        cfg = cls(
            enabled=_flag("IAST_ENABLED", True),
            mode=os.environ.get("IAST_MODE", "report").strip().lower(),
            output=os.environ.get("IAST_OUTPUT", "iast-findings.jsonl"),
            service=os.environ.get("IAST_SERVICE", ""),
            min_length=_number("IAST_MIN_LENGTH", 3),
            quiet=_flag("IAST_QUIET", False),
            launched=_flag("IAST_LAUNCHER", False),
            collector=os.environ.get("IAST_COLLECTOR", ""),
            token=os.environ.get("IAST_TOKEN", ""),
            disabled=frozenset(r.strip() for r in os.environ.get("IAST_DISABLE", "").split(",") if r.strip()),
        )
        known = {f.name for f in fields(cls)}
        for key, value in overrides.items():
            if key not in known:
                raise TypeError(f"unknown setting: {key}")
            setattr(cfg, key, value)
        cfg.mode = (cfg.mode or "report").strip().lower()
        if cfg.mode not in MODES:
            cfg.mode = "report"
        cfg.collector = (cfg.collector or "").strip()
        cfg.token = (cfg.token or "").strip()
        if isinstance(cfg.disabled, str):
            cfg.disabled = frozenset(r.strip() for r in cfg.disabled.split(",") if r.strip())
        elif not isinstance(cfg.disabled, frozenset):
            cfg.disabled = frozenset(str(r).strip() for r in (cfg.disabled or ()) if str(r).strip())
        cfg.min_length = max(1, int(cfg.min_length))
        cfg.output = os.path.abspath((cfg.output or "").strip() or "iast-findings.jsonl")
        return cfg
