"""Settings come from environment variables, so the agent is configured without touching the app."""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, fields
from typing import Mapping, Optional

MODES = ("report", "block")
DEFAULT_FLUSH_TIMEOUT_MS = 1500
MIN_FLUSH_TIMEOUT_MS = 50
MAX_FLUSH_TIMEOUT_MS = 10000


def detect_serverless_platform(env: Optional[Mapping[str, str]] = None) -> str:
    """Return a short platform tag when running inside a FaaS / freeze-on-idle runtime, else ''."""
    source = os.environ if env is None else env
    if (source.get("AWS_LAMBDA_FUNCTION_NAME") or "").strip():
        return "aws-lambda"
    if (source.get("FUNCTION_TARGET") or "").strip():
        return "gcp-functions"
    if (source.get("K_SERVICE") or "").strip():
        if (source.get("FUNCTION_SIGNATURE_TYPE") or "").strip():
            return "gcp-functions"
        return "gcp-cloud-run"
    if (source.get("FUNCTIONS_WORKER_RUNTIME") or "").strip():
        return "azure-functions"
    return ""


def is_serverless(env: Optional[Mapping[str, str]] = None) -> bool:
    return bool(detect_serverless_platform(env))


def serverless_service_name(env: Optional[Mapping[str, str]] = None) -> str:
    """Best-effort default service name from standard serverless environment variables."""
    source = os.environ if env is None else env
    for key in ("AWS_LAMBDA_FUNCTION_NAME", "K_SERVICE", "FUNCTION_TARGET"):
        value = (source.get(key) or "").strip()
        if value:
            return value
    if (source.get("FUNCTIONS_WORKER_RUNTIME") or "").strip():
        site = (source.get("WEBSITE_SITE_NAME") or "").strip()
        if site:
            return site
    return ""


def _clamp_flush_timeout(value: int) -> int:
    return max(MIN_FLUSH_TIMEOUT_MS, min(MAX_FLUSH_TIMEOUT_MS, int(value)))


def _flag(name: str, default: bool, env: Optional[Mapping[str, str]] = None) -> bool:
    source = os.environ if env is None else env
    value = source.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def _number(name: str, default: int, env: Optional[Mapping[str, str]] = None) -> int:
    source = os.environ if env is None else env
    try:
        raw = source.get(name)
        if raw is None or not str(raw).strip():
            return default
        return int(raw)
    except (TypeError, ValueError):
        return default


@dataclass
class Config:
    enabled: bool = True
    mode: str = "report"             # report: only record; block: also stop attacks (RASP)
    output: str = "iast-findings.jsonl"
    service: str = ""                # empty: the name of the running script (or serverless function name)
    min_length: int = 3              # shorter request values are ignored unless they carry syntax
    quiet: bool = False              # do not print each finding on stderr
    launched: bool = False           # started by kova, which prints the summary itself
    collector: str = ""              # URL of kova-server: findings are sent there as they happen
    token: str = ""                  # token for the collector
    disabled: frozenset = frozenset()  # rule ids that are not reported, e.g. {"regex-injection"}
    flush_on_request: bool = False   # deterministically flush telemetry before request/invocation ends
    flush_timeout_ms: int = DEFAULT_FLUSH_TIMEOUT_MS  # fail-open latency budget for per-request flush

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None, **overrides) -> "Config":
        source = os.environ if env is None else env
        serverless = is_serverless(source)
        default_output = (os.path.join(tempfile.gettempdir(), "iast-findings.jsonl")
                          if serverless else "iast-findings.jsonl")
        raw_output = (source.get("IAST_OUTPUT") or "").strip() or default_output
        raw_service = (source.get("IAST_SERVICE") or "").strip() or serverless_service_name(source)
        cfg = cls(
            enabled=_flag("IAST_ENABLED", True, source),
            mode=(source.get("IAST_MODE") or "report").strip().lower(),
            output=raw_output,
            service=raw_service,
            min_length=_number("IAST_MIN_LENGTH", 3, source),
            quiet=_flag("IAST_QUIET", False, source),
            launched=_flag("IAST_LAUNCHER", False, source),
            collector=source.get("IAST_COLLECTOR", ""),
            token=source.get("IAST_TOKEN", ""),
            disabled=frozenset(r.strip() for r in source.get("IAST_DISABLE", "").split(",") if r.strip()),
            flush_on_request=_flag("IAST_FLUSH_ON_REQUEST", serverless, source),
            flush_timeout_ms=_number("IAST_FLUSH_TIMEOUT_MS", DEFAULT_FLUSH_TIMEOUT_MS, source),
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
        cfg.service = (cfg.service or "").strip()
        if isinstance(cfg.disabled, str):
            cfg.disabled = frozenset(r.strip() for r in cfg.disabled.split(",") if r.strip())
        elif not isinstance(cfg.disabled, frozenset):
            cfg.disabled = frozenset(str(r).strip() for r in (cfg.disabled or ()) if str(r).strip())
        cfg.min_length = max(1, int(cfg.min_length))
        cfg.flush_on_request = bool(cfg.flush_on_request)
        cfg.flush_timeout_ms = _clamp_flush_timeout(cfg.flush_timeout_ms)
        cleaned_out = (cfg.output or "").strip() or default_output
        cfg.output = cleaned_out if cleaned_out == "/dev/null" else os.path.abspath(cleaned_out)
        return cfg
