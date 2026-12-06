"""Settings come from environment variables, so the agent is configured without touching the app."""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass, fields, replace
from typing import Iterable, Mapping, Optional, Tuple

MODES = ("report", "block")
DEFAULT_FLUSH_TIMEOUT_MS = 1500
MIN_FLUSH_TIMEOUT_MS = 50
MAX_FLUSH_TIMEOUT_MS = 10000
DEFAULT_POLICY_POLL_SECONDS = 30
MAX_POLICY_POLL_SECONDS = 3600

_ENV_BAD_CHARS = re.compile(r"[^a-z0-9._-]")
_CTRL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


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


def _clamp_poll_seconds(value: int) -> int:
    n = int(value)
    if n <= 0:
        return 0
    return min(MAX_POLICY_POLL_SECONDS, n)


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


def _rule_set(raw) -> frozenset:
    if isinstance(raw, str):
        items = raw.split(",")
    elif isinstance(raw, (set, frozenset, list, tuple)):
        items = raw
    else:
        return frozenset()
    return frozenset(str(r).strip().lower() for r in items if str(r).strip())


def _path_tuple(raw) -> Tuple[str, ...]:
    if isinstance(raw, str):
        items: Iterable = raw.split(",")
    elif isinstance(raw, (list, tuple, set, frozenset)):
        items = raw
    else:
        return ()
    out = []
    seen = set()
    for item in items:
        pat = str(item).strip()
        if not pat:
            continue
        if not pat.startswith("/") and not pat.startswith("*"):
            pat = "/" + pat
        if pat not in seen:
            seen.add(pat)
            out.append(pat)
    return tuple(out)


def _clean_env_tag(raw) -> str:
    text = str(raw or "").strip().lower()
    if not text:
        return ""
    return _ENV_BAD_CHARS.sub("", text)[:40]


def _clean_release_tag(raw) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    return _CTRL_CHARS.sub("", text)[:80]


def glob_match(pattern: str, text: str) -> bool:
    """Linear-time wildcard ('*') glob match without regex backtracking (ReDoS-safe)."""
    p = 0
    t = 0
    star = -1
    match = 0
    plen = len(pattern)
    tlen = len(text)
    while t < tlen:
        if p < plen and pattern[p] == text[t]:
            p += 1
            t += 1
        elif p < plen and pattern[p] == "*":
            star = p
            match = t
            p += 1
        elif star != -1:
            p = star + 1
            match += 1
            t = match
        else:
            return False
    while p < plen and pattern[p] == "*":
        p += 1
    return p == plen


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
    disabled: frozenset = frozenset()       # rule ids that are completely silenced
    block_rules: frozenset = frozenset()    # optional allowlist; empty => block ALL blockable rules in block mode
    unblock_rules: frozenset = frozenset()  # rule ids removed from blocking (still detected & reported)
    exclude_paths: Tuple[str, ...] = ()     # glob patterns for paths skipped completely (e.g. /health, /static/*)
    environment: str = ""                   # optional deployment environment tag (e.g. production, staging, ci)
    release: str = ""                       # optional deployed version / commit SHA (e.g. v1.4.2)
    policy_poll_seconds: int = DEFAULT_POLICY_POLL_SECONDS  # 0 disables live policy polling
    flush_on_request: bool = False   # deterministically flush telemetry before request/invocation ends
    flush_timeout_ms: int = DEFAULT_FLUSH_TIMEOUT_MS  # fail-open latency budget for per-request flush
    cbom_enabled: bool = True        # observe runtime cryptographic assets (CycloneDX 1.6 CBOM)
    cbom_output: str = ""            # optional local CycloneDX 1.6 CBOM JSON output path

    def should_block(self, rule: str, kind: str, blockable: bool = True) -> bool:
        """True when a finding must be blocked. In block mode, ALL blockable exploit rules are
        blocked by default unless listed in `unblock_rules` (or narrowed by a non-empty `block_rules`)."""
        if not blockable or kind != "exploit":
            return False
        if self.mode != "block":
            return False
        name = (rule or "").strip().lower()
        if not name or name in self.disabled or name in self.unblock_rules:
            return False
        if self.block_rules:
            return name in self.block_rules
        return True

    def is_path_excluded(self, path: str) -> bool:
        """True when `path` matches any configured exclude_paths glob pattern."""
        if not self.exclude_paths:
            return False
        clean = (path or "/").split("?", 1)[0] or "/"
        for pattern in self.exclude_paths:
            if glob_match(pattern, clean):
                return True
        return False

    def should_inspect_path(self, path: str) -> bool:
        """Fast gate at request entry: False if agent kill-switch is off or path is excluded."""
        return self.enabled and not self.is_path_excluded(path)

    def with_policy(self, policy: Optional[Mapping[str, object]]) -> "Config":
        """Overlay non-null fields from a live policy payload onto this (baseline) config."""
        if not isinstance(policy, Mapping):
            return self
        updates = {}
        enabled = policy.get("enabled")
        if isinstance(enabled, bool):
            updates["enabled"] = enabled
        mode = policy.get("mode")
        if isinstance(mode, str) and mode.strip().lower() in MODES:
            updates["mode"] = mode.strip().lower()
        if policy.get("block_rules") is not None:
            updates["block_rules"] = _rule_set(policy.get("block_rules"))
        if policy.get("unblock_rules") is not None:
            updates["unblock_rules"] = _rule_set(policy.get("unblock_rules"))
        if policy.get("disabled_rules") is not None:
            updates["disabled"] = _rule_set(policy.get("disabled_rules"))
        if policy.get("exclude_paths") is not None:
            updates["exclude_paths"] = _path_tuple(policy.get("exclude_paths"))
        return replace(self, **updates) if updates else replace(self)

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None, **overrides) -> "Config":
        source = os.environ if env is None else env
        serverless = is_serverless(source)
        default_output = (os.path.join(tempfile.gettempdir(), "iast-findings.jsonl")
                          if serverless else "iast-findings.jsonl")
        raw_output = (source.get("IAST_OUTPUT") or "").strip() or default_output
        raw_service = (source.get("IAST_SERVICE") or "").strip() or serverless_service_name(source)
        default_poll = 0 if serverless else DEFAULT_POLICY_POLL_SECONDS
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
            disabled=_rule_set(source.get("IAST_DISABLE", "")),
            block_rules=_rule_set(source.get("IAST_BLOCK_RULES", "")),
            unblock_rules=_rule_set(source.get("IAST_UNBLOCK_RULES", "")),
            exclude_paths=_path_tuple(source.get("IAST_EXCLUDE_PATHS", "")),
            environment=_clean_env_tag(source.get("IAST_ENV", "")),
            release=_clean_release_tag(source.get("IAST_RELEASE", "")),
            policy_poll_seconds=_number("IAST_POLICY_POLL_SECONDS", default_poll, source),
            flush_on_request=_flag("IAST_FLUSH_ON_REQUEST", serverless, source),
            flush_timeout_ms=_number("IAST_FLUSH_TIMEOUT_MS", DEFAULT_FLUSH_TIMEOUT_MS, source),
            cbom_enabled=_flag("IAST_CBOM", True, source),
            cbom_output=(source.get("IAST_CBOM_OUTPUT") or "").strip(),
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
        cfg.disabled = _rule_set(cfg.disabled)
        cfg.block_rules = _rule_set(cfg.block_rules)
        cfg.unblock_rules = _rule_set(cfg.unblock_rules)
        cfg.exclude_paths = _path_tuple(cfg.exclude_paths)
        cfg.environment = _clean_env_tag(cfg.environment)
        cfg.release = _clean_release_tag(cfg.release)
        cfg.policy_poll_seconds = _clamp_poll_seconds(cfg.policy_poll_seconds)
        cfg.min_length = max(1, int(cfg.min_length))
        cfg.flush_on_request = bool(cfg.flush_on_request)
        cfg.flush_timeout_ms = _clamp_flush_timeout(cfg.flush_timeout_ms)
        cfg.cbom_enabled = bool(cfg.cbom_enabled)
        cleaned_cbom = (cfg.cbom_output or "").strip()
        cfg.cbom_output = (
            cleaned_cbom if (not cleaned_cbom or cleaned_cbom == "/dev/null") else os.path.abspath(cleaned_cbom)
        )
        cleaned_out = (cfg.output or "").strip() or default_output
        cfg.output = cleaned_out if cleaned_out == "/dev/null" else os.path.abspath(cleaned_out)
        return cfg
