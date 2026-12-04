"""Real-time webhook alerting for kova-server.

Supports Slack (Block Kit), Discord (Embeds), Microsoft Teams (Adaptive Cards),
and generic JSON webhooks signed with HMAC-SHA256.

Security design:
- Stdlib-only HTTP delivery via pinned-IP http.client connections (no redirects,
  no DNS rebinding, strict TLS verification).
- Private, loopback, link-local, CGNAT, and cloud-metadata IP targets are
  blocked by default unless the operator opts in with
  --allow-private-webhooks / IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS=1.
- Untrusted attacker payloads are escaped/sanitized per provider so findings
  cannot trigger @channel/@everyone mentions or spoofed links in chat channels.
- Non-blocking bounded background queue so collector ingestion latency is
  unaffected by slow or unreachable webhook receivers.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import queue
import re
import socket
import ssl
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlsplit

from . import __version__

WEBHOOK_KINDS = ("generic", "slack", "discord", "teams")
WEBHOOK_EVENTS = ("finding.new", "attack.exploited", "attack.blocked")
DEFAULT_WEBHOOK_EVENTS = ("finding.new", "attack.exploited")
SEVERITY_RANK = {"critical": 3, "high": 2, "medium": 1, "low": 0}

_MAX_URL_LEN = 2048
_MAX_QUEUE = 256
_MAX_RESPONSE_BYTES = 4096
_MAX_COOLDOWN_ENTRIES = 4096
_DEFAULT_TIMEOUT = 5.0
_RETRY_BACKOFF = 1.0

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")
_DISALLOWED_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
})

_RULE_TITLES = {
    "sql-injection": "SQL Injection",
    "nosql-injection": "NoSQL Injection",
    "ldap-injection": "LDAP Injection",
    "command-injection": "Command Injection",
    "argument-injection": "Argument Injection",
    "code-injection": "Code Injection",
    "path-traversal": "Path Traversal",
    "ssrf": "SSRF",
    "ssti": "Server-Side Template Injection",
    "insecure-deserialization": "Insecure Deserialization",
    "xxe": "XXE",
    "prototype-pollution": "Prototype Pollution",
    "regex-injection": "ReDoS / Regex Injection",
    "reflected-xss": "Reflected XSS",
    "open-redirect": "Open Redirect",
    "weak-hash": "Weak Hash",
    "insecure-cookie": "Insecure Cookie",
}

_SEVERITY_HEX = {
    "critical": "#ef4444",
    "high": "#f97316",
    "medium": "#eab308",
    "low": "#3b82f6",
}
_SEVERITY_INT = {
    "critical": 0xEF4444,
    "high": 0xF97316,
    "medium": 0xEAB308,
    "low": 0x3B82F6,
}

_TOKENIZED_HOSTS = (
    "hooks.slack.com",
    "hooks.slack-gov.com",
    "discord.com",
    "discordapp.com",
    "canary.discord.com",
    "ptb.discord.com",
)
_TOKENIZED_SUFFIXES = (
    ".webhook.office.com",
    ".logic.azure.com",
    ".environment.api.powerplatform.com",
    ".hooks.slack.com",
)


class WebhookValidationError(ValueError):
    """Raised when a webhook configuration or target URL is invalid or disallowed."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def detect_webhook_kind(url: str) -> str:
    """Infer provider type from a webhook URL, falling back to 'generic'."""
    try:
        parsed = urlsplit((url or "").strip())
    except ValueError:
        return "generic"
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    if host in ("hooks.slack.com", "hooks.slack-gov.com") or host.endswith(".hooks.slack.com"):
        return "slack"
    if host in ("discord.com", "discordapp.com", "canary.discord.com", "ptb.discord.com") and "/api/webhooks/" in path:
        return "discord"
    if (
        host.endswith(".webhook.office.com")
        or host.endswith(".logic.azure.com")
        or (host.endswith(".powerplatform.com") and "/workflows/" in path)
    ):
        return "teams"
    return "generic"


def mask_webhook_url(url: str) -> str:
    """Return a display-safe URL that hides webhook tokens, credentials, and query secrets."""
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return "•••"
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower()
    if not host:
        return "•••"
    port = f":{parsed.port}" if parsed.port else ""
    host_display = f"[{host}]{port}" if ":" in host else f"{host}{port}"
    path = parsed.path or ""
    is_tokenized = host in _TOKENIZED_HOSTS or any(host.endswith(suf) for suf in _TOKENIZED_SUFFIXES)

    segments = path.split("/")
    masked_segments: List[str] = []
    for idx, seg in enumerate(segments):
        if not seg:
            masked_segments.append("")
            continue
        # Mask long random-looking token segments or trailing secret segments on chat webhooks.
        looks_secret = len(seg) >= 20 or (is_tokenized and idx >= 2 and len(seg) >= 8)
        if looks_secret:
            tail = seg[-4:] if len(seg) > 6 else ""
            masked_segments.append(f"•••{tail}")
        else:
            masked_segments.append(seg)
    masked_path = "/".join(masked_segments)
    if parsed.query:
        masked_path += "?•••"
    return f"{scheme}://{host_display}{masked_path}"


def normalize_public_url(url: Optional[str]) -> str:
    """Validate and normalize an optional dashboard public URL for deep links."""
    raw = (url or "").strip().rstrip("/")
    if not raw:
        return ""
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        return ""
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return ""
    return raw


def _is_disallowed_ip(ip_text: str) -> bool:
    """Return True if the IP is private, loopback, link-local, CGNAT, multicast, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_text.split("%", 1)[0])
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_disallowed_ip(str(ip.ipv4_mapped))
        if ip.sixtofour is not None and _is_disallowed_ip(str(ip.sixtofour)):
            return True
        if ip.teredo is not None:
            server, client = ip.teredo
            if _is_disallowed_ip(str(server)) or _is_disallowed_ip(str(client)):
                return True
    if isinstance(ip, ipaddress.IPv4Address):
        if ip in _CGNAT_NET or ip in _METADATA_NET:
            return True
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _check_hostname_syntax(hostname: str, allow_private: bool) -> None:
    lower = hostname.lower().rstrip(".")
    if not lower:
        raise WebhookValidationError("webhook URL must include a hostname")
    if not allow_private:
        if lower in _DISALLOWED_HOSTS or lower.endswith(".localhost") or lower.endswith(".local"):
            raise WebhookValidationError(
                "webhook URL points to a local address; pass --allow-private-webhooks "
                "or set IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS=1 to allow internal targets"
            )
        # If the hostname is an IP literal, validate immediately without DNS.
        try:
            ipaddress.ip_address(lower.split("%", 1)[0])
        except ValueError:
            pass
        else:
            if _is_disallowed_ip(lower):
                raise WebhookValidationError(
                    "webhook URL resolves to a private or loopback address; pass --allow-private-webhooks "
                    "or set IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS=1 to allow internal targets"
                )


def _resolve_target(hostname: str, port: int, allow_private: bool) -> Tuple[int, str]:
    """Resolve `hostname` and verify every returned IP against SSRF rules."""
    _check_hostname_syntax(hostname, allow_private)
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise WebhookValidationError(f"cannot resolve webhook host '{hostname}': {exc}") from exc
    if not infos:
        raise WebhookValidationError(f"no DNS records found for webhook host '{hostname}'")

    chosen: Optional[Tuple[int, str]] = None
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = sockaddr[0]
        if not allow_private and _is_disallowed_ip(ip_str):
            raise WebhookValidationError(
                "webhook URL resolves to a private or loopback address; pass --allow-private-webhooks "
                "or set IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS=1 to allow internal targets"
            )
        if chosen is None:
            chosen = (family, ip_str)
    assert chosen is not None
    return chosen


def validate_webhook_url(url: str, allow_private: bool = False, resolve_dns: bool = False) -> str:
    """Validate URL syntax, scheme, and SSRF policy. Returns the trimmed URL."""
    if not isinstance(url, str):
        raise WebhookValidationError("webhook url must be a string")
    cleaned = url.strip()
    if not cleaned:
        raise WebhookValidationError("webhook url is required")
    if len(cleaned) > _MAX_URL_LEN:
        raise WebhookValidationError(f"webhook url must be {_MAX_URL_LEN} characters or fewer")
    if any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
        raise WebhookValidationError("webhook url contains invalid control characters")
    parsed = urlsplit(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise WebhookValidationError("webhook url must start with http:// or https://")
    if parsed.username or parsed.password:
        raise WebhookValidationError("webhook url must not contain embedded credentials")
    if not parsed.hostname:
        raise WebhookValidationError("webhook url must include a hostname")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise WebhookValidationError("webhook url has an invalid port") from exc
    if port < 1 or port > 65535:
        raise WebhookValidationError("webhook url port out of range")
    _check_hostname_syntax(parsed.hostname, allow_private)
    if resolve_dns and not allow_private:
        _resolve_target(parsed.hostname, port, allow_private=False)
    return cleaned


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-validated IP address to prevent DNS rebinding."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-validated IP while verifying TLS against `host` (SNI)."""

    def __init__(self, host: str, port: int, pinned_ip: str, timeout: float, context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)


def _rule_label(rule_id: str) -> str:
    if not rule_id:
        return "Security Finding"
    return _RULE_TITLES.get(rule_id, rule_id.replace("-", " ").title())


def _truncate(text: Optional[str], limit: int) -> str:
    if not text:
        return ""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text))
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(0, limit - 1)] + "…"


def _slack_escape(text: Optional[str], limit: int = 300) -> str:
    """Escape Slack mrkdwn control chars so attacker input cannot ping <!channel> or spoof links."""
    val = _truncate(text, limit)
    return val.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _teams_escape(text: Optional[str], limit: int = 300) -> str:
    """Neutralize Adaptive Card markdown link/mention syntax in untrusted finding text."""
    val = _truncate(text, limit)
    return val.replace("[", "\\[").replace("]", "\\]").replace("<", "&lt;").replace(">", "&gt;")


def _finding_url(public_url: str, item: dict) -> Optional[str]:
    base = normalize_public_url(public_url)
    if not base:
        return None
    fid = item.get("finding_id") or item.get("id")
    svc = item.get("service") or ""
    if fid and svc:
        return f"{base}/?service={quote(str(svc), safe='')}&finding={int(fid)}"
    if fid:
        return f"{base}/?finding={int(fid)}"
    return f"{base}/"


def _event_meta(event: str, item: dict) -> Tuple[str, str, str, int]:
    """Return (label, emoji, hex_color, int_color) for an event & finding."""
    sev = (item.get("severity") or "high").lower()
    if event == "webhook.test":
        return "Test notification", "🔔", "#6366f1", 0x6366F1
    if event == "attack.blocked":
        return "Blocked attack", "🛡️", "#10b981", 0x10B981
    if event == "attack.exploited":
        return "Exploited attack", "🚨", "#ef4444", 0xEF4444
    label = "Reopened vulnerability" if item.get("reopened") else "New vulnerability"
    return label, "⚠️", _SEVERITY_HEX.get(sev, "#f97316"), _SEVERITY_INT.get(sev, 0xF97316)


def _format_generic(event: str, item: dict, public_url: str, delivery_id: str, sent_at: str) -> dict:
    fid = item.get("finding_id") or item.get("id")
    payload = {
        "version": "1",
        "delivery_id": delivery_id,
        "event": event,
        "sent_at": sent_at,
        "is_new": item.get("outcome") == "new",
        "reopened": bool(item.get("reopened")),
        "dashboard_url": _finding_url(public_url, item),
        "finding": {
            "id": fid,
            "service": item.get("service") or "unknown",
            "environment": item.get("environment"),
            "release": item.get("release"),
            "language": item.get("language"),
            "framework": item.get("framework"),
            "rule": item.get("rule") or "",
            "cwe": item.get("cwe"),
            "severity": item.get("severity") or "high",
            "kind": item.get("kind") or "vulnerable",
            "blocked": bool(item.get("blocked")),
            "status": item.get("status") or "open",
            "occurrences": int(item.get("occurrences") or 1),
            "message": _truncate(item.get("message"), 300),
            "request": {
                "method": item.get("method"),
                "path": _truncate(item.get("path"), 500),
            },
            "source": {
                "origin": item.get("source_origin"),
                "name": _truncate(item.get("source_name"), 200),
            },
            "sink": _truncate(item.get("sink"), 120),
            "sink_value": _truncate(item.get("sink_value"), 300),
            "location": {
                "file": _truncate(item.get("file"), 300),
                "line": int(item.get("line") or 0),
                "function": _truncate(item.get("function"), 200),
            },
        },
    }
    return payload


def _format_slack(event: str, item: dict, public_url: str, sent_at: str) -> dict:
    label, emoji, color, _ = _event_meta(event, item)
    sev = (item.get("severity") or "high").upper()
    rule_name = _rule_label(item.get("rule") or "")
    service = _slack_escape(item.get("service") or "unknown", 120)
    env = _slack_escape(item.get("environment") or "", 40)
    release = _slack_escape(item.get("release") or "", 60)
    env_tag = f" ({env})" if env else ""
    fallback = f"[{sev}] {label} · {rule_name} in {service}{env_tag}"

    endpoint = " ".join(p for p in (item.get("method"), item.get("path")) if p) or "—"
    loc_file = item.get("file") or ""
    loc_line = item.get("line") or 0
    location = f"{loc_file}:{loc_line}" if loc_file and loc_line else (loc_file or "—")
    cwe = f" ({item['cwe']})" if item.get("cwe") else ""
    src = " ".join(p for p in (item.get("source_origin"), item.get("source_name")) if p) or "—"
    sink = item.get("sink") or "—"

    fields = [
        {"type": "mrkdwn", "text": f"*Service*\n{service}" + (f" · `{env}`" if env else "")},
        {"type": "mrkdwn", "text": f"*Severity*\n`{sev}`"},
        {"type": "mrkdwn", "text": f"*Rule*\n{_slack_escape(rule_name)}{_slack_escape(cwe)}"},
        {"type": "mrkdwn", "text": f"*Endpoint*\n`{_slack_escape(endpoint, 160)}`"},
        {"type": "mrkdwn", "text": f"*Source → Sink*\n`{_slack_escape(src, 80)}` → `{_slack_escape(sink, 100)}`"},
        {"type": "mrkdwn", "text": f"*Location*\n`{_slack_escape(location, 160)}`"},
    ]
    if release:
        fields.append({"type": "mrkdwn", "text": f"*Release*\n`{release}`"})

    blocks: List[dict] = [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"{emoji} *{label}: {_slack_escape(rule_name)}*\n{_slack_escape(item.get('message') or fallback, 300)}",
            },
        },
        {"type": "section", "fields": fields[:10]},
    ]
    snippet = _slack_escape(item.get("sink_value"), 220)
    if snippet:
        blocks.append({
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": f"Sink value: `{snippet}`"}],
        })
    link = _finding_url(public_url, item)
    if link:
        blocks.append({
            "type": "actions",
            "elements": [{
                "type": "button",
                "text": {"type": "plain_text", "text": "Open in Kova"},
                "url": link,
            }],
        })
    blocks.append({
        "type": "context",
        "elements": [{"type": "mrkdwn", "text": f"Kova Runtime IAST + RASP · {sent_at}"}],
    })
    return {
        "text": fallback,
        "attachments": [{"color": color, "blocks": blocks}],
    }


def _format_discord(event: str, item: dict, public_url: str, sent_at: str) -> dict:
    label, emoji, _, color_int = _event_meta(event, item)
    sev = (item.get("severity") or "high").upper()
    rule_name = _rule_label(item.get("rule") or "")
    service = _truncate(item.get("service") or "unknown", 120)
    env = _truncate(item.get("environment") or "", 40)
    release = _truncate(item.get("release") or "", 60)
    endpoint = _truncate(" ".join(p for p in (item.get("method"), item.get("path")) if p) or "—", 200)
    loc_file = item.get("file") or ""
    loc_line = item.get("line") or 0
    location = _truncate(f"{loc_file}:{loc_line}" if loc_file and loc_line else (loc_file or "—"), 200)
    cwe = f" ({item['cwe']})" if item.get("cwe") else ""
    src = _truncate(" ".join(p for p in (item.get("source_origin"), item.get("source_name")) if p) or "—", 120)
    sink = _truncate(item.get("sink") or "—", 120)

    fields = [
        {"name": "Service", "value": f"`{service}`" + (f" · `{env}`" if env else ""), "inline": True},
        {"name": "Severity", "value": f"`{sev}`", "inline": True},
        {"name": "Rule", "value": f"{rule_name}{cwe}", "inline": True},
        {"name": "Endpoint", "value": f"`{endpoint}`", "inline": False},
        {"name": "Source → Sink", "value": f"`{src}` → `{sink}`", "inline": False},
        {"name": "Location", "value": f"`{location}`", "inline": True},
    ]
    if release:
        fields.append({"name": "Release", "value": f"`{release}`", "inline": True})
    snippet = _truncate(item.get("sink_value"), 220)
    if snippet:
        # Neutralize triple backticks so attacker payloads cannot break out of code blocks.
        safe_snippet = snippet.replace("```", "` ` `")
        fields.append({"name": "Observed value", "value": f"```\n{safe_snippet}\n```", "inline": False})

    embed: dict = {
        "title": _truncate(f"{emoji} {label}: {rule_name}", 256),
        "description": _truncate(item.get("message") or f"{rule_name} detected in {service}", 500),
        "color": color_int,
        "fields": fields,
        "footer": {"text": "Kova Runtime IAST + RASP"},
        "timestamp": sent_at,
    }
    link = _finding_url(public_url, item)
    if link:
        embed["url"] = link
    return {
        "username": "Kova",
        "allowed_mentions": {"parse": []},
        "embeds": [embed],
    }


def _format_teams(event: str, item: dict, public_url: str, sent_at: str) -> dict:
    label, emoji, _, _ = _event_meta(event, item)
    sev = (item.get("severity") or "high").upper()
    rule_name = _rule_label(item.get("rule") or "")
    service = _teams_escape(item.get("service") or "unknown", 120)
    env = _teams_escape(item.get("environment") or "", 40)
    release = _teams_escape(item.get("release") or "", 60)
    endpoint = _teams_escape(" ".join(p for p in (item.get("method"), item.get("path")) if p) or "—", 200)
    loc_file = item.get("file") or ""
    loc_line = item.get("line") or 0
    location = _teams_escape(f"{loc_file}:{loc_line}" if loc_file and loc_line else (loc_file or "—"), 200)
    cwe = f" ({item['cwe']})" if item.get("cwe") else ""
    src = _teams_escape(" ".join(p for p in (item.get("source_origin"), item.get("source_name")) if p) or "—", 120)
    sink = _teams_escape(item.get("sink") or "—", 120)

    if event == "attack.blocked":
        title_color = "Good"
    elif event == "webhook.test":
        title_color = "Accent"
    elif event == "attack.exploited" or sev == "CRITICAL":
        title_color = "Attention"
    else:
        title_color = "Warning"

    facts = [
        {"title": "Service", "value": f"{service} ({env})" if env else service},
        {"title": "Severity", "value": sev},
        {"title": "Rule", "value": f"{_teams_escape(rule_name)}{_teams_escape(cwe)}"},
        {"title": "Endpoint", "value": endpoint},
        {"title": "Source → Sink", "value": f"{src} → {sink}"},
        {"title": "Location", "value": location},
    ]
    if release:
        facts.append({"title": "Release", "value": release})
    facts.append({"title": "Time", "value": sent_at})

    body: List[dict] = [
        {
            "type": "TextBlock",
            "text": f"{emoji} {label}: {_teams_escape(rule_name)}",
            "weight": "Bolder",
            "size": "Medium",
            "color": title_color,
            "wrap": True,
        },
        {
            "type": "TextBlock",
            "text": _teams_escape(item.get("message") or f"{rule_name} detected in {service}", 350),
            "wrap": True,
            "spacing": "Small",
        },
        {"type": "FactSet", "facts": facts},
    ]
    snippet = _teams_escape(item.get("sink_value"), 220)
    if snippet:
        body.append({
            "type": "TextBlock",
            "text": f"Observed value: `{snippet}`",
            "fontType": "Monospace",
            "size": "Small",
            "wrap": True,
            "isSubtle": True,
        })

    card: dict = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "body": body,
    }
    link = _finding_url(public_url, item)
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in Kova", "url": link}]

    return {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": card,
        }],
    }


def format_payload(kind: str, event: str, item: dict, public_url: str = "",
                   delivery_id: str = "", sent_at: str = "") -> dict:
    """Build the JSON payload for the configured webhook provider."""
    sent = sent_at or _now_iso()
    did = delivery_id or str(uuid.uuid4())
    if kind == "slack":
        return _format_slack(event, item, public_url, sent)
    if kind == "discord":
        return _format_discord(event, item, public_url, sent)
    if kind == "teams":
        return _format_teams(event, item, public_url, sent)
    return _format_generic(event, item, public_url, did, sent)


def sign_payload(secret: str, body: bytes) -> str:
    """Compute the X-Kova-Signature-256 header value (`sha256=<hex>`)."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def deliver_http(url: str, body: bytes, event: str, delivery_id: str, secret: Optional[str] = None,
                 allow_private: bool = False, timeout: float = _DEFAULT_TIMEOUT) -> dict:
    """Send one HTTP POST to `url` with SSRF pinning, no redirects, and optional HMAC signing."""
    started = time.monotonic()
    try:
        cleaned = validate_webhook_url(url, allow_private=allow_private, resolve_dns=False)
        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if scheme == "https" else 80)
        _family, pinned_ip = _resolve_target(hostname, port, allow_private=allow_private)

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        timestamp = str(int(time.time()))
        headers = {
            "Host": parsed.netloc,
            "Content-Type": "application/json; charset=utf-8",
            "Content-Length": str(len(body)),
            "User-Agent": f"Kova-Webhook/{__version__}",
            "X-Kova-Event": event,
            "X-Kova-Delivery": delivery_id,
            "X-Kova-Timestamp": timestamp,
            "Connection": "close",
        }
        if secret:
            headers["X-Kova-Signature-256"] = sign_payload(secret, body)

        if scheme == "https":
            ctx = ssl.create_default_context()
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                hostname, port, pinned_ip, timeout=timeout, context=ctx
            )
        else:
            conn = _PinnedHTTPConnection(hostname, port, pinned_ip, timeout=timeout)

        try:
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            reason = resp.reason or ""
            resp_snippet = resp.read(_MAX_RESPONSE_BYTES).decode("utf-8", errors="replace").strip()
        finally:
            conn.close()

        duration_ms = int((time.monotonic() - started) * 1000)
        if 200 <= status < 300:
            return {"ok": True, "status_code": status, "error": None, "duration_ms": duration_ms}
        if 300 <= status < 400:
            return {
                "ok": False,
                "status_code": status,
                "error": f"HTTP {status} redirect blocked for security",
                "duration_ms": duration_ms,
            }
        detail = f"HTTP {status} {reason}".strip()
        if resp_snippet:
            detail = f"{detail}: {_truncate(resp_snippet, 160)}"
        return {"ok": False, "status_code": status, "error": detail[:240], "duration_ms": duration_ms}
    except WebhookValidationError as exc:
        return {
            "ok": False,
            "status_code": None,
            "error": str(exc)[:240],
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {
            "ok": False,
            "status_code": None,
            "error": _truncate(f"{type(exc).__name__}: {exc}", 240),
            "duration_ms": int((time.monotonic() - started) * 1000),
        }


class WebhookDispatcher:
    """Matches ingested findings against configured webhooks and delivers them asynchronously."""

    def __init__(self, store, public_url: str = "", allow_private: bool = False,
                 timeout: float = _DEFAULT_TIMEOUT, retry_backoff: float = _RETRY_BACKOFF):
        self._store = store
        self.public_url = normalize_public_url(public_url)
        self.allow_private = bool(allow_private)
        self._timeout = float(timeout)
        self._retry_backoff = float(retry_backoff)
        self._queue: queue.Queue = queue.Queue(maxsize=_MAX_QUEUE)
        self._lock = threading.Lock()
        self._cooldowns: Dict[Tuple[int, str, str], float] = {}
        self._worker: Optional[threading.Thread] = None
        self._stopped = False
        self.dropped = 0

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._stopped:
                return
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._run, name="kova-webhooks", daemon=True)
                self._worker.start()

    def _select_event(self, hook_events: Sequence[str], item: dict) -> Optional[str]:
        """Pick at most one event for a (webhook, finding) pair to avoid double-pings."""
        is_exploit = item.get("kind") == "exploit"
        blocked = bool(item.get("blocked"))
        if is_exploit and blocked:
            return "attack.blocked" if "attack.blocked" in hook_events else None
        if is_exploit and not blocked and "attack.exploited" in hook_events:
            return "attack.exploited"
        is_new_open = (item.get("outcome") == "new" and item.get("status") == "open") or bool(item.get("reopened"))
        if is_new_open and "finding.new" in hook_events:
            return "finding.new"
        return None

    def _passes_filters(self, hook: dict, item: dict) -> bool:
        sev = (item.get("severity") or "low").lower()
        min_sev = (hook.get("min_severity") or "high").lower()
        if SEVERITY_RANK.get(sev, 0) < SEVERITY_RANK.get(min_sev, 0):
            return False
        services = hook.get("services") or []
        if services and (item.get("service") or "") not in services:
            return False
        environments = hook.get("environments") or []
        if environments:
            env = (item.get("environment") or "").lower()
            if not env or env not in environments:
                return False
        return True

    def _allow_cooldown(self, hook_id: int, fingerprint: str, event: str, cooldown_seconds: int) -> bool:
        if cooldown_seconds <= 0:
            return True
        now = time.monotonic()
        key = (hook_id, fingerprint, event)
        with self._lock:
            last = self._cooldowns.get(key)
            if last is not None and (now - last) < cooldown_seconds:
                return False
            self._cooldowns[key] = now
            if len(self._cooldowns) > _MAX_COOLDOWN_ENTRIES:
                cutoff = now - 86400
                self._cooldowns = {k: v for k, v in self._cooldowns.items() if v >= cutoff}
        return True

    def clear_cooldowns(self, webhook_id: Optional[int] = None) -> None:
        with self._lock:
            if webhook_id is None:
                self._cooldowns.clear()
            else:
                self._cooldowns = {k: v for k, v in self._cooldowns.items() if k[0] != webhook_id}

    def notify(self, items: Sequence[dict]) -> int:
        """Evaluate ingested findings against enabled webhooks and enqueue matching alerts."""
        if not items or self._stopped:
            return 0
        hooks = [h for h in self._store.list_webhooks(include_secrets=True) if h.get("enabled")]
        if not hooks:
            return 0

        enqueued = 0
        for item in items:
            if item.get("status") == "false_positive":
                continue
            fp = item.get("fingerprint") or str(item.get("finding_id") or "")
            for hook in hooks:
                event = self._select_event(hook.get("events") or (), item)
                if not event:
                    continue
                if not self._passes_filters(hook, item):
                    continue
                if not self._allow_cooldown(hook["id"], fp, event, int(hook.get("cooldown_seconds") or 0)):
                    continue
                try:
                    self._queue.put_nowait((hook, event, dict(item)))
                    enqueued += 1
                except queue.Full:
                    self.dropped += 1
        if enqueued:
            self._ensure_worker()
        return enqueued

    def send_test(self, webhook_id: int) -> Optional[dict]:
        """Synchronously deliver a test alert to `webhook_id` and record the delivery outcome."""
        hook = self._store.get_webhook(webhook_id, include_secrets=True)
        if hook is None:
            return None
        sample = {
            "finding_id": None,
            "service": (hook.get("services") or ["kova-test"])[0],
            "environment": (hook.get("environments") or ["production"])[0],
            "release": f"kova-{__version__}",
            "language": "python",
            "framework": "flask",
            "rule": "sql-injection",
            "cwe": "CWE-89",
            "severity": "high",
            "kind": "vulnerable",
            "blocked": False,
            "status": "open",
            "occurrences": 1,
            "outcome": "new",
            "reopened": False,
            "method": "GET",
            "path": "/api/health-check",
            "source_origin": "query",
            "source_name": "test",
            "sink": "kova.webhook.test",
            "sink_value": "",
            "file": "kova-server",
            "line": 0,
            "function": "test_webhook",
            "message": f"Test notification for '{hook['name']}' — Kova webhook alerts are connected.",
        }
        result = self._deliver_once(hook, "webhook.test", sample)
        delivery = self._store.record_webhook_delivery(
            webhook_id=hook["id"],
            event="webhook.test",
            finding_id=None,
            service=sample["service"],
            status_code=result["status_code"],
            ok=result["ok"],
            error=result["error"],
            duration_ms=result["duration_ms"],
        )
        return {**result, "delivery": delivery}

    def _deliver_once(self, hook: dict, event: str, item: dict) -> dict:
        delivery_id = str(uuid.uuid4())
        sent_at = _now_iso()
        payload = format_payload(
            kind=hook.get("kind") or "generic",
            event=event,
            item=item,
            public_url=self.public_url,
            delivery_id=delivery_id,
            sent_at=sent_at,
        )
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return deliver_http(
            url=hook["url"],
            body=body,
            event=event,
            delivery_id=delivery_id,
            secret=hook.get("secret"),
            allow_private=self.allow_private,
            timeout=self._timeout,
        )

    def _deliver_with_retry(self, hook: dict, event: str, item: dict) -> dict:
        result = self._deliver_once(hook, event, item)
        if result["ok"]:
            return result
        # Retry once on transient network errors or 5xx responses; never retry 4xx or SSRF blocks.
        code = result["status_code"]
        retryable = (code is not None and code >= 500) or (
            code is None and not (result["error"] or "").startswith("webhook URL")
        )
        if retryable and not self._stopped:
            if self._retry_backoff > 0:
                time.sleep(self._retry_backoff)
            if not self._stopped:
                result = self._deliver_once(hook, event, item)
        return result

    def _run(self) -> None:
        while True:
            task = self._queue.get()
            try:
                if task is None:
                    return
                hook, event, item = task
                result = self._deliver_with_retry(hook, event, item)
                try:
                    self._store.record_webhook_delivery(
                        webhook_id=hook["id"],
                        event=event,
                        finding_id=item.get("finding_id"),
                        service=item.get("service"),
                        status_code=result["status_code"],
                        ok=result["ok"],
                        error=result["error"],
                        duration_ms=result["duration_ms"],
                    )
                except Exception:
                    pass
            finally:
                self._queue.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait until all currently queued deliveries finish (returns False on timeout)."""
        deadline = time.monotonic() + timeout
        while self._queue.unfinished_tasks > 0:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)
        return True

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            worker = self._worker
        if worker is not None and worker.is_alive():
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
            worker.join(timeout=1.5)
