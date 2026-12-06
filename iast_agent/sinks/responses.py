"""Whole responses, checked by the framework integrations once the view has answered:

- a redirect whose target request input chose (open redirect);
- cookies set without HttpOnly, SameSite or, over HTTPS, Secure;
- request input with markup that comes back unescaped in an HTML page (reflected XSS).
"""

from __future__ import annotations

import re
from typing import List, Optional, Sequence, Tuple

from .. import log
from ..context import RequestContext, Source, busy, current, guard
from ..detection import api_security, url
from . import emit

_REDIRECT = {
    url.OFFSITE: ("open-redirect", 601, "exploit", "high",
                  "Request input redirected the browser to another site"),
    url.TARGET: ("open-redirect", 601, "vulnerable", "medium",
                 "Request input chose where the browser is redirected"),
}
_XSS = ("reflected-xss", 79, "exploit", "high",
        "Request input with markup came back unescaped in an HTML page")
# Markup that can execute script or break out of an HTML context, avoiding bare static tags such
# as "<div>", "<p>" or "class=\"" that exist in every HTML page.
#
# It runs on request values, so it must stay linear on hostile input: a whole tag name (the
# lookahead stops backtracking into it), lazy spans followed by a single character, and no two
# repeated parts that can match the same text one after the other.
_TAG = r"<\s*[a-z][a-z0-9-]*(?![a-z0-9-])"
_MARKUP = re.compile(
    r"<\s*script\b[^>]*?(?:\bsrc\s*=|>\s*[^<\s])"
    r"|<\s*(?:svg|iframe|object|embed|math|applet|marquee)\b[^<>]*(?:[=/]|>\s*[^<\s])"
    rf"|{_TAG}[^<>]*?[\s/]on[a-z]+\s*="
    rf"|{_TAG}[^<>]*?\b(?:href|src|action|formaction|xlink:href|data)\s*=\s*(?:['\"]\s*)?"
    r"(?:javascript|vbscript|data)\s*:"
    r"|[\"'`][^\"'`<>]*?\bon[a-z]+\s*="
    r"|[\"'`]\s*>\s*<\s*[a-z!/]"
    r"|</\s*(?:script|style|title|textarea|noscript|xmp)\s*>\s*<",
    re.IGNORECASE | re.DOTALL,
)
_MAX_MARKUP_SCAN = 32 * 1024  # longer values are only searched this far for markup

Cookie = Tuple[str, dict]  # (name, attributes in lowercase, True for flags without a value)


def inspect(status: int, headers: Sequence[Tuple[str, str]], body: Optional[str], own_host: str, secure: bool,
            location=None, blockable: bool = True, cookies: Optional[List[Cookie]] = None) -> bool:
    """Check a finished response. True when it must be replaced (an exploit, in block mode)."""
    if busy():
        return False
    ctx = current()
    if ctx is None:
        return False
    findings = []
    try:
        with guard():
            target = _header(headers, "location") if 300 <= status < 400 else None
            if target:
                findings.append(_redirect(ctx, target, own_host, location, blockable))
            for name, attributes in (cookies if cookies is not None else _set_cookies(headers)):
                findings.append(_cookie(ctx, name, attributes, secure, location))
            acao = _header(headers, "access-control-allow-origin")
            if acao:
                acac = (_header(headers, "access-control-allow-credentials") or "").strip().lower() == "true"
                if acac:
                    findings.append(_cors(ctx, acao, True, own_host, location, blockable))
            if 200 <= status < 400:
                findings.append(_jwt(ctx, status, location, blockable))
            if body:
                findings.append(_reflection(ctx, body, location, blockable))
    except Exception:
        log.exception("response analysis failed")
        return False
    return any(f is not None and f.get("blocked") for f in findings)


def _header(headers: Sequence[Tuple[str, str]], name: str) -> Optional[str]:
    return next((value for key, value in headers if key.lower() == name), None)


def _set_cookies(headers: Sequence[Tuple[str, str]]) -> List[Cookie]:
    cookies = []
    for key, value in headers:
        if key.lower() != "set-cookie":
            continue
        parts = [part.strip() for part in value.split(";")]
        attributes = {}
        for part in parts[1:]:
            if part:
                name, _, setting = part.partition("=")
                attributes[name.strip().lower()] = setting.strip() or True
        cookies.append((parts[0].split("=", 1)[0].strip(), attributes))
    return cookies


def _redirect(ctx: RequestContext, target: str, own_host: str, location, blockable: bool) -> Optional[dict]:
    worst = None
    for source in ctx.sources:
        value = source.value
        if len(value) < 3 and not url.has_meta(value):
            continue
        verdict = url.classify_redirect(target, value, own_host)
        if verdict is not None and (worst is None or url.rank(verdict) > url.rank(worst[0])):
            worst = (verdict, source)
    if worst is None:
        return None
    return emit(ctx, _REDIRECT[worst[0]], "redirect (Location header)", target, worst[1],
                location=location, blockable=blockable)


def _cookie(ctx: RequestContext, name: str, attributes: dict, secure: bool, location) -> Optional[dict]:
    max_age = attributes.get("max-age")
    if max_age is not None:
        try:
            if int(str(max_age)) <= 0:
                return None  # the cookie is being deleted
        except ValueError:
            pass
    if "1970" in str(attributes.get("expires", "")):
        return None  # the cookie is being deleted
    missing = [flag for flag, present in (("HttpOnly", "httponly" in attributes),
                                          ("SameSite", "samesite" in attributes),
                                          ("Secure", "secure" in attributes or not secure)) if not present]
    if not missing:
        return None
    flags = missing[0] if len(missing) == 1 else ", ".join(missing[:-1]) + " and " + missing[-1]
    rule = ("insecure-cookie", 1004, "vulnerable", "high",
            f"A cookie is set without {flags}")
    shown = f"{name}=<redacted>" + "".join(f"; {k}" if v is True else f"; {k}={v}" for k, v in attributes.items())
    return emit(ctx, rule, "Set-Cookie header", shown, Source("response", name, ""), location=location, repeat=False)


def _reflection(ctx: RequestContext, body: str, location, blockable: bool) -> Optional[dict]:
    best = None
    for source in ctx.sources:
        value = source.value
        # The cheap check first: most values are not in the page, and the regex then never runs.
        if len(value) >= 3 and value in body and _MARKUP.search(value[:_MAX_MARKUP_SCAN]):
            if best is None or len(value) > len(best.value):
                best = source
    if best is None:
        return None
    index = body.find(best.value)
    snippet = body[max(0, index - 80): index + len(best.value) + 80]
    return emit(ctx, _XSS, "HTML response", snippet, best, location=location, blockable=blockable)


def _cors(ctx: RequestContext, allow_origin: str, allow_credentials: bool, own_host: str,
          location, blockable: bool, req_origin: Optional[str] = None) -> Optional[dict]:
    origin_src = None
    if req_origin is None:
        for src in ctx.sources:
            if src.origin == "header" and src.name.lower() == "origin":
                origin_src = src
                req_origin = src.value
                break
    else:
        origin_src = Source("header", "Origin", req_origin)
    verdict = api_security.classify_cors(req_origin or "", own_host, allow_origin, allow_credentials)
    if verdict is None:
        return None
    kind, message = verdict
    rule = ("cors-misconfiguration", 942, kind, "high", message)
    shown = f"Access-Control-Allow-Origin: {allow_origin}; Access-Control-Allow-Credentials: true"
    source = origin_src if origin_src is not None else Source("header", "Origin", req_origin or "")
    return emit(ctx, rule, "CORS response headers", shown, source, location=location,
                blockable=blockable and kind == "exploit", repeat=kind == "exploit")


def _jwt(ctx: RequestContext, status: int, location, blockable: bool,
         explicit_token: Optional[str] = None) -> Optional[dict]:
    if status < 200 or status >= 400:
        return None
    candidates = []
    if explicit_token is not None:
        candidates.append((Source("header", "Authorization", explicit_token), explicit_token))
    else:
        for src in ctx.sources:
            if (src.origin == "header" and src.name.lower() == "authorization") or src.origin == "cookie":
                if "eyJ" in src.value and src.value.count(".") >= 2:
                    candidates.append((src, src.value))
    for src, raw in candidates:
        alg = api_security.extract_jwt_algorithm(raw)
        if alg:
            from .. import cbom

            cbom.record_jwt(alg, location=location)
        verdict = api_security.classify_jwt(raw, status)
        if verdict is None:
            continue
        kind, message, summary = verdict
        rule = ("insecure-jwt", 347, kind, "high", message)
        # Never record the raw JWT bearer token or user claims in findings telemetry.
        redacted_src = Source(src.origin, src.name, f"<{summary}>")
        return emit(ctx, rule, "JWT authentication", summary, redacted_src, location=location,
                    blockable=blockable and kind == "exploit", repeat=kind == "exploit")
    return None
