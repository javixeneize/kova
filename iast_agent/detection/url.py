"""URLs: did a request value choose where the server connects, or where the browser is sent?"""

from __future__ import annotations

import ipaddress
from typing import Optional
from urllib.parse import urlsplit

INTERNAL = "internal"        # the server is sent to an internal address, or to a scheme other than http(s)
DESTINATION = "destination"  # the value chose the host the server connects to
OFFSITE = "offsite"          # the browser is redirected to another site, or to a script URL
TARGET = "target"            # the value chose where to redirect, on this site

_RANK = {None: 0, TARGET: 1, DESTINATION: 2, OFFSITE: 3, INTERNAL: 4}
_INTERNAL_NAMES = {"localhost", "metadata", "metadata.google.internal", "instance-data"}
_WEB_SCHEMES = {"http", "https"}
_SCRIPT_SCHEMES = {"javascript", "data", "vbscript"}
_CGNAT = ipaddress.ip_network("100.64.0.0/10")  # RFC 6598 shared space (includes cloud metadata 100.100.100.200)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")   # RFC 6052 IPv4-embedded IPv6 prefix


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def has_meta(value: str) -> bool:
    return "://" in value or value.startswith(("//", "/\\", "\\\\"))


def _safe_urlsplit(target: str):
    try:
        return urlsplit(target)
    except ValueError:
        return None


def _parse_legacy_ipv4(host: str) -> Optional[ipaddress.IPv4Address]:
    """Parse inet_aton shorthand/octal/hex IPv4 forms such as 127.1, 0177.0.0.1, 0x7f.1 or 2130706433."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or any(not p for p in parts):
        return None
    nums = []
    for part in parts:
        try:
            if part.startswith(("0x", "0X")):
                val = int(part, 16)
            elif len(part) > 1 and part.startswith("0") and all(c in "01234567" for c in part):
                val = int(part, 8)
            elif part.isdigit():
                val = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        if val < 0:
            return None
        nums.append(val)
    # In inet_aton, leading parts must be 0..255 and the last part holds the remaining bytes.
    if any(n > 0xFF for n in nums[:-1]):
        return None
    shift = 8 * (4 - len(nums))
    if nums[-1] >= (1 << (8 + shift)):
        return None
    value = nums[-1]
    for i, n in enumerate(nums[:-1]):
        value |= n << (8 * (3 - i))
    try:
        return ipaddress.IPv4Address(value)
    except ValueError:
        return None


def _is_internal_ip(ip) -> bool:
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return _is_internal_ip(ip.ipv4_mapped)
        if ip.sixtofour is not None and _is_internal_ip(ip.sixtofour):
            return True
        if ip.teredo is not None and any(_is_internal_ip(addr) for addr in ip.teredo):
            return True
        if ip in _NAT64:
            return _is_internal_ip(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return True
    return (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
            or ip.is_unspecified or ip.is_multicast)


def is_internal(host: str) -> bool:
    """A loopback, private, link-local, CGNAT or metadata address, written in any of the usual ways."""
    host = host.strip("[]").rstrip(".").lower()
    if not host:
        return False
    if host in _INTERNAL_NAMES or host.endswith((".localhost", ".internal", ".local")):
        return True
    try:
        return _is_internal_ip(ipaddress.ip_address(host))
    except ValueError:
        pass
    legacy = _parse_legacy_ipv4(host)
    if legacy is not None:
        return _is_internal_ip(legacy)
    return False


def _host_span(target: str, parts) -> Optional[tuple]:
    """(start, end) of the hostname inside `target`, or None if there is no netloc."""
    if not parts.netloc:
        return None
    scheme_sep = target.find("://")
    search_from = scheme_sep + 3 if scheme_sep != -1 else (2 if target.startswith("//") else 0)
    netloc_start = target.find(parts.netloc, search_from)
    if netloc_start == -1:
        return None
    netloc = parts.netloc
    at = netloc.rfind("@")
    host_offset = at + 1 if at != -1 else 0
    hostport = netloc[host_offset:]
    if hostport.startswith("["):
        close = hostport.find("]")
        host_len = close + 1 if close != -1 else len(hostport)
    else:
        colon = hostport.find(":")
        host_len = colon if colon != -1 else len(hostport)
    start = netloc_start + host_offset
    return start, start + host_len


def classify_fetch(target: str, value: str) -> Optional[str]:
    """How a value sits in a URL the server is about to fetch."""
    if not value or value not in target:
        return None
    parts = _safe_urlsplit(target)
    if parts is None:
        return None
    scheme = (parts.scheme or "").lower()
    unsafe = scheme not in _WEB_SCHEMES or is_internal(parts.hostname or "")
    # Full URL or scheme+delimiter from the request (covers file:///etc/passwd, gopher://..., etc.).
    if target.startswith(value) and ("://" in value or (scheme and scheme not in _WEB_SCHEMES and ":" in value)):
        return INTERNAL if unsafe else DESTINATION
    span = _host_span(target, parts)
    if span is None:
        return None
    host_start, host_end = span
    start = target.find(value)
    while start != -1:
        end = start + len(value)
        if start < host_end and end > host_start:
            before = target[start - 1] if start else ""
            after = target[end] if end < len(target) else ""
            if before in ("", "/", "@", ".", "[") and after in ("", "/", ":", ".", "?", "#", "]"):
                return INTERNAL if unsafe else DESTINATION
        start = target.find(value, start + 1)
    return None


def classify_redirect(location: str, value: str, own_host: str) -> Optional[str]:
    """How a value sits in a Location header. Matches at the start, or right after a fixed prefix
    such as '/' (e.g. redirect('/' + next) with '/evil.com' -> '//evil.com') or 'https://'."""
    if not value:
        return None
    loc = location.lstrip(" \t\r\n")
    val = value.lstrip(" \t\r\n") or value
    at_start = loc.startswith(val) or location.startswith(value)
    after_slash = not at_start and loc.startswith("/" + val) and loc.startswith(("//", "/\\"))
    after_scheme = False
    if not at_start and not after_slash:
        for prefix in ("http://", "https://", "//"):
            if loc.lower().startswith(prefix) and loc[len(prefix):].startswith(val):
                after_scheme = True
                break
    if not (at_start or after_slash or after_scheme):
        return None
    # WHATWG URL browsers treat backslashes as forward slashes in special schemes and scheme-relative URLs
    # (so https://evil.com\@ownhost.com navigates to evil.com, not ownhost.com).
    lowered = loc.lower()
    if lowered.startswith(("http://", "https://", "//", "/\\", "\\\\")):
        normalized = loc.replace("\\", "/")
    else:
        normalized = loc
    parts = _safe_urlsplit(normalized)
    if parts is None:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme in _SCRIPT_SCHEMES:
        return OFFSITE
    host = (parts.hostname or "").lower()
    if normalized.startswith("//") or parts.netloc:
        if not host or host != own_host.lower():
            return OFFSITE
        return TARGET
    return TARGET if at_start else None
