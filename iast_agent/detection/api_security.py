"""Modern API security detectors: dangerous CORS reflection and insecure JWT acceptance.

Zero third-party dependencies: uses only Python stdlib (base64, hashlib, hmac, ipaddress, json, urllib.parse).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import threading
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

_TWO_LABEL_TLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "edu.au",
    "com.br", "net.br", "org.br",
    "co.jp", "ne.jp", "or.jp",
    "co.nz", "co.in", "com.mx", "com.es", "com.ar",
})

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

_WEAK_JWT_SECRETS = (
    "secret",
    "secret123",
    "password",
    "123456",
    "changeme",
    "jwt_secret",
    "jwt-secret",
    "supersecret",
    "mysecret",
    "default",
    "test",
    "admin",
    "dev",
    "your-256-bit-secret",
    "shhhhh",
)

_HMAC_ALGS = {
    "HS256": hashlib.sha256,
    "HS384": hashlib.sha384,
    "HS512": hashlib.sha512,
}

_MAX_JWT_LEN = 16 * 1024
_MAX_CACHE_ENTRIES = 2048
_weak_cache_lock = threading.Lock()
_weak_cache: Dict[str, bool] = {}


def _strip_host_port(raw: str) -> str:
    host = (raw or "").strip().lower()
    if not host:
        return ""
    if "://" in host:
        try:
            return (urlsplit(host).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    if host.startswith("["):
        end = host.find("]")
        return host[1:end].lower() if end > 0 else host
    if host.count(":") == 1:
        host = host.rsplit(":", 1)[0]
    return host.rstrip(".")


def _origin_hostname(origin: str) -> str:
    raw = (origin or "").strip()
    if not raw or raw.lower() == "null":
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return ""
    if (parsed.scheme or "").lower() not in ("http", "https"):
        return ""
    return (parsed.hostname or "").lower().rstrip(".")


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _registrable_site(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) < 2:
        return ""
    last_two = f"{parts[-2]}.{parts[-1]}"
    if last_two in _TWO_LABEL_TLDS and len(parts) >= 3:
        return f"{parts[-3]}.{last_two}"
    return last_two


def is_same_site(origin: str, own_host: str) -> bool:
    """Return True if `origin` belongs to the same host, loopback dev pair, or registrable site."""
    orig_host = _origin_hostname(origin)
    own = _strip_host_port(own_host)
    if not orig_host or not own:
        return False
    if orig_host == own:
        return True
    if orig_host in _LOOPBACK_HOSTS and own in _LOOPBACK_HOSTS:
        return True
    if _is_ip_literal(orig_host) or _is_ip_literal(own):
        return False
    site_orig = _registrable_site(orig_host)
    site_own = _registrable_site(own)
    return bool(site_orig and site_own and site_orig == site_own)


def classify_cors(origin: str, own_host: str, allow_origin: str,
                  allow_credentials: bool) -> Optional[Tuple[str, str]]:
    """Classify a response's CORS headers. Returns (kind, message) or None."""
    if not allow_credentials:
        return None
    acao = (allow_origin or "").strip()
    if not acao:
        return None
    if acao == "*":
        return (
            "vulnerable",
            "CORS sets wildcard '*' alongside Access-Control-Allow-Credentials: true",
        )
    if acao.lower() == "null":
        return (
            "exploit",
            "CORS allows the 'null' origin with Access-Control-Allow-Credentials: true",
        )
    req_orig = (origin or "").strip()
    if req_orig and acao.lower() == req_orig.lower():
        if not is_same_site(req_orig, own_host):
            return (
                "exploit",
                "CORS reflected an untrusted cross-site Origin header with Access-Control-Allow-Credentials: true",
            )
    return None


def extract_jwt_candidate(raw: str) -> Optional[str]:
    """Return a compact JWS string (`a.b.c` starting with `eyJ`) from a header/cookie value, else None."""
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if len(val) > _MAX_JWT_LEN:
        return None
    if len(val) >= 7 and val[:7].lower() == "bearer ":
        val = val[7:].strip()
    if not val.startswith("eyJ"):
        return None
    parts = val.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1]:
        return None
    return val


def _b64url_decode(segment: str) -> Optional[bytes]:
    if not segment or len(segment) > 8192:
        return None
    pad = "=" * ((4 - len(segment) % 4) % 4)
    try:
        return base64.urlsafe_b64decode((segment + pad).encode("ascii"))
    except Exception:
        return None


def _is_dangerous_kid(kid: str) -> bool:
    if not kid:
        return False
    low = kid.lower()
    if ".." in kid or kid.startswith("/") or kid.startswith("\\"):
        return True
    if any(tok in low for tok in ("'", '"', ";", "--", "union ", "/dev/null", "/etc/")):
        return True
    return False


def _matches_weak_secret(alg: str, signing_input: str, sig_b64: str) -> bool:
    digest_fn = _HMAC_ALGS.get(alg)
    if digest_fn is None:
        return False
    sig_bytes = _b64url_decode(sig_b64)
    if not sig_bytes:
        return False
    cache_key = f"{alg}:{sig_b64}:{hashlib.sha256(signing_input.encode('ascii', 'ignore')).hexdigest()[:16]}"
    with _weak_cache_lock:
        cached = _weak_cache.get(cache_key)
        if cached is not None:
            return cached

    data = signing_input.encode("ascii", "ignore")
    matched = False
    for secret in _WEAK_JWT_SECRETS:
        expected = hmac.new(secret.encode("utf-8"), data, digest_fn).digest()
        if hmac.compare_digest(expected, sig_bytes):
            matched = True
            break

    with _weak_cache_lock:
        if len(_weak_cache) >= _MAX_CACHE_ENTRIES:
            _weak_cache.clear()
        _weak_cache[cache_key] = matched
    return matched


def extract_jwt_algorithm(raw_token: str) -> Optional[str]:
    """Return the JWT header `alg` string from a compact JWS candidate, else None."""
    token = extract_jwt_candidate(raw_token)
    if token is None:
        return None
    h_b64 = token.split(".", 1)[0]
    header_bytes = _b64url_decode(h_b64)
    if not header_bytes:
        return None
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(header, dict):
        return None
    alg_raw = header.get("alg")
    if alg_raw is None:
        return None
    alg = str(alg_raw).strip()
    return alg or None


def classify_jwt(raw_token: str, status: int) -> Optional[Tuple[str, str, str]]:
    """Inspect a JWT presented by a request when the server accepted it (HTTP 2xx/3xx).

    Returns `(kind, message, safe_summary)` or None. Never includes raw tokens or payload PII.
    """
    if status < 200 or status >= 400:
        return None
    token = extract_jwt_candidate(raw_token)
    if token is None:
        return None
    h_b64, p_b64, s_b64 = token.split(".")
    header_bytes = _b64url_decode(h_b64)
    if not header_bytes:
        return None
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception:
        return None
    if not isinstance(header, dict):
        return None
    alg_raw = header.get("alg")
    if alg_raw is None:
        return None
    alg = str(alg_raw).strip()
    alg_lower = alg.lower()
    alg_upper = alg.upper()

    if alg_lower == "none":
        return (
            "exploit",
            "Application accepted an unsigned JWT with alg='none'",
            f"JWT alg={alg} (unsigned)",
        )
    if not s_b64:
        return (
            "exploit",
            f"Application accepted an unsigned JWT with empty signature (alg={alg})",
            f"JWT alg={alg} (empty signature)",
        )
    if isinstance(header.get("jwk"), dict):
        return (
            "exploit",
            "Application accepted a JWT carrying an attacker-controlled 'jwk' header",
            f"JWT alg={alg} (embedded jwk)",
        )
    for key_hdr in ("jku", "x5u"):
        val = header.get(key_hdr)
        if isinstance(val, str) and val.strip():
            return (
                "exploit",
                f"Application accepted a JWT specifying a remote '{key_hdr}' key URL",
                f"JWT alg={alg} ({key_hdr} header)",
            )
    kid = header.get("kid")
    if isinstance(kid, str) and _is_dangerous_kid(kid):
        return (
            "exploit",
            "Application accepted a JWT with an injection payload in the 'kid' header",
            f"JWT alg={alg} (unsafe kid)",
        )
    if alg_upper in _HMAC_ALGS and _matches_weak_secret(alg_upper, f"{h_b64}.{p_b64}", s_b64):
        return (
            "vulnerable",
            f"Application accepted a {alg_upper} JWT signed with a well-known weak secret",
            f"JWT alg={alg_upper} (weak HMAC secret)",
        )
    return None
