"""Optional built-in authentication for the Kova dashboard.

Disabled by default so local `kova-server` development has zero friction.
Enable with `--password` / `IAST_SERVER_PASSWORD` (and optional `--user` /
`IAST_SERVER_USER`).

Security properties:
- Opaque random 256-bit session tokens stored only as SHA-256 hashes in SQLite,
  allowing immediate server-side revocation on logout and automatic invalidation
  whenever the configured password or username changes.
- `HttpOnly`, `SameSite=Lax` cookies with automatic `Secure` detection behind
  HTTPS / `X-Forwarded-Proto: https` (or forced via `--secure-cookie`).
- Per-session CSRF tokens verified on every state-changing dashboard API request
  via `X-Kova-CSRF`.
- Constant-time credential verification supporting both plaintext passwords and
  pre-hashed `pbkdf2:sha256:<iterations>$<salt>$<hex>` values.
- Sliding-window brute-force rate limiting per client IP (`HTTP 429`).
- Agent telemetry endpoints (`POST /api/findings`, `POST /api/routes`,
  `POST /api/hits`, `GET /api/policy`) remain independently authenticated by
  `--token` (`Authorization: Bearer`) and are never blocked by dashboard login.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from typing import Dict, List, Optional, Tuple

COOKIE_NAME = "kova_session"
CSRF_HEADER = "X-Kova-CSRF"
DEFAULT_USERNAME = "admin"
DEFAULT_SESSION_TTL = 43200  # 12 hours
MIN_SESSION_TTL = 300        # 5 minutes
MAX_SESSION_TTL = 2592000    # 30 days

_MAX_FAILED_ATTEMPTS = 10
_RATE_WINDOW_SECONDS = 900   # 15 minutes
_MAX_TRACKED_IPS = 2048
_MIN_PBKDF2_ITERS = 100_000
_MAX_PBKDF2_ITERS = 5_000_000
_DEFAULT_PBKDF2_ITERS = 600_000


def hash_password(password: str, iterations: int = _DEFAULT_PBKDF2_ITERS) -> str:
    """Create a PBKDF2-HMAC-SHA256 string suitable for IAST_SERVER_PASSWORD."""
    iters = max(_MIN_PBKDF2_ITERS, min(int(iterations), _MAX_PBKDF2_ITERS))
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), iters)
    return f"pbkdf2:sha256:{iters}${salt}${dk.hex()}"


def _digest_equal(a: str, b: str) -> bool:
    """Constant-time string comparison that hides length differences."""
    da = hashlib.sha256(a.encode("utf-8")).digest()
    db = hashlib.sha256(b.encode("utf-8")).digest()
    return hmac.compare_digest(da, db)


def verify_password(configured: str, candidate: str) -> bool:
    """Verify `candidate` against either a plaintext password or a pbkdf2:sha256 hash."""
    if not isinstance(configured, str) or not isinstance(candidate, str) or not configured:
        return False
    if configured.startswith("pbkdf2:sha256:"):
        try:
            header, salt, expected_hex = configured.split("$", 2)
            iters = int(header.split(":", 2)[2])
            if iters < _MIN_PBKDF2_ITERS or iters > _MAX_PBKDF2_ITERS or not salt or not expected_hex:
                return False
            expected = bytes.fromhex(expected_hex)
            actual = hashlib.pbkdf2_hmac("sha256", candidate.encode("utf-8"), salt.encode("ascii"), iters)
            return hmac.compare_digest(actual, expected)
        except (ValueError, TypeError):
            return False
    return _digest_equal(configured, candidate)


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def credential_fingerprint(username: str, password: str) -> str:
    """Short fingerprint so rotating credentials invalidates prior sessions automatically."""
    return hashlib.sha256(f"kova-cred-v1:{username}:{password}".encode("utf-8")).hexdigest()[:32]


def clamp_ttl(value: Optional[int]) -> int:
    try:
        ttl = int(value) if value is not None else DEFAULT_SESSION_TTL
    except (TypeError, ValueError):
        ttl = DEFAULT_SESSION_TTL
    return max(MIN_SESSION_TTL, min(ttl, MAX_SESSION_TTL))


class LoginRateLimiter:
    """Thread-safe sliding-window rate limiter for failed dashboard login attempts."""

    def __init__(self, max_attempts: int = _MAX_FAILED_ATTEMPTS, window_seconds: int = _RATE_WINDOW_SECONDS):
        self._max_attempts = max(1, int(max_attempts))
        self._window = max(1, int(window_seconds))
        self._lock = threading.Lock()
        self._failures: Dict[str, List[float]] = {}

    def _prune(self, key: str, now: float) -> List[float]:
        cutoff = now - self._window
        recent = [ts for ts in self._failures.get(key, ()) if ts > cutoff]
        if recent:
            self._failures[key] = recent
        else:
            self._failures.pop(key, None)
        return recent

    def retry_after(self, key: str, now: Optional[float] = None) -> Optional[int]:
        now_ts = time.monotonic() if now is None else now
        with self._lock:
            recent = self._prune(key, now_ts)
            if len(recent) >= self._max_attempts:
                return max(1, int(self._window - (now_ts - recent[0])) + 1)
            return None

    def record_failure(self, key: str, now: Optional[float] = None) -> Optional[int]:
        now_ts = time.monotonic() if now is None else now
        with self._lock:
            if len(self._failures) >= _MAX_TRACKED_IPS and key not in self._failures:
                # Evict stale entries before accepting new keys.
                cutoff = now_ts - self._window
                self._failures = {
                    k: [t for t in v if t > cutoff]
                    for k, v in self._failures.items()
                }
                self._failures = {k: v for k, v in self._failures.items() if v}
                if len(self._failures) >= _MAX_TRACKED_IPS:
                    oldest_key = next(iter(self._failures))
                    self._failures.pop(oldest_key, None)
            recent = self._prune(key, now_ts)
            recent.append(now_ts)
            self._failures[key] = recent
            if len(recent) >= self._max_attempts:
                return max(1, int(self._window - (now_ts - recent[0])) + 1)
            return None

    def clear(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


class AuthManager:
    """Manages dashboard authentication, SQLite-backed sessions, CSRF tokens, and rate limiting."""

    def __init__(
        self,
        store,
        password: Optional[str] = None,
        username: Optional[str] = None,
        session_ttl: int = DEFAULT_SESSION_TTL,
        secure_cookie: Optional[bool] = None,
        public_url: str = "",
        max_attempts: int = _MAX_FAILED_ATTEMPTS,
        rate_window: int = _RATE_WINDOW_SECONDS,
    ):
        self._store = store
        self._password = (password or "").strip()
        self.username = (username or "").strip() or DEFAULT_USERNAME
        self.session_ttl = clamp_ttl(session_ttl)
        self._secure_cookie = secure_cookie
        self._public_url = (public_url or "").strip().lower()
        self._cred_fp = credential_fingerprint(self.username, self._password) if self._password else ""
        self.rate_limiter = LoginRateLimiter(max_attempts=max_attempts, window_seconds=rate_window)

    @property
    def enabled(self) -> bool:
        return bool(self._password)

    def should_set_secure_cookie(self, flask_request) -> bool:
        if self._secure_cookie is True:
            return True
        if self._secure_cookie is False:
            return False
        if flask_request.is_secure:
            return True
        forwarded = (flask_request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        if forwarded == "https":
            return True
        return self._public_url.startswith("https://")

    def login(self, username: str, password: str, client_ip: str) -> Tuple[Optional[dict], Optional[int]]:
        """Attempt login. Returns `(session_info, retry_after_seconds)`."""
        if not self.enabled:
            return None, None
        wait = self.rate_limiter.retry_after(client_ip)
        if wait is not None:
            return None, wait

        user_ok = _digest_equal(self.username, (username or "").strip())
        pass_ok = verify_password(self._password, password or "")
        if not (user_ok and pass_ok):
            retry = self.rate_limiter.record_failure(client_ip)
            return None, retry

        self.rate_limiter.clear(client_ip)
        raw_token = secrets.token_urlsafe(32)
        csrf_token = secrets.token_urlsafe(24)
        token_hash = hash_session_token(raw_token)
        expires_at = time.time() + self.session_ttl
        self._store.create_session(token_hash, self.username, csrf_token, self._cred_fp, expires_at)
        return {"raw_token": raw_token, "username": self.username, "csrf_token": csrf_token}, None

    def current_session(self, raw_token: Optional[str]) -> Optional[dict]:
        if not self.enabled or not raw_token or len(raw_token) > 256:
            return None
        row = self._store.get_session(hash_session_token(raw_token))
        if row is None:
            return None
        if not hmac.compare_digest(row["cred_fp"], self._cred_fp):
            self._store.delete_session(row["token_hash"])
            return None
        return {"username": row["username"], "csrf_token": row["csrf_token"]}

    def verify_csrf(self, session: dict, token: Optional[str]) -> bool:
        if not session or not token or not isinstance(token, str):
            return False
        return hmac.compare_digest(session["csrf_token"], token.strip())

    def logout(self, raw_token: Optional[str]) -> None:
        if raw_token and len(raw_token) <= 256:
            self._store.delete_session(hash_session_token(raw_token))
