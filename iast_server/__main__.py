"""python -m iast_server (or kova-server): run the collector and the dashboard."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from typing import List, Optional

from . import __version__
from .app import create_app
from .auth import DEFAULT_SESSION_TTL, DEFAULT_USERNAME, hash_password
from .store import InvalidFinding

_LOCAL = ("127.0.0.1", "localhost", "::1")
_TRUTHY = {"1", "true", "yes", "on"}


def _env_bool(name: str) -> bool:
    return (os.environ.get(name) or "").strip().lower() in _TRUTHY


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="kova-server", description="Kova's collector and dashboard.")
    parser.add_argument("--host", default=os.environ.get("IAST_SERVER_HOST", "127.0.0.1"),
                        help="address to listen on (default: 127.0.0.1 or IAST_SERVER_HOST)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("IAST_SERVER_PORT", "8800")),
                        help="port (default: 8800 or IAST_SERVER_PORT)")
    parser.add_argument("--db", default=os.environ.get("IAST_SERVER_DB", "iast.db"), help="SQLite file (default: iast.db)")
    parser.add_argument("--token", default=os.environ.get("IAST_SERVER_TOKEN"),
                        help="token agents must send as 'Authorization: Bearer'; also read from IAST_SERVER_TOKEN")
    parser.add_argument("--allowed-host", action="append", default=[],
                        help="another Host name to accept, e.g. iast.example.internal (repeatable; also IAST_SERVER_ALLOWED_HOSTS)")
    parser.add_argument("--public-url", default=os.environ.get("IAST_SERVER_PUBLIC_URL", ""),
                        help="external dashboard URL for clickable links inside webhook alerts (also IAST_SERVER_PUBLIC_URL)")
    parser.add_argument("--webhook-url", default=os.environ.get("IAST_SERVER_WEBHOOK_URL", ""),
                        help="seed/sync a real-time alert webhook URL (Slack, Discord, Teams, or generic; also IAST_SERVER_WEBHOOK_URL)")
    parser.add_argument("--webhook-type", default=os.environ.get("IAST_SERVER_WEBHOOK_TYPE", "auto"),
                        help="webhook format: auto, slack, discord, teams, or generic (default: auto)")
    parser.add_argument("--webhook-secret", default=os.environ.get("IAST_SERVER_WEBHOOK_SECRET"),
                        help="HMAC-SHA256 signing secret for the seeded webhook (also IAST_SERVER_WEBHOOK_SECRET)")
    parser.add_argument("--webhook-min-severity", default=os.environ.get("IAST_SERVER_WEBHOOK_MIN_SEVERITY", "high"),
                        help="minimum severity for the seeded webhook: critical, high, medium, low (default: high)")
    parser.add_argument("--webhook-events", default=os.environ.get("IAST_SERVER_WEBHOOK_EVENTS", "finding.new,attack.exploited"),
                        help="comma-separated events for the seeded webhook (default: finding.new,attack.exploited)")
    parser.add_argument("--allow-private-webhooks", action="store_true",
                        default=_env_bool("IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS"),
                        help="allow webhooks targeting loopback/private network addresses (also IAST_SERVER_ALLOW_PRIVATE_WEBHOOKS=1)")
    parser.add_argument("--user", default=os.environ.get("IAST_SERVER_USER", DEFAULT_USERNAME),
                        help=f"dashboard login username when --password is set (default: {DEFAULT_USERNAME} or IAST_SERVER_USER)")
    parser.add_argument("--password", default=os.environ.get("IAST_SERVER_PASSWORD"),
                        help="enable built-in dashboard login (plaintext or pbkdf2:sha256:... hash; also IAST_SERVER_PASSWORD)")
    parser.add_argument("--session-ttl", type=int,
                        default=int(os.environ.get("IAST_SERVER_SESSION_TTL", str(DEFAULT_SESSION_TTL))),
                        help=f"dashboard login session lifetime in seconds (default: {DEFAULT_SESSION_TTL} or IAST_SERVER_SESSION_TTL)")
    parser.add_argument("--secure-cookie", action="store_true",
                        default=_env_bool("IAST_SERVER_SECURE_COOKIE"),
                        help="always set the Secure attribute on dashboard session cookies (also IAST_SERVER_SECURE_COOKIE=1)")
    parser.add_argument("--hash-password", action="store_true",
                        help="prompt for a password, print a PBKDF2-SHA256 hash for IAST_SERVER_PASSWORD, and exit")
    args = parser.parse_args(argv)

    if args.hash_password:
        pw = getpass.getpass("Password to hash: ")
        if not pw:
            sys.stderr.write("kova-server: password must not be empty.\n")
            return 2
        print(hash_password(pw))
        return 0

    env_hosts = [h.strip() for h in os.environ.get("IAST_SERVER_ALLOWED_HOSTS", "").split(",") if h.strip()]
    allowed_hosts = list(args.allowed_host) + env_hosts

    if args.host not in _LOCAL:
        if not args.token:
            sys.stderr.write("kova-server: without --token, anyone who reaches this port can send findings.\n")
        if not (args.password or "").strip():
            sys.stderr.write("kova-server: --token only protects agent ingestion; set --password / IAST_SERVER_PASSWORD or put the dashboard behind an authenticating reverse proxy.\n")
        if not allowed_hosts:
            sys.stderr.write("kova-server: add --allowed-host with the name people will use to open the dashboard.\n")

    env_webhook = None
    if (args.webhook_url or "").strip():
        env_webhook = {
            "url": args.webhook_url.strip(),
            "kind": (args.webhook_type or "auto").strip().lower(),
            "secret": args.webhook_secret,
            "min_severity": (args.webhook_min_severity or "high").strip().lower(),
            "events": [e.strip() for e in (args.webhook_events or "").split(",") if e.strip()],
            "enabled": True,
        }

    from werkzeug.serving import run_simple

    try:
        app = create_app(
            args.db,
            token=args.token,
            allowed_hosts=allowed_hosts,
            public_url=args.public_url,
            allow_private_webhooks=args.allow_private_webhooks,
            env_webhook=env_webhook,
            auth_password=args.password,
            auth_user=args.user,
            session_ttl=args.session_ttl,
            secure_cookie=True if args.secure_cookie else None,
        )
    except InvalidFinding as exc:
        sys.stderr.write(f"kova-server: invalid webhook configuration: {exc}\n")
        return 2

    shown = "localhost" if args.host in _LOCAL else args.host
    auth_note = f", dashboard login: {app.extensions['iast_auth'].username}" if app.extensions["iast_auth"].enabled else ""
    print(f"Kova {__version__} on http://{shown}:{args.port} (database: {os.path.abspath(args.db)}{auth_note})",
          flush=True)
    try:
        run_simple(args.host, args.port, app, threaded=True)
    finally:
        app.extensions["iast_pulse"].stop()
        app.extensions["iast_webhooks"].stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
