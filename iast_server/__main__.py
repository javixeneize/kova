"""python -m iast_server (or kova-server): run the collector and the dashboard."""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

from . import __version__
from .app import create_app

_LOCAL = ("127.0.0.1", "localhost", "::1")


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
    args = parser.parse_args(argv)

    env_hosts = [h.strip() for h in os.environ.get("IAST_SERVER_ALLOWED_HOSTS", "").split(",") if h.strip()]
    allowed_hosts = list(args.allowed_host) + env_hosts

    if args.host not in _LOCAL:
        if not args.token:
            sys.stderr.write("kova-server: without --token, anyone who reaches this port can send findings.\n")
        sys.stderr.write("kova-server: --token only protects agent ingestion; put the dashboard behind auth/reverse proxy.\n")
        if not allowed_hosts:
            sys.stderr.write("kova-server: add --allowed-host with the name people will use to open the dashboard.\n")

    from werkzeug.serving import run_simple

    app = create_app(args.db, token=args.token, allowed_hosts=allowed_hosts)
    shown = "localhost" if args.host in _LOCAL else args.host
    print(f"Kova {__version__} on http://{shown}:{args.port} (database: {os.path.abspath(args.db)})",
          flush=True)
    try:
        run_simple(args.host, args.port, app, threaded=True)
    finally:
        app.extensions["iast_pulse"].stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
