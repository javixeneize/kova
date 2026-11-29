"""Fallback for WSGI apps that have no framework integration yet:

    from iast_agent.wsgi import IastMiddleware
    app = IastMiddleware(app)

It reads the query string, the cookies and the headers (not the body), and it buffers the
response so that code that runs while the body is produced is still inside the request.
"""

from __future__ import annotations

import sys
from typing import List
from urllib.parse import parse_qsl

from .context import SKIP_HEADERS, RequestContext, Source, begin, end
from .errors import IastBlocked
from .frameworks import parse_cookies


class IastMiddleware:
    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        ctx = RequestContext("wsgi", environ.get("REQUEST_METHOD", "GET"), environ.get("PATH_INFO", "/"),
                             lambda: _sources(environ))
        token = begin(ctx)
        try:
            result = self.app(environ, start_response)
            try:
                return list(result)
            finally:
                close = getattr(result, "close", None)
                if close is not None:
                    close()
        except IastBlocked:
            start_response("403 Forbidden", [("Content-Type", "text/plain; charset=utf-8")], sys.exc_info())
            return [b"Request blocked by the IAST agent.\n"]
        finally:
            end(token)


def _sources(environ) -> List[Source]:
    sources = [Source("query", k, v) for k, v in parse_qsl(environ.get("QUERY_STRING", ""), keep_blank_values=True)]
    cookie_header = environ.get("HTTP_COOKIE")
    if cookie_header:
        sources.extend(Source("cookie", name, value) for name, value in parse_cookies(cookie_header))
    for key, value in environ.items():
        if key.startswith("HTTP_") and isinstance(value, str):
            name = key[5:].replace("_", "-").lower()
            if name not in SKIP_HEADERS and not name.startswith("sec-"):
                sources.append(Source("header", name, value))
    return sources
