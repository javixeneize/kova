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

from .agent import config
from .context import SKIP_HEADERS, RequestContext, Source, begin, end
from .errors import IastBlocked
from .frameworks import parse_cookies


class _StreamingBody:
    """Streams a WSGI iterable without buffering the whole response in RAM while keeping
    RequestContext active until iteration finishes or close() is called."""

    def __init__(self, first_chunk, has_first: bool, iterator, close_fn, ctx: RequestContext, token):
        self._first = first_chunk
        self._has_first = has_first
        self._iterator = iterator
        self._close_fn = close_fn
        self._ctx = ctx
        self._token = token
        self._closed = False

    def __iter__(self):
        try:
            if self._has_first:
                self._has_first = False
                yield self._first
            for chunk in self._iterator:
                yield chunk
        finally:
            self.close()

    def close(self):
        if self._closed:
            return
        self._closed = True
        try:
            if callable(self._close_fn):
                self._close_fn()
        finally:
            end(self._token)


class IastMiddleware:
    def __init__(self, app):
        self.app = app

    def __call__(self, environ, start_response):
        path = environ.get("PATH_INFO", "/")
        if not config().should_inspect_path(path):
            return self.app(environ, start_response)
        ctx = RequestContext("wsgi", environ.get("REQUEST_METHOD", "GET"), path,
                             lambda: _sources(environ))
        token = begin(ctx)
        headers_sent = False

        def tracked_start(status, headers, exc_info=None):
            nonlocal headers_sent
            headers_sent = True
            return start_response(status, headers, exc_info)

        result = None
        handed_off = False
        try:
            result = self.app(environ, tracked_start)
            it = iter(result)
            try:
                first = next(it)
                has_first = True
            except StopIteration:
                first = b""
                has_first = False
            handed_off = True
            return _StreamingBody(first, has_first, it, getattr(result, "close", None), ctx, token)
        except IastBlocked:
            if result is not None:
                close = getattr(result, "close", None)
                if callable(close):
                    close()
            if not headers_sent:
                start_response("403 Forbidden", [("Content-Type", "text/plain; charset=utf-8")], sys.exc_info())
            else:
                start_response("403 Forbidden", [("Content-Type", "text/plain; charset=utf-8")], sys.exc_info())
            return [b"Request blocked by the IAST agent.\n"]
        finally:
            if not handed_off:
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
