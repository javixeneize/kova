"""Starlette and FastAPI (ASGI): one request context per HTTP request, with the request's values as sources.

The body is copied as the app reads it, by wrapping `receive`, so the agent never reads it first.
Blocking adds an IastBlocked handler to Starlette's ExceptionMiddleware, which FastAPI also uses.
"""

from __future__ import annotations

import functools
import json
from typing import List
from urllib.parse import parse_qsl, urlsplit

from .. import frames, importhook, log, routes
from ..agent import config
from ..context import SKIP_HEADERS, RequestContext, Source, begin, current, end
from ..errors import IastBlocked
from ..sinks import responses
from . import decode_response_body, extract_body_sources, parse_cookies, parse_multipart, safe_hostname

_MAX_BODY = 1024 * 1024


def install() -> None:
    importhook.when_imported("starlette.applications", _patch_app)
    importhook.when_imported("starlette.middleware.exceptions", _patch_exception_middleware)
    importhook.when_imported("starlette.middleware.errors", _patch_error_middleware)


def _patch_app(module) -> None:
    app_class = module.Starlette
    original = app_class.__call__
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    async def __call__(self, scope, receive, send):
        # Mounted sub-applications keep the context of the outer request.
        if scope.get("type") != "http" or current() is not None:
            return await original(self, scope, receive, send)
        routes.report_starlette(self)
        if not config().should_inspect_path(scope.get("path", "/")):
            return await original(self, scope, receive, send)
        body = _Body()
        reply = None
        token = None
        try:
            ctx = RequestContext(
                "starlette", scope.get("method", "GET"), scope.get("path", "/"),
                lambda: _sources(scope, body),
                stamp=lambda: (tuple(sorted((scope.get("path_params") or {}).items())), body.complete),
                route=lambda: _route_template(scope),
            )
            token = begin(ctx)
            receive = body.wrap(receive)
            reply = _Reply(send, scope)
            send = reply.send
        except Exception:
            log.exception("could not open the IAST request context")
        try:
            return await original(self, scope, receive, send)
        except IastBlocked:
            if reply is not None and not reply.started:
                await reply.send_blocked()
                return
            raise
        finally:
            if token is not None:
                end(token)

    __call__._iast_wrapped = True
    app_class.__call__ = __call__


def _patch_exception_middleware(module) -> None:
    middleware = module.ExceptionMiddleware
    original = middleware.__init__
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def __init__(self, *args, **kwargs):
        original(self, *args, **kwargs)
        try:
            self.add_exception_handler(IastBlocked, _blocked)
        except Exception:
            log.exception("could not add the IAST handler to ExceptionMiddleware")

    __init__._iast_wrapped = True
    middleware.__init__ = __init__


def _patch_error_middleware(module) -> None:
    """Catch IastBlocked raised in middleware sitting outside ExceptionMiddleware."""
    middleware = getattr(module, "ServerErrorMiddleware", None)
    if middleware is None:
        return
    original = middleware.__init__
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def __init__(self, *args, **kwargs):
        original(self, *args, **kwargs)
        inner = self.app

        async def wrapped_app(scope, receive, send):
            if scope.get("type") != "http":
                return await inner(scope, receive, send)
            started = False

            async def tracked_send(message):
                nonlocal started
                if message.get("type") == "http.response.start":
                    started = True
                await send(message)

            try:
                await inner(scope, receive, tracked_send)
            except IastBlocked:
                if not started:
                    response = await _blocked(None, None)
                    await response(scope, receive, send)
                    return
                raise

        self.app = wrapped_app

    __init__._iast_wrapped = True
    middleware.__init__ = __init__


async def _blocked(request, exc):
    from starlette.responses import PlainTextResponse

    return PlainTextResponse("Request blocked by the IAST agent.\n", status_code=403)


class _Body:
    """A copy of the request body, taken while the app reads it."""

    __slots__ = ("chunks", "size", "complete", "overflow")

    def __init__(self):
        self.chunks: List[bytes] = []
        self.size = 0
        self.complete = False
        self.overflow = False

    def wrap(self, receive):
        async def wrapped():
            message = await receive()
            if message.get("type") == "http.request" and not self.complete:
                chunk = message.get("body", b"")
                if chunk and not self.overflow:
                    if self.size + len(chunk) <= _MAX_BODY:
                        self.chunks.append(chunk)
                        self.size += len(chunk)
                    else:
                        self.overflow = True
                        self.chunks.clear()
                if not message.get("more_body", False):
                    self.complete = True
            return message

        return wrapped

    def data(self) -> bytes:
        return b"".join(self.chunks) if self.complete and not self.overflow else b""


class _Reply:
    """Looks at the response on its way out. An unsafe redirect is replaced by a 403 in block mode;
    reflected markup is only reported, because by the time the body is complete it has been sent."""

    def __init__(self, send, scope: dict):
        self._send = send
        self._scope = scope
        self._status = 0
        self._html = False
        self._content_encoding = ""
        self._chunks: List[bytes] = []
        self._size = 0
        self._overflow = False
        self._dropping = False
        self.started = False

    def _where(self):
        host = next((v.decode("latin-1") for k, v in self._scope.get("headers") or [] if k.lower() == b"host"), "")
        endpoint = self._scope.get("endpoint")
        location = frames.code_location(endpoint) if endpoint is not None else None
        return safe_hostname(host), self._scope.get("scheme") == "https", location

    async def send_blocked(self):
        self._dropping = True
        self.started = True
        is_head = (self._scope.get("method") or "").upper() == "HEAD"
        body_bytes = b"" if is_head else b"Request blocked by the IAST agent.\n"
        await self._send({"type": "http.response.start", "status": 403,
                          "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                                      (b"content-length", str(len(body_bytes)).encode("ascii"))]})
        await self._send({"type": "http.response.body", "body": body_bytes})

    async def send(self, message):
        if self._dropping:
            return
        kind = message.get("type")
        if kind == "http.response.start":
            blocked = False
            try:
                self._status = message.get("status", 0)
                headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in message.get("headers") or []]
                content_type = next((v for k, v in headers if k.lower() == "content-type"), "")
                self._content_encoding = next((v for k, v in headers if k.lower() == "content-encoding"), "")
                self._html = content_type.lower().startswith("text/html")
                own_host, secure, location = self._where()
                blocked = responses.inspect(self._status, headers, None, own_host, secure, location)
            except Exception:
                log.exception("could not inspect the Starlette response headers")
            if blocked:
                await self.send_blocked()
                return
            self.started = True
        elif kind == "http.response.body" and self._html:
            try:
                chunk = message.get("body", b"")
                if chunk and not self._overflow:
                    if self._size + len(chunk) <= _MAX_BODY:
                        self._chunks.append(chunk)
                        self._size += len(chunk)
                    else:
                        self._overflow = True
                        self._chunks.clear()
                if not message.get("more_body", False):
                    raw = b"".join(self._chunks)
                    self._chunks.clear()
                    if raw and not self._overflow:
                        own_host, secure, location = self._where()
                        text = decode_response_body(raw, self._content_encoding, "utf-8")
                        if text:
                            responses.inspect(self._status, [], text, own_host, secure, location, blockable=False)
            except Exception:
                log.exception("could not inspect the Starlette response body")
        await self._send(message)


def _route_template(scope: dict):
    route = scope.get("route")
    tpl = getattr(route, "path", None) if route is not None else None
    if not tpl:
        return None
    root = (scope.get("root_path") or "").rstrip("/")
    return f"{root}/{tpl.lstrip('/')}" if root else tpl


def _sources(scope: dict, body: _Body) -> List[Source]:
    out: List[Source] = []
    try:
        query = scope.get("query_string", b"").decode("latin-1")
        out.extend(Source("query", k, v) for k, v in parse_qsl(query, keep_blank_values=True))
    except Exception:
        pass
    try:
        for name, value in (scope.get("path_params") or {}).items():
            out.append(Source("path", str(name), value if isinstance(value, str) else str(value)))
    except Exception:
        pass
    headers = {}
    cookie_headers: List[str] = []
    try:
        for raw_name, raw_value in scope.get("headers") or []:
            name, value = raw_name.decode("latin-1").lower(), raw_value.decode("latin-1")
            if name == "cookie":
                cookie_headers.append(value)
            else:
                headers.setdefault(name, value)  # Starlette Headers.get() is first-header-wins
            if name not in SKIP_HEADERS and not name.startswith("sec-"):
                out.append(Source("header", name, value))
    except Exception:
        pass
    if cookie_headers:
        try:
            for name, value in parse_cookies("; ".join(cookie_headers)):
                out.append(Source("cookie", name, value))
        except Exception:
            pass
    data = body.data()
    if data:
        try:
            raw_ct = headers.get("content-type", "")
            content_type = raw_ct.split(";")[0].strip().lower()
            if content_type == "application/x-www-form-urlencoded":
                text = data.decode("utf-8", "replace")
                out.extend(Source("form", k, v) for k, v in parse_qsl(text, keep_blank_values=True))
            elif content_type == "multipart/form-data":
                out.extend(Source("form", k, v) for k, v in parse_multipart(raw_ct, data))
            else:
                out.extend(extract_body_sources(data, raw_ct))
        except Exception:
            pass
    return out
