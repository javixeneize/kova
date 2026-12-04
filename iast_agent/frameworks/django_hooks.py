"""Django: one request context per request, under WSGI and ASGI, with the request's values as sources.

Django turns exceptions from views into responses before they leave the handler, so blocking
works by teaching response_for_exception to answer IastBlocked with a 403.
"""

from __future__ import annotations

import functools
import json
from typing import List
from urllib.parse import urlsplit

from .. import frames, importhook, log, routes
from ..agent import config
from ..context import SKIP_HEADERS, RequestContext, Source, begin, end
from ..errors import IastBlocked
from ..sinks import responses
from . import decode_response_body, extract_body_sources, safe_hostname


def install() -> None:
    importhook.when_imported("django.core.handlers.base", _patch_handler)
    importhook.when_imported("django.core.handlers.exception", _patch_exceptions)


def _wrap_streaming(response, ctx: RequestContext) -> None:
    """Keep RequestContext active while Django iterates StreamingHttpResponse (sync or async)."""
    if getattr(response, "is_async", False):
        inner = response.streaming_content

        async def _aiter():
            token = begin(ctx)
            try:
                async for chunk in inner:
                    yield chunk
            finally:
                end(token, notify=False)

        response.streaming_content = _aiter()
    else:
        inner = response.streaming_content

        def _iter():
            token = begin(ctx)
            try:
                for chunk in inner:
                    yield chunk
            finally:
                end(token, notify=False)

        response.streaming_content = _iter()


def _close_response(response) -> None:
    close = getattr(response, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


def _patch_handler(module) -> None:
    handler = module.BaseHandler
    sync_original = handler.get_response
    if getattr(sync_original, "_iast_wrapped", False):
        return
    async_original = handler.get_response_async

    @functools.wraps(sync_original)
    def get_response(self, request):
        token, ctx = _begin(request)
        try:
            response = sync_original(self, request)
            if token is not None and _inspect(request, response):
                _close_response(response)
                return _forbidden()
            if ctx is not None and getattr(response, "streaming", False):
                _wrap_streaming(response, ctx)
            return response
        finally:
            if token is not None:
                end(token)

    @functools.wraps(async_original)
    async def get_response_async(self, request):
        token, ctx = _begin(request)
        try:
            response = await async_original(self, request)
            if token is not None and _inspect(request, response):
                _close_response(response)
                return _forbidden()
            if ctx is not None and getattr(response, "streaming", False):
                _wrap_streaming(response, ctx)
            return response
        finally:
            if token is not None:
                end(token)

    get_response._iast_wrapped = get_response_async._iast_wrapped = True
    handler.get_response = get_response
    handler.get_response_async = get_response_async


def _patch_exceptions(module) -> None:
    original = module.response_for_exception
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def response_for_exception(request, exc):
        if isinstance(exc, IastBlocked):
            return _forbidden()
        return original(request, exc)

    response_for_exception._iast_wrapped = True
    module.response_for_exception = response_for_exception


def _forbidden():
    from django.http import HttpResponseForbidden

    return HttpResponseForbidden("Request blocked by the IAST agent.\n", content_type="text/plain")


def _inspect(request, response) -> bool:
    """Check the view's response; True if it must be replaced."""
    try:
        content_type = (response.get("Content-Type") or "").lower()
        body = None
        if content_type.startswith("text/html") and not getattr(response, "streaming", False):
            try:
                body = decode_response_body(
                    response.content,
                    response.get("Content-Encoding", "") or "",
                    getattr(response, "charset", None) or "utf-8",
                )
            except Exception:
                body = None
        # Django keeps cookies apart from the headers until it sends the response, though views
        # may also set raw Set-Cookie headers directly. Preserve max-age=0 (falsy int).
        headers_list = list(response.items())
        cookies = [(name, {key: value for key, value in morsel.items()
                           if value != "" and value is not False and value is not None})
                   for name, morsel in response.cookies.items()]
        seen_names = {name for name, _ in cookies}
        for name, attrs in responses._set_cookies(headers_list):
            if name not in seen_names:
                cookies.append((name, attrs))
                seen_names.add(name)
        match = getattr(request, "resolver_match", None)
        return responses.inspect(
            response.status_code, headers_list, body,
            own_host=safe_hostname(request.META.get("HTTP_HOST", "")),
            secure=request.is_secure(),
            location=frames.code_location(match.func) if match is not None else None,
            cookies=cookies,
        )
    except Exception:
        log.exception("could not inspect the Django response")
        return False


def _begin(request):
    try:
        from django.urls import get_resolver

        routes.report_django(get_resolver(getattr(request, "urlconf", None)))
    except Exception:
        pass
    try:
        if not config().should_inspect_path(request.path):
            return None, None
        ctx = RequestContext(
            "django", request.method or "GET", request.path, lambda: _sources(request),
            stamp=lambda: (getattr(request, "resolver_match", None) is not None,
                           hasattr(request, "_post"), hasattr(request, "_files"), hasattr(request, "_body")),
            route=lambda: _route_template(request),
        )
        return begin(ctx), ctx
    except Exception:
        log.exception("could not open the IAST request context")
        return None, None


def _route_template(request):
    match = getattr(request, "resolver_match", None)
    route = getattr(match, "route", None) if match is not None else None
    if route:
        return "/" + route.lstrip("/")
    return None


def _sources(request) -> List[Source]:
    out: List[Source] = []
    try:
        for name, values in request.GET.lists():
            out.extend(Source("query", name, v) for v in values)
    except Exception:
        pass
    try:
        match = getattr(request, "resolver_match", None)
        if match is not None:
            for name, value in (match.kwargs or {}).items():
                out.append(Source("path", name, value if isinstance(value, str) else str(value)))
    except Exception:
        pass
    if hasattr(request, "_post"):  # only when the app already parsed the body
        try:
            for name, values in request._post.lists():
                out.extend(Source("form", name, v) for v in values)
        except Exception:
            pass
    if hasattr(request, "_files"):
        try:
            for name, uploads in request._files.lists():
                for upload in uploads:
                    filename = getattr(upload, "name", None)
                    if isinstance(filename, str) and filename:
                        out.append(Source("form", name, filename))
        except Exception:
            pass
    body = getattr(request, "_body", None)  # only when the app already read the body
    if body:
        try:
            content_type = (getattr(request, "content_type", "") or "").lower()
            out.extend(extract_body_sources(body, content_type))
        except Exception:
            pass
    try:
        for name, value in request.COOKIES.items():
            out.append(Source("cookie", name, value))
    except Exception:
        pass
    try:
        for name, value in request.headers.items():
            lowered = name.lower()
            if lowered not in SKIP_HEADERS and not lowered.startswith("sec-"):
                out.append(Source("header", name, value))
    except Exception:
        pass
    return out
