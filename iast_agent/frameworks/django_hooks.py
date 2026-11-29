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
from ..context import SKIP_HEADERS, RequestContext, Source, begin, end
from ..errors import IastBlocked
from ..sinks import responses
from . import body_source, is_xml, walk_json


def install() -> None:
    importhook.when_imported("django.core.handlers.base", _patch_handler)
    importhook.when_imported("django.core.handlers.exception", _patch_exceptions)


def _patch_handler(module) -> None:
    handler = module.BaseHandler
    sync_original = handler.get_response
    if getattr(sync_original, "_iast_wrapped", False):
        return
    async_original = handler.get_response_async

    @functools.wraps(sync_original)
    def get_response(self, request):
        token = _begin(request)
        try:
            response = sync_original(self, request)
            return _forbidden() if token is not None and _inspect(request, response) else response
        finally:
            if token is not None:
                end(token)

    @functools.wraps(async_original)
    async def get_response_async(self, request):
        token = _begin(request)
        try:
            response = await async_original(self, request)
            return _forbidden() if token is not None and _inspect(request, response) else response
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
            body = response.content.decode(getattr(response, "charset", None) or "utf-8", "replace")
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
            own_host=urlsplit("//" + request.META.get("HTTP_HOST", "")).hostname or "",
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
        ctx = RequestContext(
            "django", request.method or "GET", request.path, lambda: _sources(request),
            stamp=lambda: (getattr(request, "resolver_match", None) is not None,
                           hasattr(request, "_post"), hasattr(request, "_body")),
            route=lambda: _route_template(request),
        )
        return begin(ctx)
    except Exception:
        log.exception("could not open the IAST request context")
        return None


def _route_template(request):
    match = getattr(request, "resolver_match", None)
    route = getattr(match, "route", None) if match is not None else None
    if route:
        return "/" + route.lstrip("/")
    return None


def _sources(request) -> List[Source]:
    out: List[Source] = []
    for name, values in request.GET.lists():
        out.extend(Source("query", name, v) for v in values)
    match = getattr(request, "resolver_match", None)
    if match is not None:
        for name, value in (match.kwargs or {}).items():
            out.append(Source("path", name, value if isinstance(value, str) else str(value)))
    if hasattr(request, "_post"):  # only when the app already parsed the body
        for name, values in request._post.lists():
            out.extend(Source("form", name, v) for v in values)
    body = getattr(request, "_body", None)  # only when the app already read the body
    content_type = (getattr(request, "content_type", "") or "").lower()
    if body and (content_type == "application/json" or content_type.endswith("+json")):
        try:
            out.extend(Source("json", name, v) for name, v in walk_json(json.loads(body)))
        except ValueError:
            pass
    elif body and is_xml(content_type):
        out.append(body_source(body))
    for name, value in request.COOKIES.items():
        out.append(Source("cookie", name, value))
    for name, value in request.headers.items():
        lowered = name.lower()
        if lowered not in SKIP_HEADERS and not lowered.startswith("sec-"):
            out.append(Source("header", name, value))
    return out
