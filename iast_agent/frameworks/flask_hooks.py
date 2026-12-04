"""Flask: one request context per request, with the request's values as taint sources."""

from __future__ import annotations

import functools
import json
from typing import List
from urllib.parse import urlsplit

from .. import frames, importhook, log, routes
from ..agent import config
from ..context import SKIP_HEADERS, RequestContext, Source, begin, current, end
from ..errors import IastBlocked
from ..sinks import responses
from . import decode_response_body, extract_body_sources, safe_hostname, walk_json


def install() -> None:
    importhook.when_imported("flask", _patch)


def _wrap_stream(response, ctx: RequestContext):
    """Keep RequestContext active while a streaming Flask response yields its chunks."""
    inner = response.response

    class _CtxStream:
        def __iter__(self):
            token = begin(ctx)
            try:
                for chunk in inner:
                    yield chunk
            finally:
                end(token, notify=False)

        def close(self):
            close = getattr(inner, "close", None)
            if callable(close):
                close()

    response.response = _CtxStream()


def _patch(flask) -> None:
    app_class = flask.Flask
    original = app_class.full_dispatch_request
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def full_dispatch_request(self, *args, **kwargs):
        routes.report_flask(self)
        try:
            excluded = not config().should_inspect_path(flask.request.path)
        except Exception:
            excluded = False
        if excluded:
            return original(self, *args, **kwargs)
        token = None
        ctx = None
        try:
            request = flask.request
            ctx = RequestContext(
                "flask", request.method, request.path, _sources, stamp=_stamp, route=_route_template,
            )
            token = begin(ctx)
        except Exception:
            log.exception("could not open the IAST request context")
        try:
            response = original(self, *args, **kwargs)
            if token is not None and _inspect(self, response):
                return _blocked(self)
            if ctx is not None and getattr(response, "is_streamed", False) and not getattr(response, "direct_passthrough", False):
                _wrap_stream(response, ctx)
            return response
        except IastBlocked:
            # Flask re-raises errors that have no handler: answer 403 instead of 500.
            return _blocked(self)
        finally:
            if token is not None:
                end(token)

    full_dispatch_request._iast_wrapped = True
    app_class.full_dispatch_request = full_dispatch_request

    orig_handle = app_class.handle_user_exception
    if not getattr(orig_handle, "_iast_wrapped", False):
        @functools.wraps(orig_handle)
        def handle_user_exception(self, e):
            if isinstance(e, IastBlocked):
                raise
            return orig_handle(self, e)

        handle_user_exception._iast_wrapped = True
        app_class.handle_user_exception = handle_user_exception


def _route_template():
    import flask

    rule = getattr(flask.request, "url_rule", None)
    return rule.rule if rule is not None and getattr(rule, "rule", None) else None


def _stamp():
    import flask

    state = flask.request._get_current_object().__dict__
    return "form" in state, "files" in state, "_cached_data" in state, "_cached_json" in state


def _blocked(app):
    return app.make_response(("Request blocked by the IAST agent.\n", 403))


def _inspect(app, response) -> bool:
    """Check the view's response; True if it must be replaced."""
    try:
        import flask

        req = flask.request
        body = None
        if response.mimetype == "text/html" and not response.is_streamed and not response.direct_passthrough:
            try:
                raw = response.get_data(as_text=False)
                body = decode_response_body(raw, response.headers.get("Content-Encoding", ""),
                                            getattr(response, "charset", None) or "utf-8")
            except Exception:
                body = None
        view = app.view_functions.get(req.endpoint) if req.endpoint else None
        return responses.inspect(
            response.status_code, list(response.headers.items()), body,
            own_host=safe_hostname(req.host), secure=req.is_secure,
            location=frames.code_location(view) if view is not None else None,
        )
    except Exception:
        log.exception("could not inspect the Flask response")
        return False


def _sources() -> List[Source]:
    import flask

    req = flask.request._get_current_object()
    out: List[Source] = []
    try:
        for name, values in req.args.lists():
            out.extend(Source("query", name, v) for v in values)
    except Exception:
        pass
    try:
        for name, value in (req.view_args or {}).items():
            out.append(Source("path", name, value if isinstance(value, str) else str(value)))
    except Exception:
        pass
    if "form" in req.__dict__:  # only when the app already read the body
        try:
            for name, values in req.form.lists():
                out.extend(Source("form", name, v) for v in values)
        except Exception:
            pass
    if "files" in req.__dict__:
        try:
            for name, uploads in req.files.lists():
                for upload in uploads:
                    filename = getattr(upload, "filename", None)
                    if isinstance(filename, str) and filename:
                        out.append(Source("form", name, filename))
        except Exception:
            pass
    if "_cached_json" in req.__dict__:  # only when the app already parsed JSON
        try:
            parsed = req.get_json(silent=True)
            if parsed is not None:
                out.extend(Source("json", name, v) for name, v in walk_json(parsed))
        except Exception:
            pass
    elif "_cached_data" in req.__dict__:  # app read raw body bytes
        try:
            out.extend(extract_body_sources(req.__dict__["_cached_data"], req.mimetype or ""))
        except Exception:
            pass
    try:
        for name, value in req.cookies.items():
            out.append(Source("cookie", name, value))
    except Exception:
        pass
    try:
        for name, value in req.headers.items():
            lowered = name.lower()
            if lowered not in SKIP_HEADERS and not lowered.startswith("sec-"):
                out.append(Source("header", name, value))
    except Exception:
        pass
    return out
