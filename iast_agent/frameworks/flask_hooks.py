"""Flask: one request context per request, with the request's values as taint sources."""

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
    importhook.when_imported("flask", _patch)


def _patch(flask) -> None:
    app_class = flask.Flask
    original = app_class.full_dispatch_request
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def full_dispatch_request(self, *args, **kwargs):
        routes.report_flask(self)
        token = None
        try:
            request = flask.request
            token = begin(RequestContext(
                "flask", request.method, request.path, _sources, stamp=_stamp, route=_route_template,
            ))
        except Exception:
            log.exception("could not open the IAST request context")
        try:
            response = original(self, *args, **kwargs)
            if token is not None and _inspect(self, response):
                return _blocked(self)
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
    return "form" in state, "_cached_data" in state, "_cached_json" in state  # body already read/parsed by app


def _blocked(app):
    return app.make_response(("Request blocked by the IAST agent.\n", 403))


def _inspect(app, response) -> bool:
    """Check the view's response; True if it must be replaced."""
    try:
        import flask

        req = flask.request
        body = None
        if response.mimetype == "text/html" and not response.is_streamed and not response.direct_passthrough:
            body = response.get_data(as_text=True)
        view = app.view_functions.get(req.endpoint) if req.endpoint else None
        return responses.inspect(
            response.status_code, list(response.headers.items()), body,
            own_host=urlsplit("//" + req.host).hostname or "", secure=req.is_secure,
            location=frames.code_location(view) if view is not None else None,
        )
    except Exception:
        log.exception("could not inspect the Flask response")
        return False


def _sources() -> List[Source]:
    import flask

    req = flask.request._get_current_object()
    out: List[Source] = []
    for name, values in req.args.lists():
        out.extend(Source("query", name, v) for v in values)
    for name, value in (req.view_args or {}).items():
        out.append(Source("path", name, value if isinstance(value, str) else str(value)))
    if "form" in req.__dict__:  # only when the app already read the body
        for name, values in req.form.lists():
            out.extend(Source("form", name, v) for v in values)
    if "_cached_json" in req.__dict__:  # only when the app already parsed JSON
        out.extend(Source("json", name, v) for name, v in walk_json(req.get_json(silent=True)))
    elif req.is_json and "_cached_data" in req.__dict__:  # app read raw JSON bytes
        try:
            out.extend(Source("json", name, v) for name, v in walk_json(json.loads(req.__dict__["_cached_data"])))
        except ValueError:
            pass
    elif is_xml(req.mimetype) and "_cached_data" in req.__dict__:  # the app read the body
        body = body_source(req.__dict__["_cached_data"])
        if body is not None:
            out.append(body)
    for name, value in req.cookies.items():
        out.append(Source("cookie", name, value))
    for name, value in req.headers.items():
        lowered = name.lower()
        if lowered not in SKIP_HEADERS and not lowered.startswith("sec-"):
            out.append(Source("header", name, value))
    return out
