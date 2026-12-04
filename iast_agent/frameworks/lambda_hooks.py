"""AWS Lambda HTTP event adapter: API Gateway REST (v1), HTTP API (v2), ALB, and Function URLs.

Attaches automatically with zero code changes via:
- `awslambdaric.bootstrap.get_handler` / legacy `bootstrap.get_handler` hook,
- `_HANDLER` module import hook when `AWS_LAMBDA_FUNCTION_NAME` is present, or
- explicit `iast_agent.wrap_lambda(handler)` wrapper.

Non-HTTP Lambda events (SQS, S3, EventBridge, etc.) pass through untouched.
"""

from __future__ import annotations

import base64
import functools
import inspect
import os
import threading
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple
from urllib.parse import parse_qsl, unquote_plus

from .. import frames, importhook, log, sender
from ..agent import config
from ..context import SKIP_HEADERS, RequestContext, Source, begin, end
from ..errors import IastBlocked
from ..sinks import _script_name, responses
from . import (
    _MAX_BODY,
    decode_response_body,
    extract_body_sources,
    parse_cookies,
    parse_multipart,
    safe_hostname,
)

FRAMEWORK = "aws-lambda"
_reported_lock = threading.Lock()
_reported_routes: Set[Tuple[str, str, str]] = set()


class ParsedEvent(NamedTuple):
    schema: str               # "apigw-v2" | "apigw-v1" | "alb"
    method: str
    raw_path: str
    route_template: Optional[str]
    own_host: str
    secure: bool


def _extract_route_from_route_key(route_key: Any) -> Optional[str]:
    if not isinstance(route_key, str):
        return None
    cleaned = route_key.strip()
    if not cleaned or cleaned == "$default":
        return None
    if " " in cleaned:
        _, _, path = cleaned.partition(" ")
        path = path.strip()
        return path if path.startswith("/") else None
    return cleaned if cleaned.startswith("/") else None


def _lower_headers(event: dict) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    mv = event.get("multiValueHeaders")
    if isinstance(mv, dict):
        for key, vals in mv.items():
            if not isinstance(key, str):
                continue
            lk = key.lower()
            if isinstance(vals, list):
                for v in vals:
                    if v is not None:
                        out.setdefault(lk, []).append(str(v))
            elif vals is not None:
                out.setdefault(lk, []).append(str(vals))
    single = event.get("headers")
    if isinstance(single, dict):
        for key, val in single.items():
            if not isinstance(key, str) or val is None:
                continue
            lk = key.lower()
            if lk not in out:
                out[lk] = [str(val)]
    return out


def parse_event(event: Any) -> Optional[ParsedEvent]:
    """Identify and normalize an AWS Lambda HTTP trigger event, or return None if not HTTP."""
    if not isinstance(event, dict):
        return None

    req_ctx = event.get("requestContext")
    if not isinstance(req_ctx, dict):
        req_ctx = {}

    headers = _lower_headers(event)
    host_raw = (headers.get("x-forwarded-host") or headers.get("host") or [""])[0]
    if not host_raw and isinstance(req_ctx.get("domainName"), str):
        host_raw = req_ctx["domainName"]
    own_host = safe_hostname(host_raw.split(",")[0].strip()) if host_raw else ""

    proto_raw = (headers.get("x-forwarded-proto") or [""])[0].split(",")[0].strip().lower()

    # 1. API Gateway HTTP API v2 and Lambda Function URLs
    http_info = req_ctx.get("http")
    if event.get("version") == "2.0" or isinstance(http_info, dict):
        http_map = http_info if isinstance(http_info, dict) else {}
        method = str(http_map.get("method") or "GET").strip().upper() or "GET"
        raw_path = str(event.get("rawPath") or http_map.get("path") or "/")
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        route_tpl = _extract_route_from_route_key(event.get("routeKey"))
        secure = proto_raw != "http"
        return ParsedEvent("apigw-v2", method, raw_path, route_tpl, own_host, secure)

    # 2. Application Load Balancer (ALB)
    if isinstance(event.get("httpMethod"), str) and isinstance(req_ctx.get("elb"), dict):
        method = event["httpMethod"].strip().upper() or "GET"
        raw_path = str(event.get("path") or "/")
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        secure = proto_raw == "https"
        return ParsedEvent("alb", method, raw_path, None, own_host, secure)

    # 3. API Gateway REST API v1
    if isinstance(event.get("httpMethod"), str) and (
        "path" in event or "resource" in event or "requestContext" in event
    ):
        method = event["httpMethod"].strip().upper() or "GET"
        raw_path = str(event.get("path") or "/")
        if not raw_path.startswith("/"):
            raw_path = "/" + raw_path
        resource = event.get("resource")
        route_tpl = resource.strip() if isinstance(resource, str) and resource.strip().startswith("/") else None
        secure = proto_raw != "http"
        return ParsedEvent("apigw-v1", method, raw_path, route_tpl, own_host, secure)

    return None


def _decode_event_body(event: dict) -> bytes:
    raw = event.get("body")
    if not raw:
        return b""
    if event.get("isBase64Encoded"):
        try:
            # Guard against huge base64 strings before decoding
            encoded = raw.encode("ascii", errors="ignore") if isinstance(raw, str) else bytes(raw)
            decoded = base64.b64decode(encoded[: (_MAX_BODY * 4 // 3) + 16])
            return decoded[:_MAX_BODY]
        except Exception:
            return b""
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw[:_MAX_BODY])
    return str(raw).encode("utf-8", errors="replace")[:_MAX_BODY]


def extract_sources(event: dict, parsed: ParsedEvent) -> List[Source]:
    """Extract query, path, header, cookie, and body sources from a Lambda HTTP event."""
    out: List[Source] = []
    seen: Set[Tuple[str, str, str]] = set()

    def add(origin: str, name: str, value: Any) -> None:
        if value is None:
            return
        text = str(value)
        if not text:
            return
        key = (origin, name, text)
        if key not in seen:
            seen.add(key)
            out.append(Source(origin, name, text))

    # Query parameters
    raw_qs = event.get("rawQueryString")
    if isinstance(raw_qs, str) and raw_qs:
        for k, v in parse_qsl(raw_qs, keep_blank_values=False):
            add("query", k, v)

    mv_qs = event.get("multiValueQueryStringParameters")
    if isinstance(mv_qs, dict):
        for k, vals in mv_qs.items():
            if not isinstance(k, str):
                continue
            key_name = unquote_plus(k) if parsed.schema == "alb" else k
            if isinstance(vals, list):
                for v in vals:
                    if v is not None:
                        val = unquote_plus(str(v)) if parsed.schema == "alb" else str(v)
                        add("query", key_name, val)
            elif vals is not None:
                val = unquote_plus(str(vals)) if parsed.schema == "alb" else str(vals)
                add("query", key_name, val)

    qs = event.get("queryStringParameters")
    if isinstance(qs, dict):
        for k, v in qs.items():
            if not isinstance(k, str) or v is None:
                continue
            key_name = unquote_plus(k) if parsed.schema == "alb" else k
            val = unquote_plus(str(v)) if parsed.schema == "alb" else str(v)
            add("query", key_name, val)

    # Path parameters
    path_params = event.get("pathParameters")
    if isinstance(path_params, dict):
        for k, v in path_params.items():
            if isinstance(k, str) and v is not None:
                add("path", k, v)

    # Headers + Cookie header
    headers = _lower_headers(event)
    for lk, vals in headers.items():
        if lk == "cookie":
            for raw_cookie in vals:
                for cname, cval in parse_cookies(raw_cookie):
                    add("cookie", cname, cval)
        elif lk not in SKIP_HEADERS and vals:
            # First header value wins (matches framework hooks)
            add("header", lk, vals[0])

    # API Gateway v2 / Function URLs top-level cookies array
    v2_cookies = event.get("cookies")
    if isinstance(v2_cookies, list):
        for item in v2_cookies:
            if isinstance(item, str):
                for cname, cval in parse_cookies(item):
                    add("cookie", cname, cval)

    # Body (form, multipart, JSON, XML)
    body_bytes = _decode_event_body(event)
    if body_bytes:
        ct = (headers.get("content-type") or [""])[0]
        ct_lower = ct.split(";")[0].strip().lower()
        if ct_lower == "application/x-www-form-urlencoded":
            text = body_bytes.decode("utf-8", errors="replace")
            for k, v in parse_qsl(text, keep_blank_values=False):
                add("form", k, v)
        elif ct_lower == "multipart/form-data":
            for k, v in parse_multipart(ct, body_bytes):
                add("form", k, v)
        else:
            for src in extract_body_sources(body_bytes, ct):
                add(src.origin, src.name, src.value)

    return out


def blocked_response(schema: str, method: str = "GET") -> dict:
    """Build a valid AWS Lambda HTTP 403 response object for RASP block mode."""
    body = "" if (method or "").upper() == "HEAD" else "Request blocked by Kova RASP.\n"
    resp: Dict[str, Any] = {
        "statusCode": 403,
        "headers": {"Content-Type": "text/plain; charset=utf-8"},
        "body": body,
        "isBase64Encoded": False,
    }
    if schema == "alb":
        resp["statusDescription"] = "403 Forbidden"
    return resp


def _response_headers(response: dict) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    single = response.get("headers")
    if isinstance(single, dict):
        for k, v in single.items():
            if isinstance(k, str) and v is not None:
                out.append((k, str(v)))
    mv = response.get("multiValueHeaders")
    if isinstance(mv, dict):
        for k, vals in mv.items():
            if not isinstance(k, str):
                continue
            if isinstance(vals, list):
                for v in vals:
                    if v is not None:
                        out.append((k, str(v)))
            elif vals is not None:
                out.append((k, str(vals)))
    # API Gateway v2 / Function URLs top-level `cookies` array carries Set-Cookie strings
    cookies = response.get("cookies")
    if isinstance(cookies, list):
        for item in cookies:
            if isinstance(item, str) and item.strip():
                out.append(("Set-Cookie", item))
    return out


def _inspect_response(response: Any, parsed: ParsedEvent, location: Optional[Tuple[str, int, str]]) -> bool:
    if not isinstance(response, dict) or "statusCode" not in response:
        return False
    try:
        status = int(response["statusCode"])
    except (TypeError, ValueError):
        return False

    headers = _response_headers(response)
    content_type = ""
    content_encoding = ""
    for k, v in headers:
        lk = k.lower()
        if lk == "content-type" and not content_type:
            content_type = v.lower()
        elif lk == "content-encoding" and not content_encoding:
            content_encoding = v

    body_text: Optional[str] = None
    if "html" in content_type:
        raw_body = response.get("body")
        if raw_body:
            if response.get("isBase64Encoded"):
                try:
                    raw_bytes = base64.b64decode(raw_body)
                    body_text = decode_response_body(raw_bytes, content_encoding)
                except Exception:
                    body_text = None
            elif isinstance(raw_body, (bytes, bytearray)):
                body_text = decode_response_body(bytes(raw_body), content_encoding)
            else:
                body_text = str(raw_body)

    return responses.inspect(
        status=status,
        headers=headers,
        body=body_text,
        own_host=parsed.own_host,
        secure=parsed.secure,
        location=location,
        blockable=True,
    )


def _handler_location(fn: Any) -> Optional[Tuple[str, int, str]]:
    loc = frames.code_location(fn)
    if loc is not None:
        return loc
    call = getattr(fn, "__call__", None)
    if call is not None and call is not fn:
        return frames.code_location(call)
    return None


def _report_route_once(parsed: ParsedEvent, location: Optional[Tuple[str, int, str]]) -> None:
    if not parsed.route_template:
        return
    cfg = config()
    if not cfg.collector:
        return
    service = cfg.service or _script_name()
    key = (service, parsed.method, parsed.route_template)
    with _reported_lock:
        if key in _reported_routes:
            return
        _reported_routes.add(key)
    entry: Dict[str, Any] = {"method": parsed.method, "path": parsed.route_template}
    if location is not None:
        file_path, line_no, func_name = location
        entry["file"] = frames.display_path(file_path)
        entry["line"] = line_no
        entry["handler"] = func_name
    sender.send_routes(service, FRAMEWORK, [entry])


def wrap_handler(handler: Callable) -> Callable:
    """Wrap an AWS Lambda handler function with Kova request context, response checks, RASP
    blocking, and freeze-safe flush."""
    if not callable(handler) or getattr(handler, "_kova_lambda_wrapped", False):
        return handler

    location = _handler_location(handler)
    assigned = tuple(a for a in functools.WRAPPER_ASSIGNMENTS if hasattr(handler, a))

    if inspect.iscoroutinefunction(handler):
        @functools.wraps(handler, assigned=assigned)
        async def async_wrapped(event, lambda_ctx=None, *args, **kwargs):
            if not config().enabled:
                return await handler(event, lambda_ctx, *args, **kwargs)
            parsed = parse_event(event)
            if parsed is None or not config().should_inspect_path(parsed.raw_path):
                return await handler(event, lambda_ctx, *args, **kwargs)

            _report_route_once(parsed, location)
            ctx = RequestContext(
                FRAMEWORK,
                parsed.method,
                parsed.raw_path,
                lambda: extract_sources(event, parsed),
                route=(lambda: parsed.route_template) if parsed.route_template else None,
            )
            token = begin(ctx)
            try:
                response = await handler(event, lambda_ctx, *args, **kwargs)
                if ctx.notes.get("blocked"):
                    return blocked_response(parsed.schema, parsed.method)
                if _inspect_response(response, parsed, location):
                    return blocked_response(parsed.schema, parsed.method)
                return response
            except IastBlocked:
                return blocked_response(parsed.schema, parsed.method)
            finally:
                end(token)

        async_wrapped._kova_lambda_wrapped = True
        return async_wrapped

    @functools.wraps(handler, assigned=assigned)
    def wrapped(event, lambda_ctx=None, *args, **kwargs):
        if not config().enabled:
            return handler(event, lambda_ctx, *args, **kwargs)
        parsed = parse_event(event)
        if parsed is None or not config().should_inspect_path(parsed.raw_path):
            return handler(event, lambda_ctx, *args, **kwargs)

        _report_route_once(parsed, location)
        ctx = RequestContext(
            FRAMEWORK,
            parsed.method,
            parsed.raw_path,
            lambda: extract_sources(event, parsed),
            route=(lambda: parsed.route_template) if parsed.route_template else None,
        )
        token = begin(ctx)
        try:
            response = handler(event, lambda_ctx, *args, **kwargs)
            if ctx.notes.get("blocked"):
                return blocked_response(parsed.schema, parsed.method)
            if _inspect_response(response, parsed, location):
                return blocked_response(parsed.schema, parsed.method)
            return response
        except IastBlocked:
            return blocked_response(parsed.schema, parsed.method)
        finally:
            end(token)

    wrapped._kova_lambda_wrapped = True
    return wrapped


def _patch_bootstrap_module(mod) -> None:
    orig = getattr(mod, "get_handler", None)
    if not callable(orig) or getattr(orig, "_kova_wrapped", False):
        return

    @functools.wraps(orig)
    def get_handler(*args, **kwargs):
        fn = orig(*args, **kwargs)
        try:
            return wrap_handler(fn)
        except Exception:
            log.exception("could not wrap Lambda handler")
            return fn

    get_handler._kova_wrapped = True
    mod.get_handler = get_handler


def _parse_handler_spec(spec: str) -> Optional[Tuple[str, str]]:
    cleaned = (spec or "").strip()
    if "." not in cleaned:
        return None
    mod_part, attr_part = cleaned.rsplit(".", 1)
    mod_name = mod_part.replace("/", ".").strip(".")
    attr_name = attr_part.strip()
    if not mod_name or not attr_name:
        return None
    return mod_name, attr_name


def _install_handler_env_hook(env: Optional[Dict[str, str]] = None) -> None:
    source = os.environ if env is None else env
    if not (source.get("AWS_LAMBDA_FUNCTION_NAME") or "").strip():
        return
    parsed = _parse_handler_spec(source.get("_HANDLER", ""))
    if parsed is None:
        return
    mod_name, attr_name = parsed

    def _wrap_in_module(module) -> None:
        fn = getattr(module, attr_name, None)
        if callable(fn) and not getattr(fn, "_kova_lambda_wrapped", False):
            setattr(module, attr_name, wrap_handler(fn))

    importhook.when_imported(mod_name, _wrap_in_module)


def _reset_reported_routes() -> None:
    with _reported_lock:
        _reported_routes.clear()


def install() -> None:
    importhook.when_imported("awslambdaric.bootstrap", _patch_bootstrap_module)
    importhook.when_imported("bootstrap", _patch_bootstrap_module)
    _install_handler_env_hook()
