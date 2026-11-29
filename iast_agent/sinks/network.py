"""Server-side requests: urllib.request, http.client (requests/urllib3, including pooled
connections), httpx and aiohttp."""

from __future__ import annotations

import functools

from urllib.parse import urlsplit

from .. import importhook
from ..context import Source, current, guard
from ..detection import url as url_rule
from . import _FETCH, analyze_fetch, emit, guarded


def _check_redirect_target(ctx, target: str, sink: str):
    """If an attacker-controlled fetch redirects to an internal IP or unsafe scheme, treat it as SSRF."""
    fetch_src = ctx.notes.get("_active_fetch_source")
    if fetch_src is None or not target:
        return None
    parts = url_rule._safe_urlsplit(target)
    if parts is None:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in url_rule._WEB_SCHEMES or url_rule.is_internal(parts.hostname or ""):
        return emit(ctx, _FETCH[url_rule.INTERNAL], sink, target, fetch_src)
    return None


def _source_for_fetch(ctx, target: str):
    """Remember the request source controlling `target` so redirect hops can be checked too."""
    for s in ctx.sources:
        if s.value and s.value in target and url_rule.classify_fetch(target, s.value) is not None:
            return s
    return None


def install() -> None:
    importhook.when_imported("urllib.request", _patch_urllib)
    importhook.when_imported("http.client", _patch_http_client)
    importhook.when_imported("httpx", _patch_httpx)
    importhook.when_imported("aiohttp.client", _patch_aiohttp)
    importhook.when_imported("aiohttp.client_reqrep", _patch_aiohttp_request)


def _format_target(scheme: str, host: str, port=None, path: str = "/") -> str:
    if host.startswith("["):
        shown = host
        has_port = "]:" in host
    elif host.count(":") > 1:
        shown = f"[{host}]"
        has_port = False
    else:
        shown = host
        has_port = ":" in host
    suffix = f":{port}" if port and not has_port else ""
    if not path:
        path = "/"
    elif not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{shown}{suffix}{path}"


def _patch_urllib(module) -> None:
    opener = module.OpenerDirector
    original = opener.open
    if getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def open(self, fullurl, *args, **kwargs):
        target = fullurl if isinstance(fullurl, str) else getattr(fullurl, "full_url", "")
        ctx = current()
        prev_src = None
        set_src = False
        if isinstance(target, str) and target:
            guarded(lambda c: analyze_fetch(c, target, "urllib.request.urlopen"))
            if ctx is not None:
                prev_src = ctx.notes.get("_active_fetch_source")
                src = _source_for_fetch(ctx, target)
                if src is not None:
                    ctx.notes["_active_fetch_source"] = src
                    set_src = True
        try:
            with guard():  # the http.client connection below must not report the same request again
                return original(self, fullurl, *args, **kwargs)
        finally:
            if ctx is not None and set_src:
                if prev_src is None:
                    ctx.notes.pop("_active_fetch_source", None)
                else:
                    ctx.notes["_active_fetch_source"] = prev_src

    open._iast_wrapped = True
    opener.open = open

    redirect_cls = getattr(module, "HTTPRedirectHandler", None)
    orig_redir = getattr(redirect_cls, "redirect_request", None) if redirect_cls is not None else None
    if orig_redir is not None and not getattr(orig_redir, "_iast_wrapped", False):
        @functools.wraps(orig_redir)
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            ctx = current()
            if ctx is not None and isinstance(newurl, str) and newurl:
                finding = _check_redirect_target(ctx, newurl, "urllib.request.redirect")
                if finding is not None and finding.get("blocked"):
                    from ..errors import IastBlocked

                    raise IastBlocked(finding)
            return orig_redir(self, req, fp, code, msg, headers, newurl)

        redirect_request._iast_wrapped = True
        redirect_cls.redirect_request = redirect_request


def _patch_http_client(module) -> None:
    connection = module.HTTPConnection
    original = connection.__init__
    if getattr(original, "_iast_wrapped", False):
        return
    https = getattr(module, "HTTPSConnection", None)

    @functools.wraps(original)
    def __init__(self, host, *args, **kwargs):
        ctx = current()
        if isinstance(host, str) and host:
            scheme = "https" if https is not None and isinstance(self, https) else "http"
            port = kwargs.get("port", args[0] if args else None)
            target = _format_target(scheme, host, port)
            guarded(lambda c: analyze_fetch(c, target, f"http.client.{type(self).__name__}"))
        result = original(self, host, *args, **kwargs)
        if ctx is not None:
            self._iast_checked_ctx = id(ctx)
        return result

    __init__._iast_wrapped = True
    connection.__init__ = __init__

    orig_putrequest = connection.putrequest
    if not getattr(orig_putrequest, "_iast_wrapped", False):
        @functools.wraps(orig_putrequest)
        def putrequest(self, method, url, *args, **kwargs):
            # Reused pooled connections (requests.Session / urllib3) skip __init__: check on reuse.
            ctx = current()
            if ctx is not None and getattr(self, "_iast_checked_ctx", None) != id(ctx):
                host = getattr(self, "host", "")
                if isinstance(host, str) and host:
                    scheme = "https" if https is not None and isinstance(self, https) else "http"
                    port = getattr(self, "port", None)
                    path = url if isinstance(url, str) and not url.startswith(("http://", "https://")) else "/"
                    target = url if isinstance(url, str) and url.startswith(("http://", "https://")) else _format_target(
                        scheme, host, port, path)
                    guarded(lambda c: analyze_fetch(c, target, f"http.client.{type(self).__name__}"))
                self._iast_checked_ctx = id(ctx)
            return orig_putrequest(self, method, url, *args, **kwargs)

        putrequest._iast_wrapped = True
        connection.putrequest = putrequest


def _patch_httpx(module) -> None:
    for cls_name in ("Client", "AsyncClient"):
        cls = getattr(module, cls_name, None)
        if cls is None:
            continue
        original = cls.__dict__.get("build_request") or getattr(cls, "build_request", None)
        if original is None or getattr(original, "_iast_wrapped", False):
            continue

        @functools.wraps(original)
        def build_request(self, method, url, *args, _orig=original, _sink=f"httpx.{cls_name}", **kwargs):
            req = _orig(self, method, url, *args, **kwargs)
            target = str(getattr(req, "url", "") or url)
            if target:
                guarded(lambda ctx: analyze_fetch(ctx, target, _sink))
                ctx = current()
                if ctx is not None:
                    src = _source_for_fetch(ctx, target)
                    if src is not None:
                        req._iast_fetch_source = src
            return req

        build_request._iast_wrapped = True
        cls.build_request = build_request

        orig_redir = cls.__dict__.get("_build_redirect_request") or getattr(cls, "_build_redirect_request", None)
        if orig_redir is not None and not getattr(orig_redir, "_iast_wrapped", False):
            @functools.wraps(orig_redir)
            def _build_redirect_request(self, request, response, _orig=orig_redir, _sink=f"httpx.{cls_name}"):
                next_req = _orig(self, request, response)
                src = getattr(request, "_iast_fetch_source", None)
                if src is not None:
                    next_req._iast_fetch_source = src
                    ctx = current()
                    target = str(getattr(next_req, "url", ""))
                    if ctx is not None and target:
                        prev = ctx.notes.get("_active_fetch_source")
                        ctx.notes["_active_fetch_source"] = src
                        try:
                            guarded(lambda c: _check_redirect_target(c, target, _sink))
                        finally:
                            if prev is None:
                                ctx.notes.pop("_active_fetch_source", None)
                            else:
                                ctx.notes["_active_fetch_source"] = prev
                return next_req

            _build_redirect_request._iast_wrapped = True
            cls._build_redirect_request = _build_redirect_request


def _patch_aiohttp(module) -> None:
    cls = getattr(module, "ClientSession", None)
    if cls is None:
        return
    original = cls.__dict__.get("_request")
    if original is None or getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    async def _request(self, method, str_or_url, *args, **kwargs):
        target = str(str_or_url) if str_or_url is not None else ""
        ctx = current()
        prev_src = None
        set_src = False
        if target:
            guarded(lambda c: analyze_fetch(c, target, "aiohttp.ClientSession"))
            if ctx is not None:
                prev_src = ctx.notes.get("_active_fetch_source")
                src = _source_for_fetch(ctx, target)
                if src is not None:
                    ctx.notes["_active_fetch_source"] = src
                    set_src = True
        try:
            with guard():
                return await original(self, method, str_or_url, *args, **kwargs)
        finally:
            if ctx is not None and set_src:
                if prev_src is None:
                    ctx.notes.pop("_active_fetch_source", None)
                else:
                    ctx.notes["_active_fetch_source"] = prev_src

    _request._iast_wrapped = True
    cls._request = _request


def _patch_aiohttp_request(module) -> None:
    cls = getattr(module, "ClientRequest", None)
    original = getattr(cls, "__init__", None) if cls is not None else None
    if original is None or getattr(original, "_iast_wrapped", False):
        return

    @functools.wraps(original)
    def __init__(self, method, url, *args, **kwargs):
        ctx = current()
        if ctx is not None and ctx.notes.get("_active_fetch_source") is not None:
            target = str(url) if url is not None else ""
            finding = _check_redirect_target(ctx, target, "aiohttp.ClientSession")
            if finding is not None and finding.get("blocked"):
                from ..errors import IastBlocked

                raise IastBlocked(finding)
        return original(self, method, url, *args, **kwargs)

    __init__._iast_wrapped = True
    cls.__init__ = __init__
