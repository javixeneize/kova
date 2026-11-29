"""Server-side requests: urllib.request, http.client (requests/urllib3, including pooled
connections), httpx and aiohttp."""

from __future__ import annotations

import functools

from .. import importhook
from ..context import current, guard
from . import analyze_fetch, guarded


def install() -> None:
    importhook.when_imported("urllib.request", _patch_urllib)
    importhook.when_imported("http.client", _patch_http_client)
    importhook.when_imported("httpx", _patch_httpx)
    importhook.when_imported("aiohttp.client", _patch_aiohttp)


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
        if isinstance(target, str) and target:
            guarded(lambda ctx: analyze_fetch(ctx, target, "urllib.request.urlopen"))
        with guard():  # the http.client connection below must not report the same request again
            return original(self, fullurl, *args, **kwargs)

    open._iast_wrapped = True
    opener.open = open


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
            return req

        build_request._iast_wrapped = True
        cls.build_request = build_request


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
        if target:
            guarded(lambda ctx: analyze_fetch(ctx, target, "aiohttp.ClientSession"))
        with guard():
            return await original(self, method, str_or_url, *args, **kwargs)

    _request._iast_wrapped = True
    cls._request = _request
