"""The request being served, as the sinks see it."""

from __future__ import annotations

import contextvars
from typing import Callable, Iterable, List, NamedTuple, Optional

# Headers with no input worth tracking, or that would only add noise.
SKIP_HEADERS = frozenset({
    "host", "content-length", "content-type", "accept", "accept-encoding", "accept-language",
    "connection", "cookie", "cache-control", "pragma", "upgrade-insecure-requests",
})


class Source(NamedTuple):
    origin: str   # query, path, form, json, cookie or header
    name: str
    value: str


class RequestContext:
    """`collect` reads the request's values. `stamp`, if given, says how far the framework has got
    (URL resolved, body read...): when it changes, the values are read again, so a sink that runs
    early (while routing, say) does not leave the path parameters or the body out for later sinks."""

    __slots__ = ("framework", "method", "_raw_path", "_route", "notes", "_collect", "_stamp", "_sources", "_seen_stamp")

    def __init__(self, framework: str, method: str, path: str, collect: Callable[[], Iterable[Source]],
                 stamp: Optional[Callable[[], object]] = None,
                 route: Optional[Callable[[], Optional[str]]] = None):
        self.framework = framework
        self.method = method
        self._raw_path = path
        self._route = route
        self.notes: dict = {}  # what sinks keep for the rest of the request
        self._collect = collect
        self._stamp = stamp
        self._sources: Optional[List[Source]] = None
        self._seen_stamp: object = None

    @property
    def path(self) -> str:
        """The matched route template (e.g. '/user/{name}') when the framework exposes it,
        falling back to the raw request path before routing or for unmatched URLs."""
        if self._route is not None:
            try:
                resolved = self._route()
                if isinstance(resolved, str) and resolved:
                    return resolved
            except Exception:
                pass
        return self._raw_path

    @property
    def sources(self) -> List[Source]:
        """The request's values, read when a sink first needs them and again when the request moves on."""
        stamp = None
        if self._stamp is not None:
            try:
                stamp = self._stamp()
            except Exception:
                stamp = None
        if self._sources is None or stamp != self._seen_stamp:
            try:
                self._sources = [s for s in self._collect() if isinstance(s.value, str) and s.value]
            except Exception:
                if self._sources is None:
                    self._sources = []
            self._seen_stamp = stamp
        return self._sources


_current = contextvars.ContextVar("iast_request", default=None)
_busy = contextvars.ContextVar("iast_busy", default=False)
_on_request_end: Optional[Callable[[RequestContext], None]] = None


def current() -> Optional[RequestContext]:
    return _current.get()


def begin(ctx: RequestContext):
    return _current.set(ctx)


def on_request_end(callback: Optional[Callable[[RequestContext], None]]) -> None:
    """Run `callback(ctx)` when a request finishes (the agent counts the routes requests reach)."""
    global _on_request_end
    _on_request_end = callback


def end(token, notify: bool = True) -> None:
    ctx = _current.get()
    try:
        _current.reset(token)
    except (ValueError, RuntimeError):
        _current.set(None)
    # Only the outermost context is the request: an inner one (a WSGI app wrapped twice) would
    # count it again; streaming response resumes pass notify=False for the same reason.
    if notify and ctx is not None and _on_request_end is not None and _current.get() is None:
        try:
            _on_request_end(ctx)
        except Exception:
            pass


def busy() -> bool:
    """True while the agent itself is working, so its own calls are not analysed."""
    return _busy.get()


class guard:
    """`with guard():` marks the agent as busy."""

    __slots__ = ("_token",)

    def __enter__(self):
        self._token = _busy.set(True)
        return self

    def __exit__(self, *exc_info):
        _busy.reset(self._token)
        return False
