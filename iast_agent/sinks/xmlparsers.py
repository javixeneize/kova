"""XML parsers that resolve external entities, which is what XXE needs.

lxml resolves them when the app turns resolve_entities (or DTD loading) on, and by default before
lxml 5.0; xml.sax when the app turns feature_external_ges on. The other parsers of the standard
library (ElementTree, minidom, pulldom) do not resolve them, so they are left alone.
"""

from __future__ import annotations

import functools

from .. import importhook
from ..detection import xmldoc
from . import analyze_xml, guarded


def install() -> None:
    importhook.when_imported("lxml.etree", _patch_lxml)
    importhook.when_imported("xml.sax.expatreader", _patch_sax)


def _patch_lxml(etree) -> None:
    if getattr(etree, "_iast_patched", False):
        return
    original = etree.XMLParser
    old_lxml = getattr(etree, "LXML_VERSION", (5,)) < (5, 0)  # resolved external entities by default
    state = {"default": old_lxml}

    class _Meta(type(original)):
        # Parsers lxml makes itself are of the original class: isinstance must still say yes.
        def __instancecheck__(cls, obj):
            return isinstance(obj, original)

        def __subclasscheck__(cls, sub):
            return issubclass(sub, original)

    class XMLParser(original, metaclass=_Meta):
        """lxml's XMLParser, remembering whether it resolves external entities."""

        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            resolve = kwargs.get("resolve_entities", "default")
            self._iast_unsafe = (resolve is True or (resolve == "default" and old_lxml)
                                 or bool(kwargs.get("load_dtd")) or bool(kwargs.get("dtd_validation")))

    XMLParser.__module__ = original.__module__
    etree.XMLParser = XMLParser

    def unsafe(parser) -> bool:
        if parser is None:
            return state["default"]
        if isinstance(parser, getattr(etree, "HTMLParser", ())):
            return False
        return getattr(parser, "_iast_unsafe", old_lxml)

    set_default = getattr(etree, "set_default_parser", None)
    if set_default is not None:
        @functools.wraps(set_default)
        def set_default_parser(parser=None):
            state["default"] = unsafe(parser) if parser is not None else old_lxml
            return set_default(parser)

        etree.set_default_parser = set_default_parser

    for name in ("fromstring", "XML", "parse", "iterparse"):
        function = getattr(etree, name, None)
        if function is not None:
            setattr(etree, name, _lxml_parse(function, f"lxml.etree.{name}", unsafe))
    etree._iast_patched = True


def _lxml_parse(original, sink: str, unsafe):
    @functools.wraps(original)
    def parse(source, *args, **kwargs):
        parser = args[0] if args else kwargs.get("parser")
        if unsafe(parser):
            text = xmldoc.text_of(source)
            if text:
                guarded(lambda ctx: analyze_xml(ctx, text, sink))
        return original(source, *args, **kwargs)

    parse._iast_wrapped = True
    return parse


_SAX_MAX_BUF = 64 * 1024


def _patch_sax(module) -> None:
    cls = getattr(module, "ExpatParser", None)
    feed = getattr(cls, "feed", None)
    if feed is None or getattr(feed, "_iast_wrapped", False):
        return

    @functools.wraps(feed)
    def checked_feed(self, data, *args, **kwargs):
        if getattr(self, "_external_ges", 0) or getattr(self, "_external_pes", 0):
            # Accumulate chunks for the current document so a DTD split across feed() calls is
            # still seen whole. ExpatParser calls reset() lazily inside feed() on the first chunk
            # when _parsing is False, so start a fresh buffer here instead of in reset().
            raw = data.encode("utf-8", "replace") if isinstance(data, str) else (
                bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else b""
            )
            if not getattr(self, "_parsing", False) or getattr(self, "_iast_buf", None) is None:
                self._iast_buf = bytearray()
            buf = self._iast_buf
            if raw and len(buf) < _SAX_MAX_BUF:
                buf.extend(raw[: _SAX_MAX_BUF - len(buf)])
            text = xmldoc.decode_bytes(bytes(buf)) if buf else xmldoc.text_of(data)
            if text:
                guarded(lambda ctx: analyze_xml(ctx, text, "xml.sax"))
        return feed(self, data, *args, **kwargs)

    checked_feed._iast_wrapped = True
    cls.feed = checked_feed
