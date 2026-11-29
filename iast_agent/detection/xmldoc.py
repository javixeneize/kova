"""XML: documents whose DTD declares external entities or loads an external DTD, as XXE does."""

from __future__ import annotations

import codecs
import re

_MAX_READ = 1024 * 1024  # 1 MiB cap so leading padding cannot push <!DOCTYPE> past the scan window
_EXTERNAL = re.compile(
    r"<!ENTITY\s+(?:%\s*)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\b"   # <!ENTITY x SYSTEM "file:///etc/passwd">
    r"|<!DOCTYPE\s+[^\s>\[]+\s+(?:SYSTEM|PUBLIC)\b",        # <!DOCTYPE r SYSTEM "http://evil/x.dtd">
    re.IGNORECASE,
)
_DECL = re.compile(r"^\s*<\?xml\b[^?]*\?>\s*", re.IGNORECASE)


def external_entities(text: str) -> bool:
    """True if the document declares an external entity or refers to an external DTD."""
    return bool(_EXTERNAL.search(text))


def strip_prolog(text: str) -> str:
    """Drop leading BOM/whitespace and any <?xml ...?> declaration."""
    return _DECL.sub("", text.lstrip("\ufeff \t\r\n"), count=1).lstrip()


def decode_bytes(raw: bytes) -> str:
    """Decode XML bytes respecting UTF-32/UTF-16/UTF-8 BOMs and UTF-16 without BOM."""
    if raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return raw.decode("utf-32", errors="replace")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8):].decode("utf-8", errors="replace")
    if len(raw) >= 4:
        if raw[:4] in (b"\x00<\x00?", b"\x00<\x00!"):
            return raw.decode("utf-16-be", errors="replace")
        if raw[:4] in (b"<\x00?\x00", b"<\x00!\x00"):
            return raw.decode("utf-16-le", errors="replace")
        if raw[0] == 0 and raw[1] == ord("<") and raw[2] == 0:
            return raw.decode("utf-16-be", errors="replace")
        if raw[0] == ord("<") and raw[1] == 0 and raw[3] == 0:
            return raw.decode("utf-16-le", errors="replace")
    return raw.decode("utf-8", errors="replace")


def text_of(document) -> str:
    """The text of what a parser got: a str, bytes, an in-memory buffer, or a seekable stream."""
    getvalue = getattr(document, "getvalue", None)
    if callable(getvalue):  # io.BytesIO, io.StringIO: reading them would move their position
        try:
            document = getvalue()
        except Exception:
            return ""
    elif callable(getattr(document, "read", None)):
        # Only a stream that can go back is read. Reading one that cannot (a request body such as
        # Werkzeug's request.stream, a pipe) would take the data away from the parser: the app
        # would get an empty document.
        seekable = getattr(document, "seekable", None)
        try:
            if not (callable(seekable) and seekable()):
                return ""
            pos = document.tell()
            raw = document.read(_MAX_READ)
            document.seek(pos)
            document = raw
        except Exception:
            return ""
    if isinstance(document, str):
        return document
    if isinstance(document, (bytes, bytearray, memoryview)):
        return decode_bytes(bytes(document[:_MAX_READ]))
    return ""
