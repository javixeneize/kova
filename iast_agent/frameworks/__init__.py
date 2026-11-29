"""Framework integrations: they open a request context and say where the request's values are."""

from __future__ import annotations

from email.parser import BytesParser
from email.policy import default as _email_policy
from typing import Iterator, List, Optional, Tuple

from ..context import Source
from ..detection import xmldoc
from ..detection.nosql import canonical

_MAX_JSON_VALUES = 500
_MAX_BODY = 256 * 1024


def walk_json(data, path: str = "$") -> Iterator[Tuple[str, str]]:
    """Every string and number in a JSON document, with its path, up to a limit. An object with
    keys that start with $, such as {"$ne": null}, is one value too: as MongoDB would get it."""
    stack = [(path, data)]
    count = 0
    while stack and count < _MAX_JSON_VALUES:
        path, value = stack.pop()
        if isinstance(value, str):
            count += 1
            yield path, value
        elif isinstance(value, dict):
            if any(isinstance(k, str) and k.startswith("$") for k in value):
                count += 1
                yield path, canonical(value)
            stack.extend((f"{path}.{k}", v) for k, v in value.items())
        elif isinstance(value, list):
            stack.extend((f"{path}[{i}]", v) for i, v in enumerate(value))
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            count += 1
            yield path, str(value)


def parse_cookies(header: str) -> List[Tuple[str, str]]:
    """Lenient Cookie header parser. Unlike http.cookies.SimpleCookie, does not drop all cookies
    when an attack payload contains spaces, quotes or non-RFC characters."""
    out: List[Tuple[str, str]] = []
    for chunk in header.split(";"):
        chunk = chunk.strip()
        if not chunk or "=" not in chunk:
            continue
        name, _, value = chunk.partition("=")
        name = name.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            value = value[1:-1]
        if name:
            out.append((name, value))
    return out


def parse_multipart(content_type: str, data: bytes) -> List[Tuple[str, str]]:
    """Extract text form fields (and uploaded filenames) from a multipart/form-data body."""
    if not data or "boundary=" not in content_type.lower():
        return []
    try:
        header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1")
        message = BytesParser(policy=_email_policy).parsebytes(header + data)
    except Exception:
        return []
    if not message.is_multipart():
        return []
    out: List[Tuple[str, str]] = []
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if not isinstance(name, str) or not name:
            continue
        filename = part.get_filename()
        if filename:
            out.append((name, filename))
        else:
            payload = part.get_payload(decode=True)
            if payload is not None:
                out.append((name, payload[:_MAX_BODY].decode("utf-8", errors="replace")))
    return out


def is_xml(content_type: str) -> bool:
    kind = (content_type or "").split(";")[0].strip().lower()
    return kind in ("application/xml", "text/xml") or kind.endswith("+xml")


def body_source(data) -> Optional[Source]:
    """A raw body the app has read, such as an XML document, as one value."""
    if not data:
        return None
    if isinstance(data, (bytes, bytearray)):
        return Source("body", "body", xmldoc.decode_bytes(bytes(data[:_MAX_BODY])))
    return Source("body", "body", str(data)[:_MAX_BODY])
