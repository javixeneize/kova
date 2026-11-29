"""Framework integrations: they open a request context and say where the request's values are."""

from __future__ import annotations

from collections import deque
from email.parser import BytesParser
from email.policy import default as _email_policy
import gzip
import json
from typing import Iterator, List, Optional, Tuple
from urllib.parse import urlsplit
import zlib

from ..context import Source
from ..detection import xmldoc
from ..detection.nosql import canonical

_MAX_JSON_VALUES = 500
_MAX_JSON_NODES = 2000
_MAX_JSON_DEPTH = 64
_MAX_JSON_PATH = 256
_MAX_BODY = 256 * 1024
_MAX_DECOMPRESS = 1024 * 1024


def safe_hostname(host: str) -> str:
    """Extract hostname from an untrusted Host header or URL without raising on malformed brackets."""
    if not host:
        return ""
    raw = host.strip()
    target = raw if "://" in raw else ("//" + raw)
    try:
        return urlsplit(target).hostname or ""
    except ValueError:
        return ""


def decode_response_body(raw: bytes, content_encoding: str = "", charset: str = "utf-8") -> str:
    """Decode an HTML response body, safely decompressing gzip/deflate with a size cap."""
    if not raw:
        return ""
    enc = (content_encoding or "").split(",")[0].strip().lower()
    data = raw
    if enc in ("gzip", "x-gzip"):
        try:
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            data = decomp.decompress(raw[:_MAX_DECOMPRESS], _MAX_DECOMPRESS)
        except Exception:
            return ""
    elif enc == "deflate":
        try:
            decomp = zlib.decompressobj()
            data = decomp.decompress(raw[:_MAX_DECOMPRESS], _MAX_DECOMPRESS)
        except Exception:
            try:
                decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                data = decomp.decompress(raw[:_MAX_DECOMPRESS], _MAX_DECOMPRESS)
            except Exception:
                return ""
    elif enc and enc != "identity":
        return ""
    try:
        return data[:_MAX_DECOMPRESS].decode(charset or "utf-8", "replace")
    except LookupError:
        return data[:_MAX_DECOMPRESS].decode("utf-8", "replace")


def extract_body_sources(data, content_type: str = "") -> List[Source]:
    """Extract JSON, XML or raw body sources resiliently, including when Content-Type is omitted
    or mismatched (e.g. a view calling json.loads(request.body) on text/plain)."""
    if not data:
        return []
    ct = (content_type or "").split(";")[0].strip().lower()
    is_json_ct = ct == "application/json" or ct.endswith("+json")
    raw_bytes = bytes(data) if isinstance(data, (bytes, bytearray, memoryview)) else None
    text_prefix = ""
    if raw_bytes is not None:
        text_prefix = raw_bytes[:64].lstrip().decode("latin-1", "ignore")
    elif isinstance(data, str):
        text_prefix = data[:64].lstrip()

    out: List[Source] = []
    if is_json_ct or text_prefix[:1] in ("{", "["):
        try:
            parsed = json.loads(data)
            out.extend(Source("json", name, v) for name, v in walk_json(parsed))
            if out:
                return out
        except (ValueError, TypeError, RecursionError):
            pass
    if is_xml(ct) or text_prefix.startswith("<"):
        src = body_source(data)
        if src is not None:
            out.append(src)
            return out
    return out


def walk_json(data, path: str = "$") -> Iterator[Tuple[str, str]]:
    """Breadth-first walk of strings, numbers, and MongoDB-style $-operator objects in JSON,
    bounded by values, total nodes, depth and path length so hostile nesting cannot bypass or DoS."""
    queue = deque([(path, data, 0)])
    values = 0
    visited = 0
    while queue and values < _MAX_JSON_VALUES and visited < _MAX_JSON_NODES:
        cur_path, value, depth = queue.popleft()
        visited += 1
        if isinstance(value, str):
            values += 1
            yield cur_path, value
        elif isinstance(value, dict):
            has_op = any(isinstance(k, str) and k.startswith("$") for k in value)
            if has_op:
                try:
                    encoded = canonical(value)
                except (ValueError, RecursionError):
                    encoded = ""
                if encoded and len(encoded) <= _MAX_BODY:
                    values += 1
                    yield cur_path, encoded
            if depth < _MAX_JSON_DEPTH:
                for k, v in value.items():
                    if visited + len(queue) >= _MAX_JSON_NODES:
                        break
                    child_path = f"{cur_path}.{k}" if len(cur_path) < _MAX_JSON_PATH else cur_path
                    queue.append((child_path, v, depth + 1))
        elif isinstance(value, list):
            if depth < _MAX_JSON_DEPTH:
                for i, v in enumerate(value):
                    if visited + len(queue) >= _MAX_JSON_NODES:
                        break
                    child_path = f"{cur_path}[{i}]" if len(cur_path) < _MAX_JSON_PATH else cur_path
                    queue.append((child_path, v, depth + 1))
        elif isinstance(value, (int, float)) and not isinstance(value, bool):
            values += 1
            yield cur_path, str(value)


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
