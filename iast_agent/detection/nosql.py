"""MongoDB filters, updates and pipelines.

A plain string in a filter is data to MongoDB, so concatenation is not the risk here. The risk is
the request supplying an object such as {"$ne": null} where the app expected a value, choosing a
key such as $where, or reaching the JavaScript that $where and $function run on the server.
"""

from __future__ import annotations

import json
from typing import Iterator, Tuple

_MAX_NODES = 2000


def canonical(value) -> str:
    """One text for equal documents, whatever their key order or spacing."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def nodes(value, limit: int = _MAX_NODES) -> Iterator[Tuple[tuple, object]]:
    """Every document and list inside a query, the query included, with its path."""
    stack = [((), value)]
    count = 0
    while stack and count < limit:
        path, node = stack.pop()
        if isinstance(node, dict):
            count += 1
            yield path, node
            stack.extend((path + (key,), item) for key, item in node.items())
        elif isinstance(node, (list, tuple)):
            count += 1
            yield path, node
            stack.extend((path + (i,), item) for i, item in enumerate(node))


def operator_keys(value) -> Iterator[str]:
    """The keys that start with $: query operators such as $ne, $gt, $where."""
    for _, node in nodes(value):
        if isinstance(node, dict):
            for key in node:
                if isinstance(key, str) and key.startswith("$"):
                    yield key


def has_operator(value) -> bool:
    return next(operator_keys(value), None) is not None


def javascript(value) -> Iterator[str]:
    """The JavaScript a query runs on the server: $where, and the body of $function."""
    for _, node in nodes(value):
        if isinstance(node, dict):
            where = node.get("$where")
            if isinstance(where, str):
                yield where
            function = node.get("$function")
            if isinstance(function, dict) and isinstance(function.get("body"), str):
                yield function["body"]


def parse_operators(text: str):
    """The document a request value holds, as JSON, if it has operators; else None."""
    stripped = text.strip()
    if stripped[:1] not in ("{", "[") or "$" not in stripped:
        return None
    try:
        document = json.loads(stripped)
    except (ValueError, RecursionError):
        return None
    return document if has_operator(document) else None
