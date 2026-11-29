"""Template sources (Jinja2): did a request value add template syntax, or only text?"""

from __future__ import annotations

import re
from typing import Optional

SYNTAX = "syntax"  # the value brought {{ }}, {% %} or {# #}: the attacker writes template code
TEXT = "text"      # the value is plain text concatenated into the template's source

_RANK = {None: 0, TEXT: 1, SYNTAX: 2}
# Require real template syntax rather than bare 2-char delimiters like "{{" that appear in every template.
# The span between an opener and its closer is bounded: unbounded, a value with many "{{" and no
# closer took quadratic time, and this runs on request values.
_SYNTAX = re.compile(r"\{\{[-+]?\s*[^\s{}]+|\{%[-+]?\s*[A-Za-z_]|(?:\{\{|\{%|\{#).{1,256}?(?:\}\}|%\}|#\})", re.DOTALL)


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def has_meta(value: str) -> bool:
    return bool(_SYNTAX.search(value))


def classify(source: str, value: str) -> Optional[str]:
    if not value or value not in source:
        return None
    if has_meta(value):
        return SYNTAX
    if not any(c.isalnum() for c in value):
        return None
    # Plain text must sit on a word boundary to avoid coincidental substring hits.
    start = source.find(value)
    while start != -1:
        end = start + len(value)
        before = source[start - 1] if start > 0 else ""
        after = source[end] if end < len(source) else ""
        if not before.isalnum() and not after.isalnum():
            return TEXT
        start = source.find(value, start + 1)
    return None
