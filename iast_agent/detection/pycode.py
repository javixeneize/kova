"""Python source for eval and exec: did a request value add code, or stay inside one literal?"""

from __future__ import annotations

import io
import token
import tokenize
from typing import List, Optional, Tuple

STRUCTURE = "structure"  # the value added code (operators, calls, statements) or broke a literal
LITERAL = "literal"      # the value is one string, number or name

_RANK = {None: 0, LITERAL: 1, STRUCTURE: 2}
_SKIP = {token.NEWLINE, token.NL, token.INDENT, token.DEDENT, token.ENDMARKER}
_STRING_PARTS = {token.STRING, getattr(token, "FSTRING_MIDDLE", -1), getattr(token, "TSTRING_MIDDLE", -1)}
_META = set("()[]{}'\";\n\\")


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def has_meta(value: str) -> bool:
    return any(c in _META for c in value)


def _tokens(code: str) -> Optional[List[Tuple[int, int, int]]]:
    """(type, start, end) of each token, as offsets into `code`; None if it does not tokenize."""
    offsets = [0]
    for line in code.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    found = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(code).readline):
            if tok.type in _SKIP:
                continue
            start = offsets[tok.start[0] - 1] + tok.start[1]
            end = offsets[tok.end[0] - 1] + tok.end[1]
            found.append((tok.type, start, end))
    except (tokenize.TokenError, SyntaxError, IndexError):
        return None
    return found


def _string_content(code: str, start: int, end: int) -> Tuple[int, int]:
    text = code[start:end]
    quote = next((i for i, c in enumerate(text) if c in "'\""), None)
    if quote is None:  # an f-string middle part: all of it is content
        return start, end
    width = 3 if text[quote:quote + 3] in ('"""', "'''") else 1
    return start + quote + width, end - width


def _escapes_quote(code: str, tok_start: int, tok_end: int, start: int, end: int) -> bool:
    """A value ending in an odd number of backslashes escapes the closing quote of a non-raw string."""
    text = code[tok_start:tok_end]
    quote_idx = next((i for i, c in enumerate(text) if c in "'\""), None)
    if quote_idx is None:
        return False
    prefix = text[:quote_idx].lower()
    if "r" in prefix:
        return False
    value = code[start:end]
    trailing = len(value) - len(value.rstrip("\\"))
    return trailing % 2 == 1 and code[end:end + 1] in ("'", '"')


def classify(code: str, value: str) -> Optional[str]:
    if not value or value not in code:
        return None
    tokens = _tokens(code)
    if tokens is None:
        return STRUCTURE if has_meta(value) else None
    worst = None
    start = code.find(value)
    while start != -1:
        end = start + len(value)
        hit = [t for t in tokens if t[1] < end and t[2] > start]
        verdict = None
        if len(hit) == 1:
            kind, t_start, t_end = hit[0]
            if kind in _STRING_PARTS:
                first, last = _string_content(code, t_start, t_end)
                if not (first <= start and end <= last):
                    verdict = STRUCTURE
                elif kind == token.STRING and _escapes_quote(code, t_start, t_end, start, end):
                    verdict = STRUCTURE
                else:
                    verdict = LITERAL
            elif (t_start, t_end) == (start, end):
                verdict = LITERAL if kind in (token.NUMBER, token.NAME) else STRUCTURE
        elif hit:
            first, last = hit[0], hit[-1]
            cut_start = first[0] in (token.NAME, token.NUMBER) and first[1] < start
            cut_end = last[0] in (token.NAME, token.NUMBER) and last[2] > end
            if not (cut_start or cut_end):
                verdict = STRUCTURE
            elif not (cut_start and cut_end):
                has_syntax = any(t[0] in (token.OP, token.STRING, token.ERRORTOKEN) for t in hit)
                underscore = (cut_start and start > 0 and code[start - 1] == "_") or \
                             (cut_end and end < len(code) and code[end] == "_")
                if has_syntax or underscore:
                    verdict = STRUCTURE
        if rank(verdict) > rank(worst):
            worst = verdict
            if worst == STRUCTURE:
                break
        start = code.find(value, start + 1)
    return worst
