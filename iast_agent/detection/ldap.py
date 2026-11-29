"""LDAP: search filters (RFC 4515) and distinguished names (RFC 4514) built with request input."""

from __future__ import annotations

import re
from typing import List, NamedTuple, Optional

STRUCTURE = "structure"   # the value opened or closed a filter, added &, | or !, or split a DN
WILDCARD = "wildcard"     # the value brought * into an assertion, so it matches more entries
VALUE = "value"           # the value sits inside one assertion or attribute value
ATTRIBUTE = "attribute"   # the value is a whole attribute name

_RANK = {None: 0, ATTRIBUTE: 1, VALUE: 2, WILDCARD: 3, STRUCTURE: 4}
_COMPARISON = re.compile(r"~=|>=|<=|:=|=")
_DN_SPECIAL = frozenset(',+;"<>\x00')


class Token(NamedTuple):
    kind: str   # open, close, op, attr, cmp, value, other (filters); type, value (DNs)
    start: int
    end: int


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def has_meta(value: str) -> bool:
    return any(c in "()*\\&|!=,+;\"<>\x00" for c in value)


def is_broken_filter(text: str) -> bool:
    """True if the parentheses of a filter do not match, as a lone ( or ) from a request leaves them."""
    depth = 0
    for i, c in enumerate(text):
        if c in "()" and not _escaped(text, i):
            depth += 1 if c == "(" else -1
            if depth < 0:
                return True
    return depth != 0


def tokenize_filter(text: str) -> List[Token]:
    tokens: List[Token] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "(":
            tokens.append(Token("open", i, i + 1))
            i += 1
        elif c == ")":
            tokens.append(Token("close", i, i + 1))
            i += 1
        elif c in "&|!" and tokens and tokens[-1].kind == "open":
            tokens.append(Token("op", i, i + 1))
            i += 1
        elif c.isspace():
            i += 1
        else:
            j = i
            while j < n and text[j] not in "()":
                j += 1
            match = _COMPARISON.search(text, i, j)
            if match is None:
                tokens.append(Token("other", i, j))
            else:
                tokens.append(Token("attr", i, match.start()))
                tokens.append(Token("cmp", match.start(), match.end()))
                if match.end() < j:
                    tokens.append(Token("value", match.end(), j))
            i = j
    return tokens


def tokenize_dn(dn: str) -> List[Token]:
    """Each attribute type and value of a DN, split at unescaped , + and ;."""
    tokens: List[Token] = []
    start, i, n = 0, 0, len(dn)
    while i <= n:
        if i == n or (dn[i] in ",+;" and not _escaped(dn, i)):
            equals = dn.find("=", start, i)
            if equals == -1:
                tokens.append(Token("value", start, i))
            else:
                tokens.append(Token("type", start, equals))
                tokens.append(Token("value", equals + 1, i))
            start = i + 1
        i += 1
    return tokens


def classify_filter(text: str, value: str, tokens: Optional[List[Token]] = None) -> Optional[str]:
    """How `value` sits in a search filter: STRUCTURE, WILDCARD, VALUE, ATTRIBUTE, or None."""
    return _classify(text, value, tokens or tokenize_filter(text), _filter_span)


def classify_dn(dn: str, value: str, tokens: Optional[List[Token]] = None) -> Optional[str]:
    """How `value` sits in a distinguished name: STRUCTURE, VALUE, ATTRIBUTE, or None."""
    return _classify(dn, value, tokens or tokenize_dn(dn), _dn_span)


def _classify(text, value, tokens, span) -> Optional[str]:
    if not value or value not in text:
        return None
    worst = None
    start = text.find(value)
    while start != -1:
        verdict = span(text, tokens, start, start + len(value))
        if rank(verdict) > rank(worst):
            worst = verdict
            if worst == STRUCTURE:
                break
        start = text.find(value, start + 1)
    return worst


def _filter_span(text: str, tokens: List[Token], s: int, e: int) -> Optional[str]:
    hit = [t for t in tokens if t.start < e and t.end > s]
    if not hit:
        return None
    if len(hit) == 1:
        tok = hit[0]
        if tok.kind == "value":
            if _word_goes_on(text, tok, s - 1) or _word_goes_on(text, tok, e):
                return None  # part of a longer word: a coincidence
            return WILDCARD if "*" in text[s:e] else VALUE
        if tok.kind == "attr":
            return ATTRIBUTE if text[tok.start:tok.end].strip() == text[s:e].strip() else None
    return STRUCTURE  # parentheses, operators or comparisons from the request


def _dn_span(dn: str, tokens: List[Token], s: int, e: int) -> Optional[str]:
    if any(dn[i] in _DN_SPECIAL and not _escaped(dn, i) for i in range(s, e)):
        return STRUCTURE  # it starts another attribute or another RDN
    # A trailing odd number of backslashes escapes the delimiter that follows (e.g. cn=alice\,dc=...)
    value = dn[s:e]
    trailing = len(value) - len(value.rstrip("\\"))
    if trailing % 2 == 1 and dn[e:e + 1] in ",+;":
        return STRUCTURE
    hit = [t for t in tokens if t.start < e and t.end > s]
    if len(hit) != 1:
        return STRUCTURE
    tok = hit[0]
    if tok.kind == "type":
        return ATTRIBUTE if (s, e) == (tok.start, tok.end) else None
    if _word_goes_on(dn, tok, s - 1) or _word_goes_on(dn, tok, e):
        return None
    return VALUE


def _escaped(text: str, i: int) -> bool:
    backslashes = 0
    while i - 1 - backslashes >= 0 and text[i - 1 - backslashes] == "\\":
        backslashes += 1
    return backslashes % 2 == 1


def _word_goes_on(text: str, tok: Token, i: int) -> bool:
    return tok.start <= i < tok.end and text[i].isalnum()
