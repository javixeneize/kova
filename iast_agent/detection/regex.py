"""Regular expressions: did a request value become a pattern, and could it backtrack forever (ReDoS)?"""

from __future__ import annotations

from typing import Optional

NESTED = "nested"    # a group with a quantifier inside, repeated again: (a+)+, (\w*)*, ((a)+)+
PATTERN = "pattern"  # the value is used as a regular expression

_RANK = {None: 0, PATTERN: 1, NESTED: 2}


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def _read_brace_quantifier(text: str, pos: int) -> tuple[bool, int]:
    """Check whether text[pos:] begins with a repeating brace quantifier like {2,}, {1,5} or {10}.
    Returns (is_repeating, next_index)."""
    end = text.find("}", pos + 1)
    if end == -1:
        return False, pos + 1
    body = text[pos + 1:end]
    if "," not in body:
        if body.isdigit():
            return int(body) > 1, end + 1
        return False, pos + 1
    low, high = body.split(",", 1)
    if (low and not low.isdigit()) or (high and not high.isdigit()):
        return False, pos + 1
    if not low and not high:
        return False, pos + 1
    # {0,1} is equivalent to '?'; anything unbounded ({m,}) or with upper bound > 1 can repeat.
    repeating = (high == "") or int(high) > 1
    return repeating, end + 1


_ALL_CATS = frozenset(("alpha", "digit", "under", "space", "other"))
_ESCAPE_CATS = {
    "w": frozenset(("alpha", "digit", "under")),
    "W": frozenset(("space", "other")),
    "d": frozenset(("digit",)),
    "D": frozenset(("alpha", "under", "space", "other")),
    "s": frozenset(("space",)),
    "S": frozenset(("alpha", "digit", "under", "other")),
}


def _char_cat(ch: str) -> str:
    if ch.isdigit():
        return "digit"
    if ch.isalpha():
        return "alpha"
    if ch == "_":
        return "under"
    if ch.isspace():
        return "space"
    return "other"


def _branch_head(branch: str) -> tuple[frozenset[str], frozenset[str]]:
    """Return (exact_literals, broad_categories) for the first token of an alternation branch."""
    if branch.startswith("."):
        return frozenset(), _ALL_CATS
    if branch.startswith("\\") and len(branch) >= 2:
        code = branch[1]
        if code in _ESCAPE_CATS:
            return frozenset(), _ESCAPE_CATS[code]
        return frozenset((code,)), frozenset()
    if branch.startswith("["):
        end = branch.find("]", 1)
        if end != -1:
            inner = branch[1:end]
            negated = inner.startswith("^")
            if negated:
                inner = inner[1:]
            cats = set()
            i = 0
            while i < len(inner):
                if inner[i] == "\\" and i + 1 < len(inner):
                    code = inner[i + 1]
                    cats.update(_ESCAPE_CATS.get(code, (_char_cat(code),)))
                    i += 2
                elif i + 2 < len(inner) and inner[i + 1] == "-":
                    lo, hi = inner[i], inner[i + 2]
                    if lo.isdigit() or hi.isdigit():
                        cats.add("digit")
                    if lo.isalpha() or hi.isalpha():
                        cats.add("alpha")
                    if "_" in (lo, hi) or (ord(lo) <= ord("_") <= ord(hi)):
                        cats.add("under")
                    if not (lo.isalnum() and hi.isalnum()):
                        cats.add("other")
                    i += 3
                else:
                    cats.add(_char_cat(inner[i]))
                    i += 1
            if negated:
                cats = set(_ALL_CATS) - cats if cats else set(_ALL_CATS)
            return frozenset(), frozenset(cats or _ALL_CATS)
    return frozenset((branch[0],)), frozenset()


def _alternation_overlaps(group_body: str) -> bool:
    """Linear check for overlapping top-level alternation branches inside a repeated group
    (e.g. (a|a)+, (a|aa)+, (.|a)+, (\\w|a)+) while keeping disjoint branches like (\\d|[a-z])+ safe."""
    # Strip leading non-capturing/named group prefix like (?:...) or (?P<n>...)
    body = group_body
    if body.startswith("?:") or body.startswith("?>"):
        body = body[2:]
    elif body.startswith("?P<") and ">" in body:
        body = body[body.index(">") + 1:]
    branches = []
    depth = 0
    in_class = False
    start = 0
    i, n = 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        elif c == "|" and depth == 0:
            branches.append(body[start:i])
            start = i + 1
        i += 1
    if not branches:
        return False
    branches.append(body[start:])
    seen_exact: set[str] = set()
    seen_exact_cats: set[str] = set()
    seen_broad: set[str] = set()
    for b in branches:
        if not b:
            return True  # empty branch inside repeated group: (|a)+
        exact, broad = _branch_head(b)
        if broad:
            if (broad & seen_broad) or (broad & seen_exact_cats):
                return True
            seen_broad.update(broad)
        else:
            cats = {_char_cat(ch) for ch in exact}
            if (exact & seen_exact) or (cats & seen_broad):
                return True
            seen_exact.update(exact)
            seen_exact_cats.update(cats)
    return False


def _has_nested_quantifier(pattern: str) -> bool:
    """Linear-time O(N) check for a repeating quantifier enclosing another repeating quantifier
    or overlapping alternation. Skips escapes, character classes [...] and comments (?#...)."""
    stack: list[list] = []  # [has_inner_quantifier, group_body_start_index]
    i, n = 0, len(pattern)
    in_class = False
    while i < n:
        c = pattern[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            if c == "]":
                in_class = False
            i += 1
            continue
        if c == "[":
            in_class = True
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":  # literal ']' as first char in class
                i += 1
            continue
        if c == "(":
            if i + 2 < n and pattern[i + 1:i + 3] == "?#":
                close = pattern.find(")", i + 3)
                i = n if close == -1 else close + 1
                continue
            stack.append([False, i + 1])
            i += 1
            continue
        if c == ")":
            frame = stack.pop() if stack else [False, i]
            inner, body_start = frame[0], frame[1]
            body_end = i
            i += 1
            # Check if this group is followed by a repeating quantifier.
            j = i
            while j < n and pattern[j].isspace():
                j += 1
            repeating = False
            if j < n:
                if pattern[j] in ("+", "*"):
                    repeating = True
                    i = j + 1
                elif pattern[j] == "{":
                    repeating, next_i = _read_brace_quantifier(pattern, j)
                    if repeating:
                        i = next_i
            if repeating:
                if inner or _alternation_overlaps(pattern[body_start:body_end]):
                    return True
                if stack:
                    stack[-1][0] = True
            elif inner and stack:
                stack[-1][0] = True
            continue
        if c in ("+", "*"):
            if stack:
                stack[-1][0] = True
            i += 1
            continue
        if c == "{":
            repeating, next_i = _read_brace_quantifier(pattern, i)
            if repeating and stack:
                stack[-1][0] = True
            i = next_i
            continue
        i += 1
    return False


def classify(pattern: str, value: str) -> Optional[str]:
    if not value or value not in pattern:
        return None
    return NESTED if _has_nested_quantifier(value) else PATTERN
