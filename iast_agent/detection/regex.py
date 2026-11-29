"""Regular expressions: did a request value become a pattern, and could it backtrack forever (ReDoS)?"""

from __future__ import annotations

from typing import Optional

NESTED = "nested"    # a group with a quantifier inside, repeated again: (a+)+, (\w*)*, ((a)+)+
PATTERN = "pattern"  # the value is used as a regular expression

_RANK = {None: 0, PATTERN: 1, NESTED: 2}


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def _read_brace_quantifier(text: str, pos: int) -> tuple[bool, int]:
    """Check whether text[pos:] begins with a variable/unbounded brace quantifier like {2,} or {1,5}.
    Returns (is_repeating, next_index)."""
    end = text.find("}", pos + 1)
    if end == -1:
        return False, pos + 1
    body = text[pos + 1:end]
    if "," not in body:
        return False, end + 1
    low, high = body.split(",", 1)
    if (low and not low.isdigit()) or (high and not high.isdigit()):
        return False, pos + 1
    if not low and not high:
        return False, pos + 1
    # {0,1} is equivalent to '?'; anything unbounded ({m,}) or with upper bound > 1 can repeat.
    repeating = (high == "") or int(high) > 1
    return repeating, end + 1


def _has_nested_quantifier(pattern: str) -> bool:
    """Linear-time O(N) check for a repeating quantifier enclosing another repeating quantifier.
    Skips escapes, character classes [...] and comments (?#...), and handles nested groups ((a)+)+."""
    stack: list[bool] = []  # for each open group, whether it contains a repeating quantifier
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
            stack.append(False)
            i += 1
            continue
        if c == ")":
            inner = stack.pop() if stack else False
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
                if inner:
                    return True
                if stack:
                    stack[-1] = True
            elif inner and stack:
                stack[-1] = True
            continue
        if c in ("+", "*"):
            if stack:
                stack[-1] = True
            i += 1
            continue
        if c == "{":
            repeating, next_i = _read_brace_quantifier(pattern, i)
            if repeating and stack:
                stack[-1] = True
            i = next_i
            continue
        i += 1
    return False


def classify(pattern: str, value: str) -> Optional[str]:
    if not value or value not in pattern:
        return None
    return NESTED if _has_nested_quantifier(value) else PATTERN
