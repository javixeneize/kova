"""Commands: for a shell string, track the quoting; for an argv list, look at each argument."""

from __future__ import annotations

from typing import Iterable, Optional, Sequence

STRUCTURE = "structure"    # the value added shell syntax (; | & $( ` newline) or broke the quoting
EXECUTABLE = "executable"  # the value chose the program to run
WORD = "word"              # the value is a word of a shell command: built by concatenation
ARGUMENT = "argument"      # the value has spaces, so it splits into extra arguments
OPTION = "option"          # the value starts with '-' where an argument goes

_RANK = {None: 0, ARGUMENT: 1, WORD: 2, EXECUTABLE: 3, OPTION: 4, STRUCTURE: 5}

_ACTIVE_UNQUOTED = frozenset(";&|<>()$`\\\"'\n\r")
_ACTIVE_IN_DOUBLE = frozenset('"$`\\')


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def has_meta(value: str) -> bool:
    return any(c in _ACTIVE_UNQUOTED for c in value)


def quote_state(command: str, pos: int) -> Optional[str]:
    """None, "'" or '"': the quoting in force at `pos`."""
    state = None
    i = 0
    while i < pos:
        c = command[i]
        if state is None:
            if c == "\\":
                i += 2
                continue
            if c in ("'", '"'):
                state = c
        elif state == "'":
            if c == "'":
                state = None
        else:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                state = None
        i += 1
    return state


def is_broken(command: str) -> bool:
    """True if the command leaves a quote open, as a lone quote from a request does."""
    return quote_state(command, len(command)) is not None


def classify_shell(command: str, value: str) -> Optional[str]:
    """How `value` sits in a command that a shell will parse."""
    if not value or value not in command:
        return None
    worst = None
    start = command.find(value)
    while start != -1:
        verdict = _at(command, value, start)
        if rank(verdict) > rank(worst):
            worst = verdict
            if worst == STRUCTURE:
                break
        start = command.find(value, start + 1)
    return worst


def _at(command: str, value: str, start: int) -> Optional[str]:
    end = start + len(value)
    state = quote_state(command, start)
    if state is None:
        if any(c in _ACTIVE_UNQUOTED for c in value):
            return STRUCTURE
    elif state == "'":
        if "'" in value:
            return STRUCTURE
    elif any(c in _ACTIVE_IN_DOUBLE for c in value):
        return STRUCTURE
    # No syntax added. A match in the middle of a word is a coincidence.
    if (start > 0 and command[start - 1].isalnum()) or (end < len(command) and command[end].isalnum()):
        return None
    if state is None:
        if (value.startswith("-") and (start == 0 or command[start - 1].isspace())) or \
                any(part.startswith("-") for part in value.split()[1:]):
            return OPTION
        if any(c.isspace() for c in value):
            return ARGUMENT
    return WORD


def classify_argv(argv: Sequence[str], value: str, skip: Iterable[int] = ()) -> Optional[str]:
    """For a command run without a shell. `skip` lists positions that are literals in the code."""
    skip = set(skip)
    worst = None
    for i, arg in enumerate(argv):
        if i in skip or value not in arg:
            continue
        if i == 0 and (arg == value or arg.endswith(("/" + value, "\\" + value))):
            verdict = EXECUTABLE
        elif arg == value and value.startswith("-"):
            verdict = OPTION
        else:
            continue
        if rank(verdict) > rank(worst):
            worst = verdict
    return worst
