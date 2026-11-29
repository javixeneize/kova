"""File paths: did a request value climb out of its folder, or only choose a name?"""

from __future__ import annotations

import re
from typing import Optional

# An attack: the value climbs out with "..", carries a NUL byte, or is an absolute path to the
# system's files or to someone's secrets.
TRAVERSAL = "traversal"
# The value is a whole absolute path anywhere else. The code lets a request pick any file, but the
# request may well be the app's own frontend sending one of its paths: not an attack by itself.
ABSOLUTE = "absolute"
COMPONENT = "component"  # the value is a whole file or folder name in the path

_RANK = {None: 0, COMPONENT: 1, ABSOLUTE: 2, TRAVERSAL: 3}
_DOTDOT = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_SEPARATORS = "/\\"
# Where an attack with a whole path goes: system files and folders, network shares, and the
# secrets kept in a home folder.
_SENSITIVE = re.compile(
    r"^(?:/(?:private/)?(?:etc|proc|sys|dev|root|boot)(?:/|$)|/var/(?:log|run)(?:/|$)"
    r"|[A-Za-z]:[\\/](?:windows|winnt|inetpub|boot\.ini)(?:[\\/]|$)|[\\/]{2})"
    r"|[\\/]\.(?:ssh|aws|gnupg|git|kube|docker)(?:[\\/]|$)"
    r"|[\\/](?:\.env|\.htpasswd|\.netrc|\.pgpass|\.bash_history|id_rsa|id_ed25519|shadow|passwd)$",
    re.IGNORECASE,
)


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def has_meta(value: str) -> bool:
    return ".." in value or "\x00" in value or (len(value) > 1 and value[0] in _SEPARATORS)


def _has_dotdot_segment(path: str, value: str) -> bool:
    """True if `value` creates or matches an actual '..' path segment in `path` (not 'foo..bar')."""
    start = path.find(value)
    while start != -1:
        end = start + len(value)
        idx = path.find("..", start, end)
        while idx != -1:
            before = path[idx - 1] if idx > 0 else "/"
            after = path[idx + 2] if idx + 2 < len(path) else "/"
            if before in _SEPARATORS and after in _SEPARATORS:
                return True
            idx = path.find("..", idx + 1, end)
        start = path.find(value, start + 1)
    return False


def classify(path: str, value: str) -> Optional[str]:
    if not value or value not in path:
        return None
    if "\x00" in value or (_DOTDOT.search(value) and _has_dotdot_segment(path, value)):
        return TRAVERSAL
    if len(value) > 1 and (value[0] in _SEPARATORS or _DRIVE.match(value)) and path.startswith(value):
        return TRAVERSAL if _SENSITIVE.search(value) else ABSOLUTE
    # A harmless value only counts as a whole name in the path, not as part of one.
    start = path.find(value)
    while start != -1:
        end = start + len(value)
        before = path[start - 1] if start else "/"
        after = path[end] if end < len(path) else "/"
        if before in _SEPARATORS and (after in _SEPARATORS or after == "."):
            return COMPONENT
        start = path.find(value, start + 1)
    return None
