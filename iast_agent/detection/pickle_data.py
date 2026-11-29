"""Pickles: did the bytes come from the request, and do they import something that runs code?

The opcodes are read with pickletools, which never executes anything.
"""

from __future__ import annotations

import base64
import binascii
import pickletools
import re
from typing import Iterator, Optional

GADGET = "gadget"  # the pickle imports os, subprocess, builtins... : loading it runs the attacker's code
DATA = "data"      # request data reached the unpickler, which is enough to run code

_RANK = {None: 0, DATA: 1, GADGET: 2}
_DANGEROUS = {
    "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "sys", "shutil", "importlib", "socket",
    "pty", "runpy", "code", "commands", "webbrowser", "ctypes", "platform", "pickle", "marshal", "types",
    "operator", "functools", "timeit", "bdb", "pdb", "pydoc", "doctest", "codecs", "asyncio",
    "multiprocessing", "urllib", "http", "ssl", "tempfile", "pathlib", "io", "linecache", "tokenize",
    "inspect", "gc", "signal", "threading", "logging", "cProfile", "profile", "venv", "pkgutil", "pip",
    "setuptools", "antigravity", "pipes", "uuid", "sysconfig", "fileinput", "zipimport", "ensurepip",
    "xmlrpc", "smtplib", "imaplib", "poplib", "trace", "distutils", "socketserver", "jinja2", "flask",
    "werkzeug", "django",
}
_URLSAFE_B64 = re.compile(r"^[A-Za-z0-9_-]+=*$")
_STRING_OPS = frozenset({
    "STRING", "BINSTRING", "SHORT_BINSTRING", "UNICODE", "BINUNICODE", "SHORT_BINUNICODE", "BINUNICODE8",
})
_MARK = object()


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def _decodings(value: str) -> Iterator[bytes]:
    yield value.encode("utf-8", "surrogateescape")
    try:
        latin = value.encode("latin-1")
        yield latin
    except UnicodeEncodeError:
        pass
    padded = value + "=" * (-len(value) % 4)
    try:
        yield base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        pass
    if _URLSAFE_B64.match(padded):
        try:
            yield base64.urlsafe_b64decode(padded.encode("ascii"))
        except (binascii.Error, ValueError, UnicodeEncodeError):
            pass
    try:
        yield bytes.fromhex(value)
    except ValueError:
        pass


def matches(data: bytes, value: str) -> bool:
    """True if `data` is the value, or the value decoded from base64 or hex."""
    return any(candidate and (candidate == data or (len(candidate) >= 8 and candidate in data))
               for candidate in _decodings(value))


def _pop_to_mark(stack: list) -> None:
    while stack:
        if stack.pop() is _MARK:
            return


def _imports_dangerous(data: bytes) -> bool:
    """Simulate the pickle operand stack and memo table so POP, DUP and GET/MEMOIZE cannot hide
    a dangerous module import behind decoy values."""
    stack: list = []
    memo: dict = {}
    try:
        for opcode, arg, _ in pickletools.genops(data):
            name = opcode.name
            if name in ("GLOBAL", "INST") and isinstance(arg, str):
                if arg.split(" ")[0].split(".")[0] in _DANGEROUS:
                    return True
                if name == "INST":
                    _pop_to_mark(stack)
                stack.append(None)
            elif name == "STACK_GLOBAL":
                _attr = stack.pop() if stack else None
                module = stack.pop() if stack else None
                if isinstance(module, str) and module.split(".")[0] in _DANGEROUS:
                    return True
                stack.append(None)
            elif name in _STRING_OPS and isinstance(arg, str):
                stack.append(arg)
            elif name == "MARK":
                stack.append(_MARK)
            elif name == "POP":
                if stack:
                    stack.pop()
            elif name == "POP_MARK":
                _pop_to_mark(stack)
            elif name == "DUP":
                if stack:
                    stack.append(stack[-1])
            elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                if stack:
                    memo[arg] = stack[-1]
            elif name == "MEMOIZE":
                if stack:
                    memo[len(memo)] = stack[-1]
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                stack.append(memo.get(arg))
            else:
                before = opcode.stack_before
                if pickletools.markobject in before:
                    _pop_to_mark(stack)
                    extra = before.index(pickletools.markobject)
                    for _ in range(extra):
                        if stack:
                            stack.pop()
                else:
                    for _ in range(len(before)):
                        if stack:
                            stack.pop()
                for _ in range(len(opcode.stack_after)):
                    stack.append(None)
    except Exception:  # not a well-formed pickle: unpickling it is still the problem
        return False
    return False


def classify(data: bytes, value: str) -> Optional[str]:
    if not matches(data, value):
        return None
    return GADGET if _imports_dangerous(data) else DATA
