"""SQL: tokenize the statement and see which tokens a request value covers.

Dialects differ in what makes a string, a quoted name or a comment. MySQL and MariaDB take
backslash escapes in strings, double quotes for strings and # comments. PostgreSQL has E''
strings with backslash escapes and $$ dollar-quoted strings, and # is an operator there.
"""

from __future__ import annotations

import re
from typing import List, NamedTuple, Optional

STRUCTURE = "structure"    # the value added or broke SQL syntax: an attack that works
LITERAL = "literal"        # the value sits inside a string literal: built by concatenation
NUMBER = "number"          # the value is a whole number token: built by concatenation
IDENTIFIER = "identifier"  # the value is a whole name or keyword, as in ORDER BY <value>

SQLITE, MYSQL, POSTGRES = "sqlite", "mysql", "postgres"
# Not SQL: the JavaScript MongoDB runs for $where. Its strings, comments and operators are close
# enough for the same classification.
JAVASCRIPT = "javascript"

_RANK = {None: 0, IDENTIFIER: 1, NUMBER: 2, LITERAL: 3, STRUCTURE: 4}

# Characters that can change SQL syntax: quotes, comments, statement separators and escapes.
_META = {
    SQLITE: frozenset("'\"`;#-/*"),
    MYSQL: frozenset("'\"`;#-/*\\"),
    POSTGRES: frozenset("'\";-/*$\\"),
    JAVASCRIPT: frozenset("'\"`;\\/(){}|&+"),
}


class Token(NamedTuple):
    kind: str   # string, quoted, open (a literal left open), comment, number, param, word, op, punct, other
    start: int
    end: int


_NUMBER = r"0[xX][0-9a-fA-F]+|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?"

_SQLITE = r"""
      (?P<ws>\s+)
    | (?P<comment>--[^\n]*|\#[^\n]*|/\*.*?(?:\*/|\Z))
    | (?P<string>[nNeEbBxX]?'(?:[^']|'')*')
    | (?P<quoted>"(?:[^"]|"")*"|`[^`]*`)
    | (?P<open>[nNeEbBxX]?'.*|".*|`.*)
    | (?P<number>NUMBER)
    | (?P<param>\?\d*|%\([^)\s]+\)s|%s|\$\d+|[:@][A-Za-z_]\w*)
    | (?P<word>[^\W\d]\w*)
    | (?P<op><>|<=|>=|!=|==|\|\||::|<<|>>|[-+*/%=<>!~&|^])
    | (?P<punct>[(),;.\[\]{}])
    | (?P<other>.)
"""

# "--" starts a comment only before a space; '...' and "..." are strings with backslash escapes.
_MYSQL = r"""
      (?P<ws>\s+)
    | (?P<comment>--(?=\s|\Z)[^\n]*|\#[^\n]*|/\*.*?(?:\*/|\Z))
    | (?P<string>(?:_[A-Za-z0-9]+|[nNbBxX])?'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")
    | (?P<quoted>`(?:[^`]|``)*`)
    | (?P<open>(?:_[A-Za-z0-9]+|[nNbBxX])?'.*|".*|`.*)
    | (?P<number>NUMBER)
    | (?P<param>\?|%\([^)\s]+\)s|%s|(?<!@)@[A-Za-z_][\w.$]*)
    | (?P<word>[^\W\d]\w*)
    | (?P<op><=>|->>|->|:=|&&|<>|<=|>=|!=|\|\||<<|>>|[-+*/%=<>!~&|^])
    | (?P<punct>[(),;.\[\]{}])
    | (?P<other>.)
"""

# Plain '...' strings keep backslashes as they are (standard_conforming_strings, the default).
_POSTGRES = r"""
      (?P<ws>\s+)
    | (?P<comment>--[^\n]*|/\*.*?(?:\*/|\Z))
    | (?P<string>[eE]'(?:[^'\\]|\\.|'')*'|(?:[uU]&|[nNbBxX])?'(?:[^']|'')*'|\$(?P<tag>(?:[^\W\d]\w*)?)\$.*?\$(?P=tag)\$)
    | (?P<quoted>(?:[uU]&)?"(?:[^"]|"")*")
    | (?P<open>(?:[eE]|[uU]&|[nNbBxX])?'.*|(?:[uU]&)?".*|\$(?:[^\W\d]\w*)?\$.*)
    | (?P<number>NUMBER)
    | (?P<param>%\([^)\s]+\)[sbt]|%[sbt]|\$\d+)
    | (?P<word>[^\W\d][\w$]*)
    | (?P<op>::|->>|->|\#>>|\#>|@>|<@|<>|<=|>=|!=|\|\||<<|>>|[-+*/%=<>!~&|^\#@?])
    | (?P<punct>[(),;.\[\]{}])
    | (?P<other>.)
"""

_JAVASCRIPT = r"""
      (?P<ws>\s+)
    | (?P<comment>//[^\n]*|/\*.*?(?:\*/|\Z))
    | (?P<string>'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`(?:[^`\\]|\\.)*`)
    | (?P<open>['"`].*)
    | (?P<number>NUMBER)
    | (?P<word>[^\W\d][\w$]*|\$[\w$]*)
    | (?P<op>===|!==|==|!=|<=|>=|&&|\|\||=>|\+\+|--|[-+*/%=<>!~&|^?:])
    | (?P<punct>[(),;.\[\]{}])
    | (?P<other>.)
"""

_LEXERS = {name: re.compile(source.replace("NUMBER", _NUMBER), re.VERBOSE | re.DOTALL)
           for name, source in ((SQLITE, _SQLITE), (MYSQL, _MYSQL), (POSTGRES, _POSTGRES),
                                (JAVASCRIPT, _JAVASCRIPT))}


def tokenize(statement: str, dialect: str = SQLITE) -> List[Token]:
    lexer = _LEXERS.get(dialect, _LEXERS[SQLITE])
    tokens = []
    for m in lexer.finditer(statement):
        kind = "string" if m.lastgroup == "tag" else m.lastgroup
        if kind != "ws":
            tokens.append(Token(kind, m.start(), m.end()))
    return tokens


def has_meta(value: str, dialect: str = SQLITE) -> bool:
    meta = _META.get(dialect, _META[SQLITE])
    return any(c in meta for c in value)


def is_broken(statement: str, tokens: List[Token]) -> bool:
    """True if the statement leaves a literal or a comment open, as a lone quote from a request does."""
    for tok in tokens:
        if tok.kind == "open":
            return True
        if tok.kind == "comment" and statement.startswith("/*", tok.start):
            text = statement[tok.start:tok.end]
            if len(text) < 4 or not text.endswith("*/"):
                return True
    return False


def rank(verdict: Optional[str]) -> int:
    return _RANK.get(verdict, 0)


def classify(statement: str, value: str, tokens: Optional[List[Token]] = None,
             dialect: str = SQLITE) -> Optional[str]:
    """How `value` sits in `statement`: STRUCTURE, LITERAL, NUMBER, IDENTIFIER, or None."""
    if not value or value not in statement:
        return None
    if tokens is None:
        tokens = tokenize(statement, dialect)
    worst = None
    start = statement.find(value)
    while start != -1:
        verdict = _classify_span(statement, tokens, start, start + len(value), dialect)
        if rank(verdict) > rank(worst):
            worst = verdict
            if worst == STRUCTURE:
                break
        start = statement.find(value, start + 1)
    return worst


def _content(statement: str, tok: Token):
    """(start, end) of a closed literal's content, between its quotes or $tag$ delimiters."""
    text = statement[tok.start:tok.end]
    if text.startswith("$"):
        n = text.index("$", 1) + 1
        return tok.start + n, tok.end - n
    q = 0
    while text[q] not in "'\"`":
        q += 1
    return tok.start + q + 1, tok.end - 1


def _takes_backslashes(text: str, dialect: str) -> bool:
    if dialect == JAVASCRIPT:
        return True
    if dialect == MYSQL:
        return not text.startswith("`")
    if dialect == POSTGRES:
        return text[:1] in ("e", "E")
    return False


def _escapes_the_quote(statement: str, tok: Token, s: int, e: int, dialect: str) -> bool:
    """A value that ends in an odd number of backslashes escapes the quote the app wrote after it,
    so the literal runs on into the SQL that follows."""
    if not _takes_backslashes(statement[tok.start:tok.end], dialect):
        return False
    value = statement[s:e]
    trailing = len(value) - len(value.rstrip("\\"))
    return trailing % 2 == 1 and statement[e:e + 1] in ("'", '"')


def _alnum(statement: str, i: int) -> bool:
    return 0 <= i < len(statement) and statement[i].isalnum()


def _classify_span(statement: str, tokens: List[Token], s: int, e: int, dialect: str) -> Optional[str]:
    hit = [t for t in tokens if t.start < e and t.end > s]
    if not hit:
        return None
    if len(hit) == 1:
        tok = hit[0]
        if tok.kind == "open":
            return STRUCTURE                        # the value left a literal open
        if tok.kind in ("string", "quoted"):
            start, end = _content(statement, tok)
            if not (start <= s and e <= end):
                return STRUCTURE                    # the value brought its own quotes
            if _escapes_the_quote(statement, tok, s, e, dialect):
                return STRUCTURE
            if _alnum(statement, s - 1) or _alnum(statement, e):
                return None                         # in the middle of a word: a coincidence
            return LITERAL
        if tok.kind == "comment":
            return STRUCTURE if s <= tok.start else None
        if (s, e) != (tok.start, tok.end):
            return None                             # part of a longer token: a coincidence
        if tok.kind == "number":
            return NUMBER
        if tok.kind == "word":
            return IDENTIFIER
        if tok.kind == "param":
            return None
        return STRUCTURE                            # an operator or punctuation from the request
    # Several tokens. A word or number cut at either end may be a coincidence (e.g. "e FROM u"
    # inside "SELECT name FROM users"), unless the value injects SQL syntax or starts/ends on an
    # underscore boundary (e.g. "col_{x}" or "1{x}").
    first, last = hit[0], hit[-1]
    cut_start = first.kind in ("word", "number") and first.start < s
    cut_end = last.kind in ("word", "number") and last.end > e
    if cut_start or cut_end:
        has_syntax = any(t.kind in ("op", "punct", "comment", "open", "string", "quoted") for t in hit)
        underscore_start = cut_start and s > 0 and statement[s - 1] == "_"
        underscore_end = cut_end and e < len(statement) and statement[e] == "_"
        if cut_start and cut_end:
            if not (any(t.kind in ("open", "comment") for t in hit)
                    or (has_syntax and underscore_start and underscore_end)):
                return None
        elif not (has_syntax or underscore_start or underscore_end):
            return None
    if _is_qualified_identifier(statement, hit):
        return IDENTIFIER                           # a qualified name such as users.name
    return STRUCTURE


def _is_qualified_identifier(statement: str, hit: List[Token]) -> bool:
    """True only for dotted names like `users.name`, not space-separated words like `id OR TRUE`."""
    if len(hit) < 3 or len(hit) % 2 == 0:
        return False
    for i, tok in enumerate(hit):
        if i % 2 == 0:
            if tok.kind not in ("word", "quoted"):
                return False
        elif tok.kind != "punct" or statement[tok.start:tok.end] != ".":
            return False
    return True
