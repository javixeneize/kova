"""What every sink does: match the request's values, classify them, record, and block if asked.

A finding's kind is "exploit" when the input really changed the syntax or the target (an attack that
works), and "vulnerable" when the code builds the query, command, path or URL from input, even if
this input was harmless. Only exploits are blocked.
"""

from __future__ import annotations

import os
import sys
from typing import Callable, List, Optional, Sequence, Tuple

from .. import identity, log, reporter
from ..agent import config
from ..context import RequestContext, Source, busy, current, guard
from ..detection import ldap as ldap_syntax, nosql, path, pickle_data, pycode, regex, shell, sql, template, url, xmldoc
from ..errors import IastBlocked
from ..frames import caller_is_app, is_code_constant
from ..rules import RULES

# verdict: (rule, CWE, kind, confidence, message). The severity is the rule's (rules.py): an SQL
# injection is as serious whether or not an attack was seen; the kind and the confidence say that.
_SQL = {
    sql.STRUCTURE: ("sql-injection", 89, "exploit", "high",
                    "Request input changed the structure of an SQL query"),
    sql.LITERAL: ("sql-injection", 89, "vulnerable", "medium",
                  "Request input was concatenated into an SQL query"),
    sql.NUMBER: ("sql-injection", 89, "vulnerable", "medium",
                 "Request input was concatenated into an SQL query as a number"),
    sql.IDENTIFIER: ("sql-injection", 89, "vulnerable", "low",
                     "Request input was used as an SQL name or keyword"),
}
_SHELL = {
    shell.STRUCTURE: ("command-injection", 78, "exploit", "high",
                      "Request input changed the structure of a shell command"),
    shell.EXECUTABLE: ("command-injection", 78, "vulnerable", "high",
                       "Request input chose the program to run"),
    shell.WORD: ("command-injection", 78, "vulnerable", "medium",
                 "Request input was concatenated into a shell command"),
    shell.ARGUMENT: ("argument-injection", 88, "vulnerable", "medium",
                     "Request input with spaces was concatenated into a shell command, so it can add arguments"),
    shell.OPTION: ("argument-injection", 88, "exploit", "medium",
                   "Request input starting with '-' reached a command as an option"),
}
_PATH = {
    path.TRAVERSAL: ("path-traversal", 22, "exploit", "high",
                     "Request input climbed out of its folder in a file path"),
    path.ABSOLUTE: ("path-traversal", 22, "vulnerable", "high",
                    "Request input chose the whole file path"),
    path.COMPONENT: ("path-traversal", 22, "vulnerable", "medium",
                     "Request input chose a file or folder name"),
}
_FETCH = {
    url.INTERNAL: ("ssrf", 918, "exploit", "high",
                   "Request input pointed a server-side request at an internal address or an unsafe scheme"),
    url.DESTINATION: ("ssrf", 918, "vulnerable", "medium",
                      "Request input chose the host of a server-side request"),
}
_CODE = {
    pycode.STRUCTURE: ("code-injection", 94, "exploit", "high",
                       "Request input added Python code to eval or exec"),
    pycode.LITERAL: ("code-injection", 94, "vulnerable", "medium",
                     "Request input was concatenated into code for eval or exec"),
}
_TEMPLATE = {
    template.SYNTAX: ("ssti", 1336, "exploit", "high",
                      "Request input added syntax to a template's source"),
    template.TEXT: ("ssti", 1336, "vulnerable", "medium",
                    "Request input was concatenated into a template's source"),
}
_PICKLE = {
    pickle_data.GADGET: ("insecure-deserialization", 502, "exploit", "high",
                         "A pickle from the request imports code that can run commands"),
    pickle_data.DATA: ("insecure-deserialization", 502, "vulnerable", "high",
                       "Request data was unpickled"),
}
_REGEX = {
    regex.NESTED: ("regex-injection", 1333, "exploit", "high",
                   "Request input with nested quantifiers was used as a regular expression"),
    regex.PATTERN: ("regex-injection", 1333, "vulnerable", "medium",
                    "Request input was used as a regular expression"),
}
_NOSQL = {
    "operator": ("nosql-injection", 943, "exploit", "high",
                 "Request input added query operators to a MongoDB query"),
    "key": ("nosql-injection", 943, "exploit", "high",
            "Request input chose an operator of a MongoDB query"),
}
_NOSQL_JS = {
    sql.STRUCTURE: ("nosql-injection", 943, "exploit", "high",
                    "Request input changed the JavaScript a MongoDB query runs"),
    sql.LITERAL: ("nosql-injection", 943, "vulnerable", "high",
                  "Request input was put into the JavaScript a MongoDB query runs"),
    sql.NUMBER: ("nosql-injection", 943, "vulnerable", "medium",
                 "Request input was put into the JavaScript a MongoDB query runs"),
    sql.IDENTIFIER: ("nosql-injection", 943, "vulnerable", "medium",
                     "Request input chose a name in the JavaScript a MongoDB query runs"),
}

_LDAP = {
    ldap_syntax.STRUCTURE: ("ldap-injection", 90, "exploit", "high",
                     "Request input changed the structure of an LDAP filter"),
    ldap_syntax.WILDCARD: ("ldap-injection", 90, "exploit", "medium",
                    "Request input added a wildcard to an LDAP filter"),
    ldap_syntax.VALUE: ("ldap-injection", 90, "vulnerable", "high",
                 "Request input was put into an LDAP filter without escaping"),
    ldap_syntax.ATTRIBUTE: ("ldap-injection", 90, "vulnerable", "medium",
                     "Request input chose an attribute of an LDAP filter"),
}
_LDAP_DN = {
    ldap_syntax.STRUCTURE: ("ldap-injection", 90, "exploit", "high",
                     "Request input changed the structure of an LDAP DN"),
    ldap_syntax.VALUE: ("ldap-injection", 90, "vulnerable", "high",
                 "Request input was put into an LDAP DN without escaping"),
    ldap_syntax.ATTRIBUTE: ("ldap-injection", 90, "vulnerable", "medium",
                     "Request input chose an attribute of an LDAP DN"),
}
LDAP_FILTER_ESCAPED = "ldap filter escaped values"  # harmless values escaped with escape_filter_chars
LDAP_DN_ESCAPED = "ldap dn escaped values"          # harmless values escaped with escape_rdn
LDAP_ESCAPED = LDAP_FILTER_ESCAPED                  # backwards-compatible alias

_XXE = {
    "external": ("xxe", 611, "exploit", "high",
                 "Request XML declared external entities, and the parser resolves them"),
    "parser": ("xxe", 611, "vulnerable", "high",
               "Request XML was parsed with external entities turned on"),
}

_SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "x-api-key", "x-auth-token",
    "x-access-token", "x-csrf-token", "api-key", "x-secret-key", "x-amz-security-token",
})
_SENSITIVE_PARAM_WORDS = ("password", "passwd", "secret", "token", "api_key", "apikey", "private_key")


def guarded(analyze: Callable[[RequestContext], Optional[dict]]) -> None:
    """Run a sink's analysis for the current request without ever breaking the app.
    Raises IastBlocked when the finding must be blocked."""
    if not config().enabled or busy():
        return
    ctx = current()
    if ctx is None:
        return
    try:
        with guard():
            finding = analyze(ctx)
    except Exception:
        log.exception("analysis failed")
        return
    if finding is not None and finding.get("blocked"):
        ctx.notes["blocked"] = finding
        raise IastBlocked(finding)


def text_of(value) -> str:
    """A str for a path, URL or similar argument, or '' when it is something else."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, os.PathLike)):
        try:
            return os.fsdecode(value)
        except Exception:
            return ""
    return ""


def analyze_sql(ctx: RequestContext, statement: str, sink: str, dialect: str = sql.SQLITE) -> Optional[dict]:
    tokens = []
    minimum = config().min_length

    def classify(text: str, value: str):
        if not tokens:
            tokens.append(sql.tokenize(text, dialect))
        # A value shorter than IAST_MIN_LENGTH is here only for its quotes or comment marks, and a
        # lone ' from the request matches every literal. It counts when the statement is broken.
        if len(value) < minimum and not sql.is_broken(text, tokens[0]):
            return None
        return sql.classify(text, value, tokens[0], dialect)

    return _analyze(ctx, statement, sink, _SQL, classify, sql.rank, lambda value: sql.has_meta(value, dialect))


def analyze_shell(ctx: RequestContext, command: str, sink: str) -> Optional[dict]:
    minimum = config().min_length

    def classify(text: str, value: str):
        # A 1-2 char metacharacter such as '|' matches pipes the app wrote itself; short values
        # only count when they leave the quoting broken (like a lone quote from a scanner).
        if len(value) < minimum and not shell.is_broken(text):
            return None
        return shell.classify_shell(text, value)

    return _analyze(ctx, command, sink, _SHELL, classify, shell.rank, shell.has_meta)


def analyze_argv(ctx: RequestContext, argv: Sequence[str], sink: str) -> Optional[dict]:
    minimum = config().min_length
    candidates = [s for s in ctx.sources
                  if (len(s.value) >= minimum or s.value.startswith("-")) and any(s.value in a for a in argv)]
    if not candidates:
        return None
    literals = [i for i, arg in enumerate(argv) if is_code_constant(arg)]
    worst = _worst(candidates, lambda value: shell.classify_argv(argv, value, literals), shell.rank)
    if worst is None:
        return None
    return emit(ctx, _SHELL[worst[0]], sink, " ".join(argv), worst[1])


def analyze_path(ctx: RequestContext, file_path: str, sink: str) -> Optional[dict]:
    return _analyze(ctx, file_path, sink, _PATH, path.classify, path.rank, path.has_meta, require_app=True)


def analyze_fetch(ctx: RequestContext, target: str, sink: str) -> Optional[dict]:
    return _analyze(ctx, target, sink, _FETCH, url.classify_fetch, url.rank, url.has_meta)


def analyze_code(ctx: RequestContext, source: str, sink: str) -> Optional[dict]:
    return _analyze(ctx, source, sink, _CODE, pycode.classify, pycode.rank, pycode.has_meta, require_app=True)


def analyze_template(ctx: RequestContext, source: str, sink: str) -> Optional[dict]:
    return _analyze(ctx, source, sink, _TEMPLATE, template.classify, template.rank, template.has_meta)


def analyze_regex(ctx: RequestContext, pattern: str, sink: str) -> Optional[dict]:
    return _analyze(ctx, pattern, sink, _REGEX, regex.classify, regex.rank, None, require_app=True)


def analyze_mongo(ctx: RequestContext, documents: Sequence, sink: str) -> Optional[dict]:
    """The filters, updates and pipelines a MongoDB call got. A plain value is data to MongoDB;
    what counts is an object with operators from the request, an operator the request chose, and
    request input in the JavaScript of $where or $function."""
    injected = {}
    injected_keys = {}
    for source in ctx.sources:
        document = nosql.parse_operators(source.value)
        if document is not None:
            injected.setdefault(nosql.canonical(document), source)
            for op_key in nosql.operator_keys(document):
                injected_keys.setdefault(op_key, source)
    chosen = {s.value: s for s in ctx.sources if s.value.startswith("$")}
    for document in documents:
        shown = nosql.canonical(document)
        if injected:
            for _, node in nosql.nodes(document):
                source = injected.get(nosql.canonical(node))
                if source is not None:
                    return emit(ctx, _NOSQL["operator"], sink, shown, source)
        for key in nosql.operator_keys(document):
            if not is_code_constant(key):
                if key in chosen:
                    return emit(ctx, _NOSQL["key"], sink, shown, chosen[key])
                if key in injected_keys:
                    return emit(ctx, _NOSQL["operator"], sink, shown, injected_keys[key])
        for code in nosql.javascript(document):
            finding = _analyze(ctx, code, sink, _NOSQL_JS, _classifier(code, sql.JAVASCRIPT), sql.rank,
                               lambda value: sql.has_meta(value, sql.JAVASCRIPT))
            if finding is not None:
                return finding
    return None


def _classifier(code: str, dialect: str) -> Callable:
    """sql.classify for one statement, tokenized once; short values count only if it is broken."""
    tokens = sql.tokenize(code, dialect)
    minimum = config().min_length

    def classify(text: str, value: str):
        if len(value) < minimum and not sql.is_broken(text, tokens):
            return None
        return sql.classify(text, value, tokens, dialect)

    return classify


def analyze_ldap_filter(ctx: RequestContext, search_filter: str, sink: str) -> Optional[dict]:
    tokens = ldap_syntax.tokenize_filter(search_filter)
    minimum = config().min_length
    escaped = ctx.notes.get(LDAP_FILTER_ESCAPED, ())

    def classify(text: str, value: str):
        if value in escaped:
            return None
        # A short value counts when it is a wildcard (user=* is the classic login bypass) or when
        # it leaves the filter broken; a lone ( or = from the request would match every filter.
        # Filters the app writes as literals are skipped before this.
        if len(value) < minimum and "*" not in value and not ldap_syntax.is_broken_filter(text):
            return None
        return ldap_syntax.classify_filter(text, value, tokens)

    return _analyze(ctx, search_filter, sink, _LDAP, classify, ldap_syntax.rank, ldap_syntax.has_meta)


def analyze_ldap_dn(ctx: RequestContext, dn: str, sink: str) -> Optional[dict]:
    tokens = ldap_syntax.tokenize_dn(dn)
    minimum = config().min_length
    escaped = ctx.notes.get(LDAP_DN_ESCAPED, ())

    def classify(text: str, value: str):
        if value in escaped or len(value) < minimum:
            return None
        return ldap_syntax.classify_dn(text, value, tokens)

    return _analyze(ctx, dn, sink, _LDAP_DN, classify, ldap_syntax.rank, ldap_syntax.has_meta)


def analyze_xml(ctx: RequestContext, document: str, sink: str) -> Optional[dict]:
    """XML that a parser resolving external entities got. It counts when the request wrote the
    document, and is an exploit when both the request value and the parsed document declare
    external entities."""
    if "<" not in document:
        return None
    head = xmldoc.strip_prolog(document)
    if not head.startswith("<"):
        return None
    doc_has_external = xmldoc.external_entities(document)
    for source in ctx.sources:
        mine = xmldoc.strip_prolog(source.value)
        if len(mine) < 5 or not mine.startswith("<") or ">" not in mine:
            continue
        matched = (head == mine) or (
            len(mine) >= 12 and (head.startswith(mine[:128]) or mine.startswith(head[:128]) or mine[:128] in document)
        )
        if matched:
            rule = _XXE["external"] if (doc_has_external and xmldoc.external_entities(source.value)) else _XXE["parser"]
            return emit(ctx, rule, sink, document, source)
    return None


def analyze_pickle(ctx: RequestContext, data: bytes, sink: str) -> Optional[dict]:
    minimum = config().min_length
    candidates = [s for s in ctx.sources if len(s.value) >= minimum and pickle_data.matches(data, s.value)]
    worst = _worst(candidates, lambda value: pickle_data.classify(data, value), pickle_data.rank)
    if worst is None:
        return None
    return emit(ctx, _PICKLE[worst[0]], sink, repr(data[:300]), worst[1])


def analyze_hash(ctx: RequestContext, data: bytes, algorithm: str, sink: str) -> Optional[dict]:
    minimum = max(config().min_length, 4)
    for source in ctx.sources:
        if len(source.value) >= minimum and source.value.encode("utf-8", "surrogateescape") in data:
            if not caller_is_app():  # libraries hash request data for ETags and cache keys
                return None
            rule = ("weak-hash", 328, "vulnerable", "medium", f"Request input was hashed with {algorithm}")
            # What gets hashed is often a password: keep it out of the finding.
            return emit(ctx, rule, sink, f"{sink}(<{len(data)} bytes>)", source, redact=True)
    return None


def _analyze(ctx: RequestContext, text: str, sink: str, table: dict, classify: Callable, rank: Callable,
             has_meta: Optional[Callable] = None, require_app: bool = False) -> Optional[dict]:
    if not text:
        return None
    minimum = config().min_length
    candidates = [s for s in ctx.sources
                  if s.value in text and (len(s.value) >= minimum or (has_meta is not None and has_meta(s.value)))]
    if not candidates or is_code_constant(text):
        return None
    worst = _worst(candidates, lambda value: classify(text, value), rank)
    if worst is None:
        return None
    rule = table[worst[0]]
    # For harmless input, only the app's own calls count: libraries use these sinks for their own work.
    if require_app and rule[2] != "exploit" and not caller_is_app():
        return None
    return emit(ctx, rule, sink, text, worst[1])


def _worst(candidates: List[Source], classify: Callable, rank: Callable) -> Optional[Tuple[str, Source]]:
    worst = None
    for source in candidates:
        verdict = classify(source.value)
        if verdict is not None and (worst is None or rank(verdict) > rank(worst[0])):
            worst = (verdict, source)
    return worst


def _is_sensitive_source(source: Source) -> bool:
    name = (source.name or "").lower()
    if source.origin == "cookie":
        return True
    if source.origin == "header" and name in _SENSITIVE_HEADERS:
        return True
    return any(word in name for word in _SENSITIVE_PARAM_WORDS)


import re as _re

_INLINE_AUTH_RE = _re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def _scrub_secrets(ctx: RequestContext, sink_value: str) -> str:
    """Scrub sensitive request values (cookies, auth tokens, passwords) and inline auth schemes out of sink_value."""
    if not sink_value:
        return sink_value
    for s in ctx.sources:
        if not s.value or len(s.value) < 4 or not _is_sensitive_source(s):
            continue
        if s.value in sink_value:
            sink_value = sink_value.replace(s.value, "<redacted>")
        # Also scrub bare credential after 'Bearer <tok>' or 'Basic <tok>'
        if s.origin == "header" and " " in s.value:
            _, _, cred = s.value.partition(" ")
            cred = cred.strip()
            if len(cred) >= 4 and cred in sink_value:
                sink_value = sink_value.replace(cred, "<redacted>")
    return _INLINE_AUTH_RE.sub(r"\1 <redacted>", sink_value)


def emit(ctx: RequestContext, rule: tuple, sink: str, sink_value: str, source: Source, location=None,
         blockable: bool = True, redact: bool = False, repeat: bool = True) -> Optional[dict]:
    """Record a finding. Returns it, with "blocked" set when the caller must stop the request.
    `repeat=False` sends it to the collector only the first time (for settings, not attacks)."""
    name, cwe, kind, confidence, message = rule
    known = RULES.get(name)
    severity = known.severity if known is not None else "medium"
    cfg = config()
    if not cfg.enabled or name in cfg.disabled:
        return None
    value = source.value
    if value and (redact or _is_sensitive_source(source)):
        sink_value = sink_value.replace(value, "<redacted>")
        value = "<redacted>"
    sink_value = _scrub_secrets(ctx, sink_value)
    finding = {
        "rule": name,
        "cwe": f"CWE-{cwe}",
        "kind": kind,
        "severity": severity,
        "confidence": confidence,
        "message": message,
        "sink": sink,
        "sink_value": _clip(sink_value, 500),
        "source": {"origin": source.origin, "name": source.name, "value": _clip(value, 200)},
        "request": {"method": ctx.method, "path": ctx.path, "framework": ctx.framework},
        "service": cfg.service or _script_name(),
        "mode": cfg.mode,
        "blocked": cfg.should_block(name, kind, blockable),
        **identity.fields(),
    }
    if cfg.environment:
        finding["environment"] = cfg.environment
    if cfg.release:
        finding["release"] = cfg.release
    if finding["blocked"]:
        ctx.notes["blocked"] = finding
    reporter.record(finding, cfg.output, quiet=cfg.quiet, location=location, repeat=repeat)
    return finding


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _script_name() -> str:
    argv0 = sys.argv[0] if getattr(sys, "argv", None) else ""
    return os.path.basename(argv0) or "python-app"
