"""SQLite storage. Each finding is kept once per fingerprint; every report of it is also stored as
an event, which feeds the counts and the activity chart.

A fingerprint is the service, rule, kind, input, sink, file and function: not the line, so code
that moves keeps its finding, with its history and its status.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Dict, Iterator, List, Optional, Sequence
from urllib.parse import unquote, urlsplit

from . import cbom
from .webhooks import (
    DEFAULT_WEBHOOK_EVENTS,
    WEBHOOK_EVENTS,
    WEBHOOK_KINDS,
    WebhookValidationError,
    detect_webhook_kind,
    mask_webhook_url,
    validate_webhook_url,
)

SEVERITIES = ("critical", "high", "medium", "low")
KINDS = ("exploit", "vulnerable")
STATUSES = ("open", "fixed", "false_positive", "accepted")
POLICY_MODES = ("report", "block")
KNOWN_RULES = (
    {"id": "sql-injection", "severity": "critical", "blockable": True, "category": "database"},
    {"id": "nosql-injection", "severity": "critical", "blockable": True, "category": "database"},
    {"id": "ldap-injection", "severity": "critical", "blockable": True, "category": "ldap"},
    {"id": "command-injection", "severity": "critical", "blockable": True, "category": "command"},
    {"id": "argument-injection", "severity": "critical", "blockable": True, "category": "command"},
    {"id": "code-injection", "severity": "critical", "blockable": True, "category": "code"},
    {"id": "path-traversal", "severity": "critical", "blockable": True, "category": "filesystem"},
    {"id": "ssrf", "severity": "critical", "blockable": True, "category": "network"},
    {"id": "ssti", "severity": "critical", "blockable": True, "category": "template"},
    {"id": "insecure-deserialization", "severity": "critical", "blockable": True, "category": "code"},
    {"id": "xxe", "severity": "critical", "blockable": True, "category": "xml"},
    {"id": "prototype-pollution", "severity": "high", "blockable": True, "category": "code"},
    {"id": "regex-injection", "severity": "high", "blockable": True, "category": "regex"},
    {"id": "reflected-xss", "severity": "high", "blockable": True, "category": "response"},
    {"id": "open-redirect", "severity": "medium", "blockable": True, "category": "response"},
    {"id": "cors-misconfiguration", "severity": "high", "blockable": True, "category": "response"},
    {"id": "insecure-jwt", "severity": "critical", "blockable": True, "category": "crypto"},
    {"id": "weak-hash", "severity": "medium", "blockable": False, "category": "crypto"},
    {"id": "insecure-cookie", "severity": "medium", "blockable": False, "category": "response"},
)
_RULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

try:
    # A finding is as serious as its rule says, attack seen or not. The agent's rules are the one
    # list of them (both packages ship together); agents from before sent the verdict's severity.
    from iast_agent.rules import RULES as _AGENT_RULES

    _RULE_SEVERITY = {name: rule.severity for name, rule in _AGENT_RULES.items()}
except ImportError:  # the collector installed on its own: keep what agents send
    _RULE_SEVERITY = {}
try:
    # Version 7 reads stored file paths again with the agent's own rule.
    from iast_agent.detection import path as _path_rule
except ImportError:  # the collector installed on its own: stored findings stay as they were
    _path_rule = None
_TRIAGED = ("false_positive", "accepted")  # decisions that carry over to the same finding
# PRAGMA user_version:
#   2 -> fingerprints leave the line out (scheme 2)
#   3 -> adds triage notes / audit log table
#   4 -> adds discovered HTTP routes table for endpoint mapping
#   5 -> counts the requests each discovered route served (routes.hits, routes.last_hit)
#   6 -> a finding's severity is its rule's, attack seen or not (it used to follow the verdict)
#   7 -> a whole file path from a request is an attack only when it goes for system files or secrets
#   8 -> a finding counts its blocked attempts (blocked_count), not only whether the latest one was
#   9 -> findings and routes say which language the reporting agent is for (language)
#  10 -> deployment environment/release tags on findings and routes, plus live runtime policies
#  11 -> real-time webhooks and delivery history
#  12 -> optional built-in dashboard authentication sessions
#  13 -> runtime CBOM cryptographic assets inventory
_VERSION = 13
_SEVERITY_ORDER = "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"
_STATUS_ORDER = "CASE status WHEN 'open' THEN 0 WHEN 'fixed' THEN 1 WHEN 'accepted' THEN 2 ELSE 3 END"
_FILTERS = ("service", "severity", "rule", "kind", "status", "environment")  # columns that can be filtered on
_EVENT_DAYS = 30  # events older than this are pruned on open and periodically on ingest
_PRUNE_INTERVAL = 3600  # at most once per hour while running
_MAX_HITS = 1000  # route counts taken per report; an agent sends at most this many distinct paths
_FINDING_EVENTS = 20  # latest reports returned with one finding (the attempts of an attack)
# Reports on code later marked a false positive were never attacks: every event count leaves them out.
# Fixed or accepted ones still count, since those attacks did happen.
_REAL_EVENT = "finding_id NOT IN (SELECT id FROM findings WHERE status = 'false_positive')"
# The other kind of report on the same code reached through the same input: the attack on code that
# was also reported as vulnerable, or the other way round. For use in a query on `findings`, with
# the twin as `t`.
_TWIN = ("t.service IS findings.service AND t.rule IS findings.rule AND t.file IS findings.file "
         "AND t.function IS findings.function AND t.sink IS findings.sink "
         "AND t.source_origin IS findings.source_origin AND t.source_name IS findings.source_name")
# A vulnerability counts once: as its vulnerable-code report, or as its attack when no other request
# ever reported that code. An attack with a vulnerable twin is that vulnerability's attacks instead.
_VULN_ROW = f"(kind = 'vulnerable' OR NOT EXISTS (SELECT 1 FROM findings t WHERE t.kind = 'vulnerable' AND {_TWIN}))"
# The attacks on a vulnerability reported as vulnerable code, unless they were a false positive.
_TWIN_ATTACK = (f"FROM findings t WHERE findings.kind = 'vulnerable' AND t.kind = 'exploit' "
                f"AND t.status != 'false_positive' AND {_TWIN}")
_STATUS_NOTE = re.compile(r"^Status changed to ([a-z ]+?)(?::|$)")  # the audit note set_status writes
# Activity windows, smallest first: (window, bucket) in seconds.
_WINDOWS = ((3600, 300), (86400, 3600), (7 * 86400, 6 * 3600))
_EXPLICIT_WINDOWS = {
    "1h": (3600, 300),
    "24h": (86400, 3600),
    "7d": (7 * 86400, 6 * 3600),
    "30d": (30 * 86400, 86400),
}
_SORT_SQL = {
    "severity": (_SEVERITY_ORDER, "last_seen DESC"),
    "occurrences": ("occurrences", "last_seen DESC"),
    "last_seen": ("last_seen", f"{_SEVERITY_ORDER}"),
    "first_seen": ("first_seen", f"{_SEVERITY_ORDER}"),
    "attacks": ("attacks", "last_seen DESC"),  # vulnerabilities only; occurrences for raw findings
    "rule": ("rule", f"{_SEVERITY_ORDER}"),
    "service": ("service", f"{_SEVERITY_ORDER}"),
    "path": ("path", f"{_SEVERITY_ORDER}"),
    "status": (_STATUS_ORDER, f"{_SEVERITY_ORDER}"),
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    scheme INTEGER NOT NULL DEFAULT 2,
    service TEXT NOT NULL,
    rule TEXT NOT NULL,
    cwe TEXT,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT,
    message TEXT,
    sink TEXT,
    sink_value TEXT,
    source_origin TEXT,
    source_name TEXT,
    source_value TEXT,
    method TEXT,
    path TEXT,
    framework TEXT,
    language TEXT,
    environment TEXT,
    release TEXT,
    file TEXT,
    line INTEGER,
    function TEXT,
    stack TEXT,
    blocked INTEGER NOT NULL DEFAULT 0,
    blocked_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    occurrences INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS findings_by_service ON findings (service, status);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL,
    service TEXT NOT NULL,
    at REAL NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    blocked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS events_by_time ON events (at);
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY,
    finding_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'note',
    text TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS notes_by_finding ON notes (finding_id, id);
CREATE TABLE IF NOT EXISTS routes (
    id INTEGER PRIMARY KEY,
    service TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    handler TEXT,
    file TEXT,
    line INTEGER NOT NULL DEFAULT 0,
    framework TEXT,
    language TEXT,
    environment TEXT,
    release TEXT,
    last_seen TEXT NOT NULL,
    hits INTEGER NOT NULL DEFAULT 0,
    last_hit TEXT,
    UNIQUE(service, method, path)
);
CREATE INDEX IF NOT EXISTS routes_by_service ON routes (service);
CREATE TABLE IF NOT EXISTS policies (
    service TEXT PRIMARY KEY,
    enabled INTEGER,
    mode TEXT,
    block_rules TEXT,
    unblock_rules TEXT,
    disabled_rules TEXT,
    exclude_paths TEXT,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'generic',
    url TEXT NOT NULL,
    secret TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    events TEXT NOT NULL,
    min_severity TEXT NOT NULL DEFAULT 'high',
    services TEXT NOT NULL DEFAULT '[]',
    environments TEXT NOT NULL DEFAULT '[]',
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    env_key TEXT UNIQUE,
    last_status INTEGER,
    last_error TEXT,
    last_sent_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    webhook_id INTEGER NOT NULL,
    event TEXT NOT NULL,
    finding_id INTEGER,
    service TEXT,
    status_code INTEGER,
    ok INTEGER NOT NULL DEFAULT 0,
    error TEXT,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    sent_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS webhook_deliveries_by_hook ON webhook_deliveries (webhook_id, id DESC);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    csrf_token TEXT NOT NULL,
    cred_fp TEXT NOT NULL,
    created_at REAL NOT NULL,
    expires_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_by_expiry ON sessions (expires_at);
CREATE TABLE IF NOT EXISTS crypto_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    service TEXT NOT NULL,
    language TEXT,
    environment TEXT,
    release TEXT,
    asset_type TEXT NOT NULL DEFAULT 'algorithm',
    name TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    primitive TEXT NOT NULL,
    mode TEXT,
    key_bits INTEGER,
    protocol_version TEXT,
    cipher_suite TEXT,
    target TEXT,
    library TEXT,
    api TEXT,
    file TEXT,
    line INTEGER NOT NULL DEFAULT 0,
    function TEXT,
    risk TEXT NOT NULL,
    pqc_status TEXT NOT NULL,
    nist_level INTEGER NOT NULL DEFAULT 0,
    classical_bits INTEGER NOT NULL DEFAULT 0,
    reason TEXT,
    uses INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS crypto_assets_by_service ON crypto_assets (service, risk);
"""


class InvalidFinding(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _text(value, limit: int = 2000) -> Optional[str]:
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    return text[:limit]


class Store:
    def __init__(self, path: str):
        self.path = path
        self._write_lock = threading.Lock()
        self._last_prune = time.time()
        with self._db() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA)
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version < 2:
                _refingerprint(conn)
            _add_route_hits(conn)
            if version < 6:
                _unify_severity(conn)
            if version < 7:
                _reclassify_whole_paths(conn)
            if version < 8:
                _count_blocked(conn)
            if version < 9:
                _add_language(conn)
            if version < 10:
                _add_env_release(conn)
            if version < _VERSION:
                conn.execute(f"PRAGMA user_version = {_VERSION}")
            conn.execute("DELETE FROM events WHERE at < ?", (time.time() - _EVENT_DAYS * 86400,))

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        """Serialize writers in-process and acquire a SQLite IMMEDIATE lock across processes so
        concurrent ingest calls never race between SELECT and INSERT."""
        with self._write_lock:
            conn = sqlite3.connect(self.path, timeout=10, isolation_level=None)
            conn.row_factory = sqlite3.Row
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                conn.close()

    def _ingest_row(self, conn: sqlite3.Connection, row: dict, now: str, at: float,
                    collected: Optional[List[dict]] = None) -> str:
        existing = conn.execute(
            "SELECT id, status, occurrences, blocked_count, environment, release FROM findings WHERE fingerprint = ?",
            (row["fingerprint"],),
        ).fetchone()
        if existing is None:
            existing = _adopt_legacy(conn, row)
        twin = _twin_of(conn, row)  # the same code and input, reported the other way
        reopened = False
        if existing is None:
            # A decision taken on the code holds for its new report too.
            new_status = twin["status"] if (twin is not None and twin["status"] in _TRIAGED) else "open"
            if new_status != "open":
                row = {**row, "status": new_status}
            row = {**row, "blocked_count": row["blocked"]}
            columns = ", ".join(row) + ", first_seen, last_seen"
            marks = ", ".join("?" for _ in row) + ", ?, ?"
            cursor = conn.execute(f"INSERT INTO findings ({columns}) VALUES ({marks})", (*row.values(), now, now))
            finding_id, outcome = cursor.lastrowid, "new"
            occurrences = 1
            blocked_count = row["blocked"]
            eff_env = row["environment"]
            eff_rel = row["release"]
        else:
            # Seen again: keep the latest example, line and blocked state, and reopen if marked fixed.
            reopened = existing["status"] == "fixed"
            new_status = "open" if reopened else existing["status"]
            occurrences = int(existing["occurrences"] or 0) + 1
            blocked_count = int(existing["blocked_count"] or 0) + row["blocked"]
            eff_env = row["environment"] or existing["environment"]
            eff_rel = row["release"] or existing["release"]
            conn.execute(
                """UPDATE findings SET occurrences = occurrences + 1, last_seen = ?, sink_value = ?,
                       source_value = ?, method = ?, path = ?, line = ?, stack = ?, scheme = 2,
                       blocked = ?, blocked_count = blocked_count + ?,
                       language = COALESCE(?, language),
                       environment = COALESCE(?, environment),
                       release = COALESCE(?, release),
                       status = CASE status WHEN 'fixed' THEN 'open' ELSE status END
                   WHERE id = ?""",
                (now, row["sink_value"], row["source_value"], row["method"], row["path"], row["line"],
                 row["stack"], row["blocked"], row["blocked"], row["language"], row["environment"],
                 row["release"], existing["id"]),
            )
            finding_id, outcome = existing["id"], "updated"
        # Reported again, the code is not fixed: neither is its twin.
        if twin is not None and twin["status"] == "fixed":
            conn.execute("UPDATE findings SET status = 'open' WHERE id = ?", (twin["id"],))
        conn.execute(
            "INSERT INTO events (finding_id, service, at, kind, severity, blocked) VALUES (?, ?, ?, ?, ?, ?)",
            (finding_id, row["service"], at, row["kind"], row["severity"], row["blocked"]),
        )
        if collected is not None:
            collected.append({
                "finding_id": finding_id,
                "outcome": outcome,
                "reopened": reopened,
                "status": new_status,
                "fingerprint": row["fingerprint"],
                "service": row["service"],
                "rule": row["rule"],
                "cwe": row["cwe"],
                "kind": row["kind"],
                "severity": row["severity"],
                "confidence": row["confidence"],
                "message": row["message"],
                "sink": row["sink"],
                "sink_value": row["sink_value"],
                "source_origin": row["source_origin"],
                "source_name": row["source_name"],
                "source_value": row["source_value"],
                "method": row["method"],
                "path": row["path"],
                "framework": row["framework"],
                "language": row["language"],
                "environment": eff_env,
                "release": eff_rel,
                "file": row["file"],
                "line": row["line"],
                "function": row["function"],
                "blocked": bool(row["blocked"]),
                "blocked_count": blocked_count,
                "occurrences": occurrences,
                "at": now,
            })
        return outcome

    def _maybe_prune(self, conn: sqlite3.Connection, now_ts: float) -> None:
        if now_ts - self._last_prune >= _PRUNE_INTERVAL:
            conn.execute("DELETE FROM events WHERE at < ?", (now_ts - _EVENT_DAYS * 86400,))
            self._last_prune = now_ts

    def ingest(self, finding: dict) -> str:
        """Store a finding sent by an agent. Returns 'new' or 'updated'."""
        row = _normalise(finding)
        now = _now()
        now_ts = time.time()
        with self._write_tx() as conn:
            outcome = self._ingest_row(conn, row, now, now_ts)
            self._maybe_prune(conn, now_ts)
            return outcome

    def ingest_many(self, findings: Sequence[dict], collected: Optional[List[dict]] = None) -> dict:
        """Store a batch of findings in a single atomic transaction."""
        result = {"new": 0, "updated": 0, "rejected": 0}
        rows: List[dict] = []
        for item in findings:
            try:
                rows.append(_normalise(item))
            except InvalidFinding:
                result["rejected"] += 1
        if not rows:
            return result
        now = _now()
        now_ts = time.time()
        with self._write_tx() as conn:
            for row in rows:
                result[self._ingest_row(conn, row, now, now_ts, collected=collected)] += 1
            self._maybe_prune(conn, now_ts)
        return result

    def last_event(self) -> int:
        """The id of the latest report from an agent, 0 if there is none."""
        with self._db() as conn:
            return conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]

    def events(self, after: int = 0, service: str = "", limit: int = 50, ascending: bool = False,
               since: float = 0.0) -> List[dict]:
        """Reports from agents, newest first by default (or oldest first with `ascending=True`,
        so SSE streams drain bursts without skipping events). Optional `since` filters by epoch time."""
        query = ("SELECT e.id, e.finding_id, e.service, e.at, e.kind, e.severity, e.blocked, f.rule, f.method,"
                 " f.path, f.source_origin, f.source_name FROM events e JOIN findings f ON f.id = e.finding_id"
                 " WHERE e.id > ?")
        args: list = [after]
        if service:
            query += " AND e.service = ?"
            args.append(service)
        if since and since > 0:
            query += " AND e.at >= ?"
            args.append(float(since))
        order = "ASC" if ascending else "DESC"
        query += f" ORDER BY e.id {order} LIMIT ?"
        args.append(max(1, min(limit, 500)))
        with self._db() as conn:
            rows = conn.execute(query, args).fetchall()
        return [{
            "id": r["id"], "finding_id": r["finding_id"], "service": r["service"],
            "at": datetime.fromtimestamp(r["at"], timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "kind": r["kind"], "severity": r["severity"], "blocked": bool(r["blocked"]), "rule": r["rule"],
            "method": r["method"], "path": r["path"],
            "source": {"origin": r["source_origin"], "name": r["source_name"]},
        } for r in rows]

    def list(self, filters: dict, q: str = "", limit: int = 500, sort: str = "severity",
             order: str = "", vulnerabilities: bool = False, services: Sequence[str] = (),
             path: str = "", sink: str = "", exclude_false_positive: bool = False) -> List[dict]:
        """Findings that match. With `vulnerabilities`, one row per vulnerability: an attack on code
        also reported as vulnerable folds into that report, as its `attacks` (attempts),
        `attacks_blocked` and `attack_id`, and its dates widen the row's. `services` keeps the
        findings of those apps only."""
        where, params = [], []
        for column in _FILTERS:
            value = filters.get(column)
            if value:
                where.append(f"{column} = ?")
                params.append(value)
        if exclude_false_positive and not filters.get("status"):
            where.append("status != 'false_positive'")
        if services:
            where.append(f"service IN ({', '.join('?' for _ in services)})")
            params += list(services)
        if sink:
            where.append("sink = ?")
            params.append(sink)
        path_pattern = None
        if path:
            path_pattern = _compile_route_pattern(path)
            if path_pattern is None:
                where.append("path = ?")
                params.append(path)
            else:
                prefix = _route_search_path(path)
                escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
                where.append("(path = ? OR path LIKE ? ESCAPE '\\')")
                params += [path, escaped]
        if q:
            pattern = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(file LIKE ? ESCAPE '\\' OR sink LIKE ? ESCAPE '\\' OR sink_value LIKE ? ESCAPE '\\'"
                         " OR source_name LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\'"
                         " OR message LIKE ? ESCAPE '\\' OR rule LIKE ? ESCAPE '\\')")
            params += [pattern] * 7
        columns = "findings.*, (SELECT COUNT(*) FROM notes WHERE notes.finding_id = findings.id) AS notes_count"
        if vulnerabilities:
            where.append(_VULN_ROW)
            columns += (
                f", CASE WHEN kind = 'exploit' THEN occurrences "
                f"ELSE COALESCE((SELECT t.occurrences {_TWIN_ATTACK}), 0) END AS attacks"
                f", CASE WHEN kind = 'exploit' THEN blocked_count "
                f"ELSE COALESCE((SELECT t.blocked_count {_TWIN_ATTACK}), 0) END AS attacks_blocked"
                f", CASE WHEN kind = 'exploit' THEN id ELSE (SELECT t.id {_TWIN_ATTACK}) END AS attack_id"
                f", MAX(last_seen, COALESCE((SELECT t.last_seen {_TWIN_ATTACK}), '')) AS seen_last"
                f", MIN(first_seen, COALESCE((SELECT t.first_seen {_TWIN_ATTACK}), first_seen)) AS seen_first"
            )
        sql = f"SELECT {columns} FROM findings"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sort_key = sort if sort in _SORT_SQL else "severity"
        primary, secondary = _SORT_SQL[sort_key]
        if vulnerabilities:  # by the dates the row shows, which take in its attacks
            primary = {"last_seen": "seen_last", "first_seen": "seen_first"}.get(sort_key, primary)
        elif sort_key == "attacks":
            primary = "occurrences"
        default_dir = "DESC" if sort_key in ("occurrences", "attacks", "last_seen", "first_seen") else "ASC"
        direction = "DESC" if order.lower() == "desc" else ("ASC" if order.lower() == "asc" else default_dir)
        max_rows = max(1, min(int(limit), 2000))
        sql += f" ORDER BY {primary} {direction}, {secondary}"
        if path_pattern is None:
            sql += " LIMIT ?"
            params.append(max_rows)
        with self._db() as conn:
            rows = [_public(r) for r in conn.execute(sql, params)]
        if path_pattern is not None:
            rows = [r for r in rows if r.get("path") == path or path_pattern.match(r.get("path") or "")][:max_rows]
        if vulnerabilities:
            for row in rows:
                row["last_seen"] = row.pop("seen_last") or row["last_seen"]
                row["first_seen"] = row.pop("seen_first") or row["first_seen"]
                row["attacks"] = int(row["attacks"] or 0)
                row["attacks_blocked"] = min(row["attacks"], int(row["attacks_blocked"] or 0))  # of `attacks`
        return rows

    def get(self, finding_id: int) -> Optional[dict]:
        with self._db() as conn:
            row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            notes = [dict(n) for n in conn.execute(
                "SELECT id, finding_id, kind, text, created_at FROM notes WHERE finding_id = ? ORDER BY id DESC",
                (finding_id,),
            ).fetchall()]
            # The latest reports of this finding: for an attack, the attempts and whether each was blocked.
            events = conn.execute(
                "SELECT at, blocked FROM events WHERE finding_id = ? ORDER BY at DESC, id DESC LIMIT ?",
                (finding_id, _FINDING_EVENTS),
            ).fetchall()
            # The same code seen the other way: the attacks on a vulnerable spot, or the vulnerability
            # behind an attack. Only the verdict differs.
            related = conn.execute(
                "SELECT id, kind, severity, status, blocked, blocked_count, occurrences, last_seen, source_origin, source_name "
                "FROM findings WHERE service = ? AND rule = ? AND file IS ? AND function IS ? AND sink IS ? "
                "AND kind != ? ORDER BY last_seen DESC LIMIT 10",
                (row["service"], row["rule"], row["file"], row["function"], row["sink"], row["kind"]),
            ).fetchall()
        item = _public(row)
        item["notes"] = notes
        item["notes_count"] = len(notes)
        item["events"] = [{"at": _iso(e["at"]), "blocked": bool(e["blocked"])} for e in events]
        item["related"] = [dict(r, blocked=bool(r["blocked"])) for r in related]
        return item

    def set_status(self, finding_id: int, status: str, note: str = "") -> Optional[dict]:
        if status not in STATUSES:
            raise InvalidFinding(f"status must be one of {', '.join(STATUSES)}")
        clean_note = _text(note, 1000).strip() if isinstance(note, str) else ""
        with self._write_tx() as conn:
            existing = conn.execute("SELECT status FROM findings WHERE id = ?", (finding_id,)).fetchone()
            if existing is None:
                return None
            conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
            label = status.replace("_", " ")
            entry = f"Status changed to {label}" + (f": {clean_note}" if clean_note else "")
            if existing["status"] != status or clean_note:
                conn.execute(
                    "INSERT INTO notes (finding_id, kind, text, created_at) VALUES (?, 'status', ?, ?)",
                    (finding_id, entry, _now()),
                )
            _share_status(conn, finding_id, status, entry, _now())
        return self.get(finding_id)

    def bulk_set_status(self, finding_ids: Sequence[int], status: str, note: str = "") -> int:
        if status not in STATUSES:
            raise InvalidFinding(f"status must be one of {', '.join(STATUSES)}")
        ids = []
        for raw in finding_ids:
            try:
                ids.append(int(raw))
            except (TypeError, ValueError):
                continue
        ids = list(dict.fromkeys(ids))[:500]
        if not ids:
            return 0
        clean_note = _text(note, 1000).strip() if isinstance(note, str) else ""
        label = status.replace("_", " ")
        entry = f"Status changed to {label}" + (f": {clean_note}" if clean_note else "")
        now = _now()
        updated = 0
        with self._write_tx() as conn:
            for fid in ids:
                existing = conn.execute("SELECT status FROM findings WHERE id = ?", (fid,)).fetchone()
                if existing is None:
                    continue
                conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, fid))
                if existing["status"] != status or clean_note:
                    conn.execute(
                        "INSERT INTO notes (finding_id, kind, text, created_at) VALUES (?, 'status', ?, ?)",
                        (fid, entry, now),
                    )
                _share_status(conn, fid, status, entry, now)
                updated += 1
        return updated

    def add_note(self, finding_id: int, text: str) -> Optional[dict]:
        clean = (_text(text, 1000) or "").strip()
        if not clean:
            raise InvalidFinding("note text is required")
        now = _now()
        with self._write_tx() as conn:
            if conn.execute("SELECT 1 FROM findings WHERE id = ?", (finding_id,)).fetchone() is None:
                return None
            cursor = conn.execute(
                "INSERT INTO notes (finding_id, kind, text, created_at) VALUES (?, 'note', ?, ?)",
                (finding_id, clean, now),
            )
            return {"id": cursor.lastrowid, "finding_id": finding_id, "kind": "note", "text": clean, "created_at": now}

    def delete_note(self, finding_id: int, note_id: int) -> bool:
        with self._write_tx() as conn:
            cur = conn.execute("DELETE FROM notes WHERE id = ? AND finding_id = ?", (note_id, finding_id))
            return cur.rowcount > 0

    def delete_service(self, service: str) -> dict:
        if not service or not service.strip():
            raise InvalidFinding("service name is required")
        with self._write_tx() as conn:
            conn.execute("DELETE FROM notes WHERE finding_id IN (SELECT id FROM findings WHERE service = ?)", (service,))
            events_removed = conn.execute("DELETE FROM events WHERE service = ?", (service,)).rowcount
            findings_removed = conn.execute("DELETE FROM findings WHERE service = ?", (service,)).rowcount
            routes_removed = conn.execute("DELETE FROM routes WHERE service = ?", (service,)).rowcount
            policy_removed = conn.execute("DELETE FROM policies WHERE service = ?", (service,)).rowcount
            crypto_removed = conn.execute("DELETE FROM crypto_assets WHERE service = ?", (service,)).rowcount
        return {"service": service, "findings_deleted": findings_removed, "events_deleted": events_removed,
                "routes_deleted": routes_removed, "policy_deleted": policy_removed > 0,
                "crypto_deleted": crypto_removed}

    def ingest_routes(self, service: str, framework: str, items: Sequence[dict],
                      language: Optional[str] = None, environment: Optional[str] = None,
                      release: Optional[str] = None) -> int:
        """Upsert the HTTP routes an app exposes, as its agent discovered them at startup."""
        svc = (_text(service, 120) or "").strip()
        if not svc:
            raise InvalidFinding("service is required")
        fw = _text(framework, 30) or ""
        lang = _language(language, fw)
        env = _environment(environment)
        rel = _release(release)
        now = _now()
        clean = []
        for raw in items[:500]:
            if not isinstance(raw, dict):
                continue
            path = (_text(raw.get("path"), 500) or "").strip()
            method = (_text(raw.get("method"), 12) or "GET").strip().upper()
            if not path:
                continue
            try:
                line = max(0, int(raw.get("line") or 0))
            except (TypeError, ValueError):
                line = 0
            clean.append((svc, method, path, _text(raw.get("handler"), 200) or "",
                          _text(raw.get("file"), 500) or "", line, fw, lang, env, rel, now))
        if not clean:
            return 0
        with self._write_tx() as conn:
            conn.executemany(
                """INSERT INTO routes (service, method, path, handler, file, line, framework, language,
                                       environment, release, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(service, method, path) DO UPDATE SET
                       handler = CASE WHEN excluded.handler != '' THEN excluded.handler ELSE routes.handler END,
                       file = CASE WHEN excluded.file != '' THEN excluded.file ELSE routes.file END,
                       line = CASE WHEN excluded.line > 0 THEN excluded.line ELSE routes.line END,
                       framework = CASE WHEN excluded.framework != '' THEN excluded.framework ELSE routes.framework END,
                       language = COALESCE(excluded.language, routes.language),
                       environment = COALESCE(excluded.environment, routes.environment),
                       release = COALESCE(excluded.release, routes.release),
                       last_seen = excluded.last_seen""",
                clean,
            )
        return len(clean)

    def ingest_hits(self, service: str, items: Sequence[dict]) -> int:
        """Add the requests an app's routes served, as counted by its agent, so the map can tell the
        endpoints a request has run from the ones none has reached. A count names the route's
        template or a raw path, which is matched to a discovered route the way finding paths are;
        a path that matches no discovered route (a 404, a scanner) is dropped. Returns how many
        routes ran for the first time."""
        svc = (_text(service, 120) or "").strip()
        if not svc:
            raise InvalidFinding("service is required")
        counts = []
        for raw in items[:_MAX_HITS]:
            if not isinstance(raw, dict):
                continue
            path = (_text(raw.get("path"), 500) or "").strip()
            method = (_text(raw.get("method"), 12) or "GET").strip().upper()
            try:
                count = int(raw.get("count") or 0)
            except (TypeError, ValueError):
                continue
            if path and count > 0:
                counts.append((method, path, min(count, 1_000_000_000)))
        if not counts:
            return 0
        now = _now()
        with self._write_tx() as conn:
            rows = conn.execute("SELECT id, method, path, hits FROM routes WHERE service = ?", (svc,)).fetchall()
            if not rows:
                return 0
            exact = {(r["method"], r["path"]): r["id"] for r in rows}
            matchers = [(r["method"], r["id"], _compile_route_pattern(r["path"])) for r in rows]
            never_hit = {r["id"] for r in rows if not r["hits"]}
            added: Dict[int, int] = {}
            for method, path, count in counts:
                route_id = _route_for(method, path, exact, matchers)
                if route_id is not None:
                    added[route_id] = added.get(route_id, 0) + count
            conn.executemany(
                "UPDATE routes SET hits = hits + ?, last_hit = ? WHERE id = ?",
                [(count, now, route_id) for route_id, count in added.items()],
            )
        return len(never_hit & added.keys())

    def app_map(self, service: str) -> dict:
        """Build an endpoint + sink attack-surface map for one app by merging discovered routes
        with observed findings."""
        sev_rank = {s: i for i, s in enumerate(SEVERITIES)}
        with self._db() as conn:
            route_rows = conn.execute(
                "SELECT method, path, handler, file, line, framework, language, environment, release, hits, last_hit, last_seen "
                "FROM routes WHERE service = ? ORDER BY path, method",
                (service,),
            ).fetchall()
            finding_rows = conn.execute(
                f"SELECT id, rule, kind, severity, status, blocked, blocked_count, sink, source_origin, source_name, source_value, "
                f"method, path, file, line, function, framework, language, environment, release, occurrences, message, last_seen "
                f"FROM findings WHERE service = ? ORDER BY {_SEVERITY_ORDER}, path, method",
                (service,),
            ).fetchall()

        framework = ""
        language = None
        latest_env = ("", None)
        latest_rel = ("", None)
        envs_seen = set()
        endpoints: Dict[tuple, dict] = {}
        route_matchers = []
        for r in route_rows:
            framework = framework or (r["framework"] or "")
            language = language or r["language"]
            if r["environment"]:
                envs_seen.add(r["environment"])
                if (r["last_seen"] or "") >= latest_env[0]:
                    latest_env = (r["last_seen"] or "", r["environment"])
            if r["release"] and (r["last_seen"] or "") >= latest_rel[0]:
                latest_rel = (r["last_seen"] or "", r["release"])
            key = ((r["method"] or "GET").upper(), r["path"] or "/")
            endpoints[key] = {
                "method": key[0], "path": key[1], "search_path": _route_search_path(key[1]),
                "handler": r["handler"] or "", "file": r["file"] or "", "line": int(r["line"] or 0),
                "discovered": True, "hits": int(r["hits"] or 0), "last_hit": r["last_hit"],
                "open": 0, "total": 0, "exploits": 0, "blocked": 0, "worst": None,
                "sources": [], "_source_keys": set(), "sinks": [], "_sink_keys": set(),
                "rules": [], "_rule_keys": set(), "findings": [],
            }
            pattern = _compile_route_pattern(key[1])
            if pattern is not None:
                route_matchers.append((key[0], key[1], pattern))

        sinks_map: Dict[str, dict] = {}
        edges_map: Dict[tuple, dict] = {}

        def _pick_worst(current: Optional[str], candidate: str) -> str:
            if current is None:
                return candidate
            return candidate if sev_rank.get(candidate, 99) < sev_rank.get(current, 99) else current

        # An attack on code also reported as vulnerable is that vulnerability's attacks, not one more.
        vulnerable_keys = {_twin_key(f) for f in finding_rows if f["kind"] == "vulnerable"}
        for f in finding_rows:
            framework = framework or (f["framework"] or "")
            language = language or f["language"]
            if f["environment"]:
                envs_seen.add(f["environment"])
                if (f["last_seen"] or "") >= latest_env[0]:
                    latest_env = (f["last_seen"] or "", f["environment"])
            if f["release"] and (f["last_seen"] or "") >= latest_rel[0]:
                latest_rel = (f["last_seen"] or "", f["release"])
            method = (f["method"] or "GET").upper()
            raw_path = f["path"] or "/"
            path = _normalize_finding_path(
                method, raw_path, f["source_origin"] or "", f["source_name"] or "", f["source_value"] or "",
                endpoints, route_matchers,
            )
            key = (method, path)
            ep = endpoints.get(key)
            if ep is None:
                ep = {
                    "method": method, "path": path, "search_path": _route_search_path(path),
                    "handler": f["function"] or "", "file": f["file"] or "", "line": int(f["line"] or 0),
                    "discovered": False, "hits": 0, "last_hit": None,
                    "open": 0, "total": 0, "exploits": 0, "blocked": 0, "worst": None,
                    "sources": [], "_source_keys": set(), "sinks": [], "_sink_keys": set(),
                    "rules": [], "_rule_keys": set(), "findings": [],
                }
                endpoints[key] = ep
            else:
                if not ep["handler"] and f["function"]:
                    ep["handler"] = f["function"]
                if not ep["file"] and f["file"]:
                    ep["file"] = f["file"]
                if not ep["line"] and f["line"]:
                    ep["line"] = int(f["line"])

            # Every report came with a request that ran the endpoint.
            ep["_last_report"] = max(ep.get("_last_report") or "", f["last_seen"] or "")
            is_open = f["status"] == "open"
            is_vulnerability = f["kind"] == "vulnerable" or _twin_key(f) not in vulnerable_keys
            ep["total"] += int(is_vulnerability)
            if f["kind"] == "exploit" and f["status"] != "false_positive":  # attacked: what happened
                ep["exploits"] += 1
            if is_open:
                if is_vulnerability:
                    ep["open"] += 1
                    ep["worst"] = _pick_worst(ep["worst"], f["severity"])
                if f["blocked"]:
                    ep["blocked"] += 1

            src_origin, src_name = f["source_origin"] or "", f["source_name"] or ""
            if src_origin and (src_origin, src_name) not in ep["_source_keys"]:
                ep["_source_keys"].add((src_origin, src_name))
                ep["sources"].append({"origin": src_origin, "name": src_name})
            if f["rule"] and f["rule"] not in ep["_rule_keys"]:
                ep["_rule_keys"].add(f["rule"])
                ep["rules"].append(f["rule"])

            sink_name = f["sink"] or f["rule"] or "sink"
            if sink_name not in ep["_sink_keys"]:
                ep["_sink_keys"].add(sink_name)
                ep["sinks"].append(sink_name)

            ep["findings"].append({
                "id": f["id"], "rule": f["rule"], "kind": f["kind"], "severity": f["severity"],
                "status": f["status"], "blocked": bool(f["blocked"]), "blocked_count": int(f["blocked_count"] or 0),
                "sink": sink_name,
                "source_origin": src_origin, "source_name": src_name,
                "file": f["file"] or "", "line": int(f["line"] or 0),
                "occurrences": int(f["occurrences"] or 1), "message": f["message"] or "",
            })

            sk = sinks_map.get(sink_name)
            if sk is None:
                sk = {
                    "name": sink_name, "category": _sink_category(sink_name, f["rule"]),
                    "open": 0, "total": 0, "exploits": 0, "worst": None, "rules": [], "_rules": set(),
                }
                sinks_map[sink_name] = sk
            sk["total"] += int(is_vulnerability)
            if f["kind"] == "exploit" and f["status"] != "false_positive":
                sk["exploits"] += 1
            if is_open and is_vulnerability:
                sk["open"] += 1
                sk["worst"] = _pick_worst(sk["worst"], f["severity"])
            if f["rule"] and f["rule"] not in sk["_rules"]:
                sk["_rules"].add(f["rule"])
                sk["rules"].append(f["rule"])

            ekey = (method, path, sink_name, f["rule"])
            existing_edge = edges_map.get(ekey)
            cand_rank = (0 if is_open else 1, 0 if f["kind"] == "exploit" else 1, sev_rank.get(f["severity"], 99))
            if existing_edge is None or cand_rank < existing_edge["_rank"]:
                edges_map[ekey] = {
                    "method": method, "path": path, "sink": sink_name, "rule": f["rule"],
                    "severity": f["severity"], "kind": f["kind"], "status": f["status"],
                    "blocked": bool(f["blocked"]), "source_origin": src_origin, "source_name": src_name,
                    "finding_id": f["id"], "occurrences": int(f["occurrences"] or 1),
                    "blocked_count": int(f["blocked_count"] or 0), "_rank": cand_rank,
                }

        ep_list = []
        for ep in endpoints.values():
            ep.pop("_source_keys", None)
            ep.pop("_sink_keys", None)
            ep.pop("_rule_keys", None)
            # A finding means a request ran the endpoint, even before the agent counted requests.
            ep["executed"] = ep["hits"] > 0 or bool(ep["findings"])
            # When a request last ran it: its last counted request or its last report, the later one.
            ep["last_exercised"] = max(filter(None, (ep["last_hit"], ep.pop("_last_report", None))), default=None)
            ep["findings"].sort(key=lambda item: (
                0 if item["status"] == "open" else 1,
                0 if item["kind"] == "exploit" else 1,
                sev_rank.get(item["severity"], 99),
                -item["occurrences"],
            ))
            ep_list.append(ep)
        ep_list.sort(key=lambda e: (sev_rank.get(e["worst"], 99), -e["open"], e["path"], e["method"]))

        sink_list = []
        for sk in sinks_map.values():
            sk.pop("_rules", None)
            sink_list.append(sk)
        sink_list.sort(key=lambda s: (sev_rank.get(s["worst"], 99), -s["open"], s["name"]))

        edge_list = []
        for ed in edges_map.values():
            ed.pop("_rank", None)
            edge_list.append(ed)
        edge_list.sort(key=lambda e: (0 if e["status"] == "open" else 1, sev_rank.get(e["severity"], 99), e["path"]))

        clean_eps = sum(1 for e in ep_list if e["open"] == 0)
        exploited_eps = sum(1 for e in ep_list if e["exploits"] > 0)
        vuln_eps = sum(1 for e in ep_list if e["open"] > 0)
        executed_eps = sum(1 for e in ep_list if e["executed"])
        return {
            "service": service,
            "framework": framework,
            "language": language,
            "environment": latest_env[1],
            "environments": sorted(envs_seen),
            "release": latest_rel[1],
            "stats": {
                "endpoints": len(ep_list),
                "vulnerable": vuln_eps,
                "exploited": exploited_eps,
                "clean": clean_eps,
                "sinks": len(sink_list),
                "executed": executed_eps,
                "not_executed": len(ep_list) - executed_eps,
            },
            "endpoints": ep_list,
            "sinks": sink_list,
            "edges": edge_list,
        }

    def summary(self, service: str = "", environment: str = "") -> dict:
        env = _environment(environment) if environment else None
        f_clauses, f_params = [], []
        e_clauses, e_params = [], []
        if service:
            f_clauses.append("service = ?")
            f_params.append(service)
            e_clauses.append("service = ?")
            e_params.append(service)
        if env:
            f_clauses.append("environment = ?")
            f_params.append(env)
            e_clauses.append("finding_id IN (SELECT id FROM findings WHERE environment = ?)")
            e_params.append(env)
        scope = ("WHERE " + " AND ".join(f_clauses)) if f_clauses else ""
        joiner = " AND" if scope else " WHERE"
        e_scope = ("WHERE " + " AND ".join(e_clauses)) if e_clauses else ""
        e_joiner = " AND" if e_scope else " WHERE"
        open_scope = f"{scope}{joiner} status = 'open'"
        open_vulns = f"{open_scope} AND {_VULN_ROW}"  # each vulnerability once, its attacks folded in
        svc_f_where = "WHERE environment = ?" if env else ""
        svc_f_params = [env] if env else []
        svc_e_extra = " AND finding_id IN (SELECT id FROM findings WHERE environment = ?)" if env else ""
        svc_e_params = [env] if env else []
        with self._db() as conn:
            open_by_severity = dict.fromkeys(SEVERITIES, 0)
            for r in conn.execute(f"SELECT severity, COUNT(*) n FROM findings {open_vulns} GROUP BY severity", f_params):
                open_by_severity[r["severity"]] = r["n"]
            by_status = dict.fromkeys(STATUSES, 0)
            for r in conn.execute(f"SELECT status, COUNT(*) n FROM findings {scope}{joiner} {_VULN_ROW} GROUP BY status",
                                  f_params):
                by_status[r["status"]] = r["n"]
            blocked = conn.execute(f"SELECT COUNT(*) FROM events {e_scope}{e_joiner} blocked = 1 AND {_REAL_EVENT}",
                                   e_params).fetchone()[0]
            if not blocked:  # findings stored before events existed or older than event retention
                blocked = conn.execute(f"SELECT COALESCE(SUM(blocked_count), 0) FROM findings {scope}{joiner} "
                                       "blocked_count > 0 AND status != 'false_positive'", f_params).fetchone()[0]
            # Attack vectors: the distinct attacks behind the attempts counted, whatever became of the code.
            exploits = conn.execute(
                f"SELECT COUNT(DISTINCT finding_id) FROM events {e_scope}{e_joiner} kind = 'exploit' AND {_REAL_EVENT}",
                e_params).fetchone()[0]
            # Attack attempts (exploit reports), blocked or not; `blocked` counts the stopped ones.
            attacks = conn.execute(f"SELECT COUNT(*) FROM events {e_scope}{e_joiner} kind = 'exploit' AND {_REAL_EVENT}",
                                   e_params).fetchone()[0]
            by_rule = [dict(r) for r in conn.execute(
                f"SELECT rule, COUNT(*) AS open FROM findings {open_vulns} GROUP BY rule ORDER BY open DESC, rule",
                f_params)]
            by_rule_severity: dict[str, dict[str, int]] = {}
            for r in conn.execute(
                f"SELECT rule, severity, COUNT(*) AS n FROM findings {open_vulns} GROUP BY rule, severity",
                f_params,
            ):
                bucket = by_rule_severity.setdefault(r["rule"], dict.fromkeys(SEVERITIES, 0))
                if r["severity"] in bucket:
                    bucket[r["severity"]] = int(r["n"])
            top_paths = [dict(r) for r in conn.execute(
                f"SELECT method, path, SUM({_VULN_ROW}) AS open, SUM(kind = 'exploit') AS exploits FROM findings {open_scope} "
                "GROUP BY method, path HAVING open > 0 ORDER BY open DESC, path LIMIT 5", f_params)]
            blocked_by_service = {
                r["service"]: r["n"]
                for r in conn.execute(f"SELECT service, COUNT(*) AS n FROM events WHERE blocked = 1 AND {_REAL_EVENT}"
                                      f"{svc_e_extra} GROUP BY service", svc_e_params)
            }
            vectors_by_service = {
                r["service"]: r["n"]
                for r in conn.execute(f"SELECT service, COUNT(DISTINCT finding_id) AS n FROM events "
                                      f"WHERE kind = 'exploit' AND {_REAL_EVENT}{svc_e_extra} GROUP BY service",
                                      svc_e_params)
            }
            attacks_by_service = {
                r["service"]: r["n"]
                for r in conn.execute(f"SELECT service, COUNT(*) AS n FROM events WHERE kind = 'exploit' AND {_REAL_EVENT}"
                                      f"{svc_e_extra} GROUP BY service", svc_e_params)
            }
            top_rule_where = "WHERE status = 'open' AND " + _VULN_ROW + (" AND environment = ?" if env else "")
            top_rule_by_service = {}
            for r in conn.execute(
                f"SELECT service, rule, COUNT(*) AS n FROM findings {top_rule_where} "
                "GROUP BY service, rule ORDER BY service, n DESC, rule",
                svc_f_params,
            ):
                top_rule_by_service.setdefault(r["service"], r["rule"])
            # Track environments and latest release per service across findings and routes.
            envs_by_service: Dict[str, set] = {}
            latest_env: Dict[str, tuple] = {}
            latest_rel: Dict[str, tuple] = {}
            all_envs: set = set()
            for table in ("findings", "routes"):
                for r in conn.execute(
                    f"SELECT service, environment, release, last_seen FROM {table} "
                    "WHERE environment IS NOT NULL OR release IS NOT NULL"
                ):
                    svc_name = r["service"]
                    ts = r["last_seen"] or ""
                    if r["environment"]:
                        all_envs.add(r["environment"])
                        envs_by_service.setdefault(svc_name, set()).add(r["environment"])
                        prev = latest_env.get(svc_name)
                        if prev is None or ts >= prev[0]:
                            latest_env[svc_name] = (ts, r["environment"])
                    if r["release"]:
                        prev_rel = latest_rel.get(svc_name)
                        if prev_rel is None or ts >= prev_rel[0]:
                            latest_rel[svc_name] = (ts, r["release"])
            services = []
            for r in conn.execute(
                    f"SELECT service, SUM(status = 'open' AND {_VULN_ROW}) AS open, SUM({_VULN_ROW}) AS total, "
                    f"MAX(last_seen) AS last_seen, "
                    f"MIN(CASE WHEN status = 'open' AND {_VULN_ROW} THEN {_SEVERITY_ORDER} END) AS worst, "
                    f"SUM(status = 'open' AND severity = 'critical' AND {_VULN_ROW}) AS critical, "
                    f"SUM(status = 'open' AND severity = 'high' AND {_VULN_ROW}) AS high, "
                    f"SUM(status = 'open' AND severity = 'medium' AND {_VULN_ROW}) AS medium, "
                    f"SUM(status = 'open' AND severity = 'low' AND {_VULN_ROW}) AS low, "
                    "SUM(status = 'open' AND kind = 'exploit') AS exploits, "
                    "SUM(status = 'open' AND kind = 'exploit' AND occurrences > blocked_count) AS allowed_exploits, "
                    "MAX(framework) AS framework, MAX(language) AS language "
                    f"FROM findings {svc_f_where} GROUP BY service ORDER BY service", svc_f_params):
                item = dict(r)
                item["worst"] = SEVERITIES[item["worst"]] if item["worst"] is not None else None
                for k in ("open", "total", "critical", "high", "medium", "low", "exploits", "allowed_exploits"):
                    item[k] = int(item[k] or 0)
                item["blocked"] = int(blocked_by_service.get(item["service"], 0))
                item["attacks"] = int(attacks_by_service.get(item["service"], 0))
                item["exploits"] = int(vectors_by_service.get(item["service"], 0))
                item["top_rule"] = top_rule_by_service.get(item["service"])
                item["environment"] = latest_env[item["service"]][1] if item["service"] in latest_env else None
                item["environments"] = sorted(envs_by_service.get(item["service"], ()))
                item["release"] = latest_rel[item["service"]][1] if item["service"] in latest_rel else None
                services.append(item)
            seen_services = {item["service"] for item in services}
            route_rows = conn.execute(
                f"SELECT service, MAX(last_seen) AS last_seen, MAX(framework) AS framework, "
                f"MAX(language) AS language FROM routes {svc_f_where} GROUP BY service ORDER BY service",
                svc_f_params,
            ).fetchall()
            route_language = {r["service"]: r["language"] for r in route_rows}
            for item in services:  # findings from before a language was reported: the routes may say it
                item["language"] = item.get("language") or route_language.get(item["service"])
            for r in route_rows:
                if r["service"] not in seen_services:
                    services.append({
                        "service": r["service"], "open": 0, "total": 0, "last_seen": r["last_seen"],
                        "worst": None, "critical": 0, "high": 0, "medium": 0, "low": 0,
                        "exploits": 0, "allowed_exploits": 0, "blocked": 0, "attacks": 0,
                        "framework": r["framework"] or "", "language": r["language"], "top_rule": None,
                        "environment": latest_env[r["service"]][1] if r["service"] in latest_env else None,
                        "environments": sorted(envs_by_service.get(r["service"], ())),
                        "release": latest_rel[r["service"]][1] if r["service"] in latest_rel else None,
                    })
            services.sort(key=lambda s: s["service"])
            rules = sorted(r[0] for r in conn.execute("SELECT DISTINCT rule FROM findings"))
        return {"open": open_by_severity, "status": by_status, "blocked": blocked, "exploits": exploits,
                "attacks": attacks, "by_rule": by_rule, "by_rule_severity": by_rule_severity,
                "top_paths": top_paths, "services": services, "rules": rules,
                "environments": sorted(all_envs)}

    def get_policy(self, service: str = "*", effective: bool = True) -> Optional[dict]:
        """Return the effective (or raw) runtime protection policy for `service` (or '*' global)."""
        svc = _policy_service(service)
        with self._db() as conn:
            svc_row = conn.execute("SELECT * FROM policies WHERE service = ?", (svc,)).fetchone()
            global_row = None
            if effective and svc != "*":
                global_row = conn.execute("SELECT * FROM policies WHERE service = '*'", ()).fetchone()
        raw_svc = _policy_dict(svc_row) if svc_row is not None else None
        if not effective:
            return raw_svc
        raw_global = _policy_dict(global_row) if global_row is not None else None
        return _merge_policy(svc, raw_svc, raw_global)

    def get_policy_detail(self, service: str = "*") -> dict:
        """Return raw service override, global default, resolved effective policy, and rule metadata."""
        svc = _policy_service(service)
        with self._db() as conn:
            svc_row = conn.execute("SELECT * FROM policies WHERE service = ?", (svc,)).fetchone()
            global_row = conn.execute("SELECT * FROM policies WHERE service = '*'", ()).fetchone()
        raw_svc = _policy_dict(svc_row) if svc_row is not None else None
        raw_global = _policy_dict(global_row) if global_row is not None else None
        effective = _merge_policy(svc, raw_svc, raw_global if svc != "*" else None)
        return {
            "service": svc,
            "policy": raw_svc,
            "global": raw_global,
            "effective": effective,
            "etag": policy_etag(effective),
            "rules": list(KNOWN_RULES),
        }

    def list_policies(self) -> dict:
        """Return all stored runtime protection policies and the canonical rule metadata."""
        with self._db() as conn:
            rows = conn.execute(
                "SELECT * FROM policies ORDER BY CASE WHEN service = '*' THEN 0 ELSE 1 END, service"
            ).fetchall()
        return {"policies": [_policy_dict(r) for r in rows], "rules": list(KNOWN_RULES)}

    def set_policy(self, service: str, data: dict) -> dict:
        """Validate and upsert the runtime policy for `service` (or '*' for global defaults)."""
        svc = _policy_service(service, allow_default=False)
        clean = _validate_policy(data)
        now = _now()
        with self._write_tx() as conn:
            conn.execute(
                """INSERT INTO policies (service, enabled, mode, block_rules, unblock_rules,
                                         disabled_rules, exclude_paths, version, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)
                   ON CONFLICT(service) DO UPDATE SET
                       enabled = excluded.enabled,
                       mode = excluded.mode,
                       block_rules = excluded.block_rules,
                       unblock_rules = excluded.unblock_rules,
                       disabled_rules = excluded.disabled_rules,
                       exclude_paths = excluded.exclude_paths,
                       version = policies.version + 1,
                       updated_at = excluded.updated_at""",
                (
                    svc,
                    None if clean["enabled"] is None else (1 if clean["enabled"] else 0),
                    clean["mode"],
                    None if clean["block_rules"] is None else json.dumps(clean["block_rules"]),
                    None if clean["unblock_rules"] is None else json.dumps(clean["unblock_rules"]),
                    None if clean["disabled_rules"] is None else json.dumps(clean["disabled_rules"]),
                    None if clean["exclude_paths"] is None else json.dumps(clean["exclude_paths"]),
                    now,
                ),
            )
        return self.get_policy_detail(svc)

    def delete_policy(self, service: str) -> dict:
        """Remove a stored runtime policy so the app falls back to global/local env defaults."""
        svc = _policy_service(service, allow_default=False)
        with self._write_tx() as conn:
            deleted = conn.execute("DELETE FROM policies WHERE service = ?", (svc,)).rowcount > 0
        detail = self.get_policy_detail(svc)
        detail["deleted"] = deleted
        return detail

    def list_webhooks(self, include_secrets: bool = False) -> List[dict]:
        """Return all configured webhooks. Secrets and raw URL tokens are redacted by default."""
        with self._db() as conn:
            rows = conn.execute("SELECT * FROM webhooks ORDER BY id ASC").fetchall()
        return [_webhook_dict(r, include_secrets=include_secrets) for r in rows]

    def get_webhook(self, webhook_id: int, include_secrets: bool = False,
                    include_deliveries: bool = False) -> Optional[dict]:
        with self._db() as conn:
            row = conn.execute("SELECT * FROM webhooks WHERE id = ?", (int(webhook_id),)).fetchone()
            if row is None:
                return None
            item = _webhook_dict(row, include_secrets=include_secrets)
            if include_deliveries:
                deliveries = conn.execute(
                    "SELECT * FROM webhook_deliveries WHERE webhook_id = ? ORDER BY id DESC LIMIT 20",
                    (int(webhook_id),),
                ).fetchall()
                item["deliveries"] = [_delivery_dict(d) for d in deliveries]
            return item

    def create_webhook(self, data: dict, allow_private: bool = False, env_key: Optional[str] = None) -> dict:
        clean = _validate_webhook(data, existing=None, allow_private=allow_private)
        now = _now()
        with self._write_tx() as conn:
            cursor = conn.execute(
                """INSERT INTO webhooks (name, kind, url, secret, enabled, events, min_severity,
                                         services, environments, cooldown_seconds, env_key,
                                         created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    clean["name"],
                    clean["kind"],
                    clean["url"],
                    clean["secret"],
                    1 if clean["enabled"] else 0,
                    json.dumps(clean["events"]),
                    clean["min_severity"],
                    json.dumps(clean["services"]),
                    json.dumps(clean["environments"]),
                    clean["cooldown_seconds"],
                    env_key,
                    now,
                    now,
                ),
            )
            hook_id = cursor.lastrowid
        created = self.get_webhook(hook_id)
        assert created is not None
        return created

    def update_webhook(self, webhook_id: int, data: dict, allow_private: bool = False) -> Optional[dict]:
        with self._write_tx() as conn:
            existing = conn.execute("SELECT * FROM webhooks WHERE id = ?", (int(webhook_id),)).fetchone()
            if existing is None:
                return None
            clean = _validate_webhook(data, existing=existing, allow_private=allow_private)
            now = _now()
            conn.execute(
                """UPDATE webhooks
                   SET name = ?, kind = ?, url = ?, secret = ?, enabled = ?, events = ?,
                       min_severity = ?, services = ?, environments = ?, cooldown_seconds = ?,
                       updated_at = ?
                   WHERE id = ?""",
                (
                    clean["name"],
                    clean["kind"],
                    clean["url"],
                    clean["secret"],
                    1 if clean["enabled"] else 0,
                    json.dumps(clean["events"]),
                    clean["min_severity"],
                    json.dumps(clean["services"]),
                    json.dumps(clean["environments"]),
                    clean["cooldown_seconds"],
                    now,
                    int(webhook_id),
                ),
            )
        return self.get_webhook(int(webhook_id))

    def upsert_env_webhook(self, env_key: str, data: dict, allow_private: bool = False) -> dict:
        """Idempotently seed or update a webhook configured via CLI/environment variables."""
        now = _now()
        with self._write_tx() as conn:
            existing = conn.execute("SELECT * FROM webhooks WHERE env_key = ?", (env_key,)).fetchone()
            clean = _validate_webhook(data, existing=existing, allow_private=allow_private)
            if existing is None:
                cursor = conn.execute(
                    """INSERT INTO webhooks (name, kind, url, secret, enabled, events, min_severity,
                                             services, environments, cooldown_seconds, env_key,
                                             created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        clean["name"],
                        clean["kind"],
                        clean["url"],
                        clean["secret"],
                        1 if clean["enabled"] else 0,
                        json.dumps(clean["events"]),
                        clean["min_severity"],
                        json.dumps(clean["services"]),
                        json.dumps(clean["environments"]),
                        clean["cooldown_seconds"],
                        env_key,
                        now,
                        now,
                    ),
                )
                hook_id = cursor.lastrowid
            else:
                hook_id = existing["id"]
                conn.execute(
                    """UPDATE webhooks
                       SET name = ?, kind = ?, url = ?, secret = ?, enabled = ?, events = ?,
                           min_severity = ?, services = ?, environments = ?, cooldown_seconds = ?,
                           updated_at = ?
                       WHERE id = ?""",
                    (
                        clean["name"],
                        clean["kind"],
                        clean["url"],
                        clean["secret"],
                        1 if clean["enabled"] else 0,
                        json.dumps(clean["events"]),
                        clean["min_severity"],
                        json.dumps(clean["services"]),
                        json.dumps(clean["environments"]),
                        clean["cooldown_seconds"],
                        now,
                        hook_id,
                    ),
                )
        hook = self.get_webhook(hook_id)
        assert hook is not None
        return hook

    def delete_webhook(self, webhook_id: int) -> bool:
        with self._write_tx() as conn:
            conn.execute("DELETE FROM webhook_deliveries WHERE webhook_id = ?", (int(webhook_id),))
            return conn.execute("DELETE FROM webhooks WHERE id = ?", (int(webhook_id),)).rowcount > 0

    def record_webhook_delivery(self, webhook_id: int, event: str, finding_id: Optional[int],
                                service: Optional[str], status_code: Optional[int], ok: bool,
                                error: Optional[str], duration_ms: int) -> dict:
        now = _now()
        clean_error = _text(error, 240) if error else None
        with self._write_tx() as conn:
            cursor = conn.execute(
                """INSERT INTO webhook_deliveries (webhook_id, event, finding_id, service,
                                                   status_code, ok, error, duration_ms, sent_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    int(webhook_id),
                    _text(event, 40) or "event",
                    int(finding_id) if finding_id is not None else None,
                    _text(service, 120),
                    int(status_code) if status_code is not None else None,
                    1 if ok else 0,
                    clean_error,
                    max(0, int(duration_ms or 0)),
                    now,
                ),
            )
            delivery_id = cursor.lastrowid
            conn.execute(
                "UPDATE webhooks SET last_status = ?, last_error = ?, last_sent_at = ? WHERE id = ?",
                (int(status_code) if status_code is not None else None, clean_error, now, int(webhook_id)),
            )
            # Keep the most recent 50 deliveries per webhook so SQLite stays compact.
            conn.execute(
                """DELETE FROM webhook_deliveries
                   WHERE webhook_id = ? AND id NOT IN (
                       SELECT id FROM webhook_deliveries WHERE webhook_id = ? ORDER BY id DESC LIMIT 50
                   )""",
                (int(webhook_id), int(webhook_id)),
            )
            row = conn.execute("SELECT * FROM webhook_deliveries WHERE id = ?", (delivery_id,)).fetchone()
        return _delivery_dict(row)

    def list_webhook_deliveries(self, webhook_id: int, limit: int = 20) -> List[dict]:
        max_rows = max(1, min(int(limit or 20), 100))
        with self._db() as conn:
            rows = conn.execute(
                "SELECT * FROM webhook_deliveries WHERE webhook_id = ? ORDER BY id DESC LIMIT ?",
                (int(webhook_id), max_rows),
            ).fetchall()
        return [_delivery_dict(r) for r in rows]

    def create_session(self, token_hash: str, username: str, csrf_token: str,
                       cred_fp: str, expires_at: float) -> None:
        now_ts = time.time()
        with self._write_tx() as conn:
            conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_ts,))
            conn.execute(
                """INSERT INTO sessions (token_hash, username, csrf_token, cred_fp, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (token_hash, username, csrf_token, cred_fp, now_ts, float(expires_at)),
            )
            # Cap stored active sessions so SQLite stays bounded under repeated logins.
            conn.execute(
                """DELETE FROM sessions WHERE token_hash NOT IN (
                       SELECT token_hash FROM sessions ORDER BY created_at DESC LIMIT 500
                   )"""
            )

    def get_session(self, token_hash: str, now_ts: Optional[float] = None) -> Optional[dict]:
        ts = time.time() if now_ts is None else now_ts
        with self._db() as conn:
            row = conn.execute(
                "SELECT token_hash, username, csrf_token, cred_fp, created_at, expires_at "
                "FROM sessions WHERE token_hash = ? AND expires_at > ?",
                (token_hash, ts),
            ).fetchone()
        return dict(row) if row is not None else None

    def delete_session(self, token_hash: str) -> bool:
        with self._write_tx() as conn:
            return conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,)).rowcount > 0

    def ingest_crypto(self, service: str, assets: Sequence[dict], language: Optional[str] = None,
                      environment: Optional[str] = None, release: Optional[str] = None) -> dict:
        """Upsert runtime cryptographic assets observed by an agent for CBOM & PQC posture."""
        svc = (_text(service, 120) or "").strip()
        if not svc:
            raise InvalidFinding("service is required")
        lang = _language(language)
        env = _environment(environment)
        rel = _release(release)
        now = _now()
        rows = []
        rejected = 0
        for raw in assets[:1000]:
            if not isinstance(raw, dict):
                rejected += 1
                continue
            raw_alg = (_text(raw.get("algorithm") or raw.get("cipher_suite") or raw.get("name"), 120) or "").strip()
            if not raw_alg:
                rejected += 1
                continue
            raw_type = (_text(raw.get("asset_type"), 20) or "algorithm").strip().lower()
            asset_type = raw_type if raw_type in cbom.CRYPTO_ASSET_TYPES else "algorithm"
            alg = cbom.canonical_algorithm(raw_alg)
            mode = cbom.infer_mode(alg, _text(raw.get("mode"), 32))
            primitive = cbom.infer_primitive(asset_type, alg, mode, _text(raw.get("primitive"), 32))
            if primitive == "tls":
                asset_type = "protocol"
            try:
                raw_bits = int(raw.get("key_bits")) if raw.get("key_bits") is not None else None
            except (TypeError, ValueError):
                raw_bits = None
            key_bits = cbom.infer_key_bits(alg, primitive, raw_bits)
            proto_ver = cbom._normalize_tls_version(_text(raw.get("protocol_version"), 32), alg) if asset_type == "protocol" else None
            cipher_suite = (_text(raw.get("cipher_suite"), 120) or (alg if asset_type == "protocol" else None))
            name = (_text(raw.get("name"), 120) or "").strip()
            if not name:
                name = f"TLSv{proto_ver}" if (asset_type == "protocol" and proto_ver) else alg
            target = (_text(raw.get("target"), 200) or "").strip() or None
            library = (_text(raw.get("library"), 80) or "").strip() or None
            api = (_text(raw.get("api"), 120) or "").strip() or None
            file_path = (_text(raw.get("file"), 500) or "").strip() or None
            try:
                line = max(0, int(raw.get("line") or 0))
            except (TypeError, ValueError):
                line = 0
            function = (_text(raw.get("function"), 200) or "").strip() or None
            try:
                uses = max(1, min(int(raw.get("uses") or 1), 1_000_000))
            except (TypeError, ValueError):
                uses = 1

            verdict = cbom.classify_crypto(
                asset_type=asset_type,
                algorithm=alg,
                primitive=primitive,
                mode=mode,
                key_bits=key_bits,
                protocol_version=proto_ver,
                cipher_suite=cipher_suite,
            )
            fp_parts = [
                svc, asset_type, alg, primitive, mode or "", str(key_bits or 0),
                proto_ver or "", cipher_suite or "", target or "", library or "",
                file_path or "", str(line), function or "",
            ]
            fp = hashlib.sha256("|".join(fp_parts).encode("utf-8")).hexdigest()
            rows.append((
                fp, svc, lang, env, rel, asset_type, name, alg, primitive, mode, key_bits,
                proto_ver, cipher_suite, target, library, api, file_path, line, function,
                verdict["risk"], verdict["pqc_status"], verdict["nist_level"],
                verdict["classical_bits"], verdict["reason"], uses, now, now,
            ))

        if not rows:
            return {"stored": 0, "new": 0, "updated": 0, "rejected": rejected}

        new_count = 0
        updated_count = 0
        with self._write_tx() as conn:
            for item in rows:
                exists = conn.execute("SELECT id FROM crypto_assets WHERE fingerprint = ?", (item[0],)).fetchone()
                if exists is None:
                    new_count += 1
                else:
                    updated_count += 1
                conn.execute(
                    """INSERT INTO crypto_assets (
                           fingerprint, service, language, environment, release,
                           asset_type, name, algorithm, primitive, mode, key_bits,
                           protocol_version, cipher_suite, target, library, api,
                           file, line, function, risk, pqc_status, nist_level,
                           classical_bits, reason, uses, first_seen, last_seen
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(fingerprint) DO UPDATE SET
                           uses = crypto_assets.uses + excluded.uses,
                           last_seen = excluded.last_seen,
                           language = COALESCE(excluded.language, crypto_assets.language),
                           environment = COALESCE(excluded.environment, crypto_assets.environment),
                           release = COALESCE(excluded.release, crypto_assets.release),
                           api = COALESCE(excluded.api, crypto_assets.api),
                           risk = excluded.risk,
                           pqc_status = excluded.pqc_status,
                           nist_level = excluded.nist_level,
                           classical_bits = excluded.classical_bits,
                           reason = excluded.reason""",
                    item,
                )
        return {"stored": new_count + updated_count, "new": new_count, "updated": updated_count, "rejected": rejected}

    def list_crypto(self, service: str = "", environment: str = "", risk: str = "",
                    asset_type: str = "", primitive: str = "", q: str = "", limit: int = 500) -> dict:
        """Return observed runtime crypto assets + PQC readiness summary."""
        where: List[str] = []
        params: list = []
        if service:
            where.append("service = ?")
            params.append(service)
        if environment:
            where.append("environment = ?")
            params.append(environment.strip().lower())
        if risk in cbom.CRYPTO_RISKS:
            where.append("risk = ?")
            params.append(risk)
        if asset_type in cbom.CRYPTO_ASSET_TYPES:
            where.append("asset_type = ?")
            params.append(asset_type)
        if primitive in cbom.CRYPTO_PRIMITIVES:
            where.append("primitive = ?")
            params.append(primitive)
        if q:
            pat = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append(
                "(algorithm LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' OR cipher_suite LIKE ? ESCAPE '\\'"
                " OR library LIKE ? ESCAPE '\\' OR file LIKE ? ESCAPE '\\' OR function LIKE ? ESCAPE '\\'"
                " OR target LIKE ? ESCAPE '\\' OR service LIKE ? ESCAPE '\\')"
            )
            params += [pat] * 8

        risk_order = "CASE risk WHEN 'weak' THEN 0 WHEN 'quantum-vulnerable' THEN 1 ELSE 2 END"
        sql = "SELECT * FROM crypto_assets"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += f" ORDER BY {risk_order}, uses DESC, algorithm ASC LIMIT ?"
        max_rows = max(1, min(int(limit or 500), 2000))

        # Summary reflects the current scope (service + environment) regardless of risk/search chip filters.
        scope_where: List[str] = []
        scope_params: list = []
        if service:
            scope_where.append("service = ?")
            scope_params.append(service)
        if environment:
            scope_where.append("environment = ?")
            scope_params.append(environment.strip().lower())
        scope_sql = (" WHERE " + " AND ".join(scope_where)) if scope_where else ""

        with self._db() as conn:
            rows = conn.execute(sql, [*params, max_rows]).fetchall()
            all_scope = conn.execute(
                f"SELECT risk, primitive, service, environment FROM crypto_assets{scope_sql}",
                scope_params,
            ).fetchall()

        assets = []
        for r in rows:
            item = dict(r)
            item.pop("fingerprint", None)
            assets.append(item)

        counts = {"weak": 0, "quantum-vulnerable": 0, "quantum-safe": 0}
        by_primitive: Dict[str, int] = {}
        svc_set = set()
        env_set = set()
        for r in all_scope:
            if r["risk"] in counts:
                counts[r["risk"]] += 1
            by_primitive[r["primitive"]] = by_primitive.get(r["primitive"], 0) + 1
            if r["service"]:
                svc_set.add(r["service"])
            if r["environment"]:
                env_set.add(r["environment"])

        total = len(all_scope)
        pqc_ready_pct = round((counts["quantum-safe"] / total) * 100) if total else 100
        return {
            "assets": assets,
            "summary": {
                "total": total,
                "weak": counts["weak"],
                "quantum_vulnerable": counts["quantum-vulnerable"],
                "quantum_safe": counts["quantum-safe"],
                "pqc_ready_pct": pqc_ready_pct,
                "by_primitive": by_primitive,
            },
            "services": sorted(svc_set),
            "environments": sorted(env_set),
        }

    def backlog(self, service: str = "", now: Optional[float] = None, window_key: str = "30d") -> dict:
        """Open vulnerabilities by severity at the end of each time bucket: the backlog, which stays
        level on a day when nothing is found or fixed. A finding counts from its first report until
        a status change closes it; one that came back after being fixed counts again from its latest
        report."""
        now = time.time() if now is None else now
        window, step = _EXPLICIT_WINDOWS.get(window_key, _EXPLICIT_WINDOWS["30d"])
        count = window // step
        end = (int(now) // step + 1) * step
        start = end - count * step
        scope, params = ("WHERE service = ?", [service]) if service else ("", [])
        joiner = " AND" if scope else " WHERE"
        with self._db() as conn:
            rows = conn.execute(
                f"SELECT id, severity, status, first_seen, last_seen FROM findings {scope}{joiner} {_VULN_ROW}",
                params,
            ).fetchall()
            changes: Dict[int, list] = {}
            for note in conn.execute("SELECT finding_id, text, created_at FROM notes WHERE kind = 'status' ORDER BY created_at, id"):
                match = _STATUS_NOTE.match(note["text"] or "")
                if match:
                    changes.setdefault(note["finding_id"], []).append((note["created_at"], match.group(1).replace(" ", "_")))
        buckets = [{"start": start + i * step, **dict.fromkeys(SEVERITIES, 0)} for i in range(count)]
        edges = [_iso(min(b["start"] + step, now)) for b in buckets]  # each bucket as it stood when it ended
        for row in rows:
            history = changes.get(row["id"], [])
            # A finding born triaged via twin inheritance has no status note: start it at its current status.
            initial_status = row["status"] if (not history and row["status"] != "open") else "open"
            timeline = [(row["first_seen"], initial_status), *history]
            if row["status"] == "open" and timeline[-1][1] != "open":
                timeline.append((row["last_seen"], "open"))  # fixed, then reported again
            severity = row["severity"] if row["severity"] in SEVERITIES else "low"
            for bucket, edge in zip(buckets, edges):
                state = None
                for at, status in timeline:
                    if at > edge:
                        break
                    state = status
                if state == "open":
                    bucket[severity] += 1
        return {"window": window, "step": step, "buckets": buckets}

    def activity(self, service: str = "", now: Optional[float] = None, window_key: str = "auto") -> dict:
        """Events per time bucket, split into exploits and vulnerable code. Uses the requested
        window ('1h', '24h', '7d', '30d') or 'auto' (smallest window holding the last week)."""
        now = time.time() if now is None else now
        scope, params = (" AND service = ?", [service]) if service else ("", [])
        with self._db() as conn:
            if window_key in _EXPLICIT_WINDOWS:
                window, step = _EXPLICIT_WINDOWS[window_key]
            else:
                oldest = conn.execute(f"SELECT MIN(at) FROM events WHERE at >= ? AND {_REAL_EVENT}{scope}",
                                      [now - _WINDOWS[-1][0], *params]).fetchone()[0]
                window, step = _WINDOWS[0]
                if oldest is not None:
                    for window, step in _WINDOWS:
                        if now - oldest <= window - step:
                            break
            count = window // step
            end = (int(now) // step + 1) * step  # the bucket that holds `now` ends here
            start = end - count * step
            rows = conn.execute(f"SELECT at, kind, blocked FROM events WHERE at >= ? AND {_REAL_EVENT}{scope}",
                                [start, *params]).fetchall()
        buckets = [{"start": start + i * step, "exploit": 0, "vulnerable": 0, "blocked": 0} for i in range(count)]
        for at, kind, blocked in rows:
            index = int((at - start) // step)
            if 0 <= index < count:
                bucket = buckets[index]
                bucket["exploit" if kind == "exploit" else "vulnerable"] += 1
                bucket["blocked"] += 1 if blocked else 0
        return {"window": window, "step": step, "buckets": buckets}


def _normalise(finding: dict) -> dict:
    """Validate what an agent sent and flatten it into a row. Agent data is untrusted input."""
    if not isinstance(finding, dict):
        raise InvalidFinding("a finding must be a JSON object")
    severity, kind = finding.get("severity"), finding.get("kind")
    rule = _text(finding.get("rule"), 64)
    if severity not in SEVERITIES or kind not in KINDS or not rule:
        raise InvalidFinding("rule, kind and severity are required")
    severity = _RULE_SEVERITY.get(rule, severity)
    location = finding.get("location") if isinstance(finding.get("location"), dict) else {}
    source = finding.get("source") if isinstance(finding.get("source"), dict) else {}
    request = finding.get("request") if isinstance(finding.get("request"), dict) else {}
    stack = finding.get("stack") if isinstance(finding.get("stack"), list) else []
    service = _text(finding.get("service"), 120) or "unknown"
    file = _text(location.get("relative") or location.get("file"), 500) or "?"
    try:
        line = int(location.get("line") or 0)
    except (TypeError, ValueError):
        line = 0
    row = {
        "scheme": 2,
        "service": service,
        "rule": rule,
        "cwe": _text(finding.get("cwe"), 20),
        "kind": kind,
        "severity": severity,
        "confidence": _text(finding.get("confidence"), 20),
        "message": _text(finding.get("message"), 300),
        "sink": _text(finding.get("sink"), 120),
        "sink_value": _text(finding.get("sink_value"), 2000),
        "source_origin": _text(source.get("origin"), 20),
        "source_name": _text(source.get("name"), 200),
        "source_value": _text(source.get("value"), 500),
        "method": _text(request.get("method"), 10),
        "path": _text(request.get("path"), 500),
        "framework": _text(request.get("framework"), 30),
        "language": _language(finding.get("language"), request.get("framework")),
        "environment": _environment(finding.get("environment")),
        "release": _release(finding.get("release")),
        "file": file,
        "line": line,
        "function": _text(location.get("function"), 200),
        "stack": json.dumps([_text(s, 500) for s in stack[:20]]),
        "blocked": 1 if finding.get("blocked") is True else 0,
    }
    row["fingerprint"] = _fingerprint(row["service"], row["rule"], row["kind"], row["file"], row["function"],
                                      row["sink"], row["source_origin"], row["source_name"])
    return row


# The languages agents report for, under the names they may give them.
_LANGUAGE_ALIASES = {
    "python": "python", "py": "python", "cpython": "python", "pypy": "python",
    "nodejs": "nodejs", "node": "nodejs", "node.js": "nodejs", "javascript": "nodejs", "js": "nodejs",
    "typescript": "nodejs", "ts": "nodejs",
    "java": "java", "jvm": "java", "kotlin": "java",
    "go": "go", "golang": "go",
}
# Agents from before the protocol said only their framework: the language each is written in.
_FRAMEWORK_LANGUAGE = {
    **dict.fromkeys(("flask", "django", "starlette", "fastapi", "wsgi", "asgi"), "python"),
    **dict.fromkeys(("express", "fastify", "koa", "nestjs", "hapi", "node:http", "http"), "nodejs"),
    **dict.fromkeys(("spring", "spring-boot", "spring-webflux", "servlet", "jax-rs", "quarkus", "micronaut"), "java"),
    **dict.fromkeys(("net/http", "gin", "echo", "chi", "fiber"), "go"),
}


def _language(value, framework=None) -> Optional[str]:
    """The language a report comes from: what its agent says, under one canonical name (an unknown
    one is kept, cleaned), else the language of its framework; None when neither tells."""
    name = (_text(value, 20) or "").strip().lower()
    if name:
        return _LANGUAGE_ALIASES.get(name) or re.sub(r"[^a-z0-9_+-]", "", name)[:20] or None
    return _FRAMEWORK_LANGUAGE.get((_text(framework, 30) or "").strip().lower())


def _environment(value) -> Optional[str]:
    """Deployment environment tag (e.g. production, staging, ci, dev), lowercase."""
    raw = (_text(value, 40) or "").strip().lower()
    if not raw:
        return None
    return re.sub(r"[^a-z0-9._-]", "", raw)[:40] or None


def _release(value) -> Optional[str]:
    """Deployed version or commit SHA (e.g. v1.4.2, a1b2c3d)."""
    raw = (_text(value, 80) or "").strip()
    if not raw:
        return None
    return re.sub(r"[\x00-\x1f\x7f]", "", raw)[:80] or None


def _policy_service(value, allow_default: bool = True) -> str:
    raw = (_text(value, 120) or "").strip()
    if not raw:
        if allow_default:
            return "*"
        raise InvalidFinding("service name is required")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise InvalidFinding("service name contains invalid control characters")
    return raw


def _decode_json_list(raw: Optional[str]) -> Optional[List[str]]:
    if raw is None:
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else None
    except (TypeError, ValueError):
        return None


def _policy_dict(row: sqlite3.Row) -> dict:
    return {
        "service": row["service"],
        "version": int(row["version"] or 1),
        "enabled": None if row["enabled"] is None else bool(row["enabled"]),
        "mode": row["mode"],
        "block_rules": _decode_json_list(row["block_rules"]),
        "unblock_rules": _decode_json_list(row["unblock_rules"]),
        "disabled_rules": _decode_json_list(row["disabled_rules"]),
        "exclude_paths": _decode_json_list(row["exclude_paths"]),
        "updated_at": row["updated_at"],
    }


def _merge_policy(service: str, svc_policy: Optional[dict], global_policy: Optional[dict]) -> dict:
    def _pick(key: str):
        if svc_policy is not None and svc_policy.get(key) is not None:
            return svc_policy[key]
        if global_policy is not None and global_policy.get(key) is not None:
            return global_policy[key]
        return None

    svc_ver = int(svc_policy["version"]) if svc_policy is not None else 0
    glob_ver = int(global_policy["version"]) if global_policy is not None else 0
    updated_at = max(
        filter(None, (svc_policy["updated_at"] if svc_policy else None,
                      global_policy["updated_at"] if global_policy else None)),
        default=None,
    )
    source = "service" if svc_policy is not None else ("global" if global_policy is not None else "default")
    return {
        "service": service,
        "version": svc_ver + glob_ver,
        "source": source,
        "enabled": _pick("enabled"),
        "mode": _pick("mode"),
        "block_rules": _pick("block_rules"),
        "unblock_rules": _pick("unblock_rules"),
        "disabled_rules": _pick("disabled_rules"),
        "exclude_paths": _pick("exclude_paths"),
        "updated_at": updated_at,
    }


def policy_etag(policy: dict) -> str:
    """Strong ETag derived from the effective policy content and version so any change—including
    deleting an override back to defaults—always invalidates agent caches."""
    canonical = json.dumps({
        "version": policy.get("version", 0),
        "source": policy.get("source"),
        "enabled": policy.get("enabled"),
        "mode": policy.get("mode"),
        "block_rules": policy.get("block_rules"),
        "unblock_rules": policy.get("unblock_rules"),
        "disabled_rules": policy.get("disabled_rules"),
        "exclude_paths": policy.get("exclude_paths"),
    }, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode()).hexdigest()[:12]
    return f'"v{policy.get("version", 0)}-{digest}"'


def _validate_rule_list(value, field: str) -> Optional[List[str]]:
    if value is None:
        return None
    if not isinstance(value, list):
        raise InvalidFinding(f"{field} must be a list of rule IDs or null")
    if len(value) > 50:
        raise InvalidFinding(f"{field} accepts at most 50 rules")
    out: List[str] = []
    seen = set()
    for item in value:
        if not isinstance(item, str):
            raise InvalidFinding(f"{field} entries must be strings")
        name = item.strip().lower()
        if not _RULE_ID_RE.match(name):
            raise InvalidFinding(f"invalid rule id in {field}: {item!r}")
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


def _validate_path_list(value) -> Optional[List[str]]:
    if value is None:
        return None
    if not isinstance(value, list):
        raise InvalidFinding("exclude_paths must be a list of path patterns or null")
    if len(value) > 100:
        raise InvalidFinding("exclude_paths accepts at most 100 patterns")
    out: List[str] = []
    seen = set()
    for item in value:
        if not isinstance(item, str):
            raise InvalidFinding("exclude_paths entries must be strings")
        pat = item.strip()
        if not pat or len(pat) > 200 or not pat.startswith("/") or any(ord(c) < 32 or ord(c) == 127 for c in pat):
            raise InvalidFinding(f"invalid exclude_paths pattern: {item!r} (must start with '/')")
        if pat not in seen:
            seen.add(pat)
            out.append(pat)
    return out


def _validate_policy(data: dict) -> dict:
    if not isinstance(data, dict):
        raise InvalidFinding("policy must be a JSON object")
    enabled = data.get("enabled")
    if enabled is not None and not isinstance(enabled, bool):
        raise InvalidFinding("enabled must be true, false, or null")
    mode = data.get("mode")
    if mode == "":
        mode = None
    if mode is not None:
        if not isinstance(mode, str) or mode.strip().lower() not in POLICY_MODES:
            raise InvalidFinding(f"mode must be one of {', '.join(POLICY_MODES)}, or null")
        mode = mode.strip().lower()
    return {
        "enabled": enabled,
        "mode": mode,
        "block_rules": _validate_rule_list(data.get("block_rules"), "block_rules"),
        "unblock_rules": _validate_rule_list(data.get("unblock_rules"), "unblock_rules"),
        "disabled_rules": _validate_rule_list(data.get("disabled_rules"), "disabled_rules"),
        "exclude_paths": _validate_path_list(data.get("exclude_paths")),
    }


def _default_webhook_name(kind: str, url: str) -> str:
    labels = {"slack": "Slack", "discord": "Discord", "teams": "Microsoft Teams"}
    if kind in labels:
        return labels[kind]
    host = (urlsplit(url).hostname or "webhook").strip()
    return f"Webhook ({host})"[:80]


def _validate_str_list(raw, field: str, max_items: int, max_len: int, lower: bool = False) -> List[str]:
    if raw is None or raw == "":
        return []
    if isinstance(raw, str):
        items = [p.strip() for p in raw.split(",") if p.strip()]
    elif isinstance(raw, list):
        items = raw
    else:
        raise InvalidFinding(f"{field} must be a list of strings")
    if len(items) > max_items:
        raise InvalidFinding(f"{field} accepts at most {max_items} items")
    out: List[str] = []
    seen = set()
    for item in items:
        if not isinstance(item, str):
            raise InvalidFinding(f"{field} entries must be strings")
        cleaned = item.strip()
        if lower:
            cleaned = re.sub(r"[^a-z0-9._-]", "", cleaned.lower())
        if not cleaned or len(cleaned) > max_len or any(ord(c) < 32 or ord(c) == 127 for c in cleaned):
            raise InvalidFinding(f"invalid {field} entry: {item!r}")
        if cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _validate_webhook(data: dict, existing: Optional[sqlite3.Row] = None,
                      allow_private: bool = False) -> dict:
    if not isinstance(data, dict):
        raise InvalidFinding("webhook payload must be a JSON object")

    raw_url = data.get("url")
    if existing is not None and (raw_url is None or (isinstance(raw_url, str) and not raw_url.strip())):
        url = existing["url"]
    else:
        try:
            url = validate_webhook_url(raw_url, allow_private=allow_private, resolve_dns=False)
        except WebhookValidationError as exc:
            raise InvalidFinding(str(exc)) from exc

    raw_kind = data.get("kind")
    if raw_kind is None or raw_kind == "" or raw_kind == "auto":
        kind = existing["kind"] if (existing is not None and raw_kind is None) else detect_webhook_kind(url)
    elif isinstance(raw_kind, str) and raw_kind.strip().lower() in WEBHOOK_KINDS:
        kind = raw_kind.strip().lower()
    else:
        raise InvalidFinding(f"kind must be one of {', '.join(WEBHOOK_KINDS)}")

    raw_name = data.get("name")
    if raw_name is None:
        name = existing["name"] if existing is not None else _default_webhook_name(kind, url)
    elif isinstance(raw_name, str):
        cleaned_name = re.sub(r"[\x00-\x1f\x7f]", "", raw_name).strip()[:80]
        name = cleaned_name or _default_webhook_name(kind, url)
    else:
        raise InvalidFinding("name must be a string")

    if "secret" not in data or data.get("secret") is None:
        secret = existing["secret"] if existing is not None else None
    elif isinstance(data["secret"], str):
        stripped = data["secret"].strip()
        if len(stripped) > 256:
            raise InvalidFinding("secret must be 256 characters or fewer")
        if any(ord(c) < 32 or ord(c) == 127 for c in stripped):
            raise InvalidFinding("secret contains invalid control characters")
        secret = stripped or None
    else:
        raise InvalidFinding("secret must be a string or null")

    raw_enabled = data.get("enabled")
    if raw_enabled is None:
        enabled = bool(existing["enabled"]) if existing is not None else True
    elif isinstance(raw_enabled, bool):
        enabled = raw_enabled
    else:
        raise InvalidFinding("enabled must be a boolean")

    if "events" not in data or data.get("events") is None:
        events = (
            _decode_json_list(existing["events"]) or list(DEFAULT_WEBHOOK_EVENTS)
            if existing is not None
            else list(DEFAULT_WEBHOOK_EVENTS)
        )
    else:
        raw_events = data["events"]
        if isinstance(raw_events, str):
            raw_events = [e.strip() for e in raw_events.split(",") if e.strip()]
        if not isinstance(raw_events, list) or not raw_events:
            raise InvalidFinding(f"events must be a non-empty list from: {', '.join(WEBHOOK_EVENTS)}")
        events = []
        for ev in raw_events:
            if not isinstance(ev, str) or ev.strip().lower() not in WEBHOOK_EVENTS:
                raise InvalidFinding(f"unknown webhook event {ev!r}; choose from {', '.join(WEBHOOK_EVENTS)}")
            canon = ev.strip().lower()
            if canon not in events:
                events.append(canon)

    raw_sev = data.get("min_severity")
    if raw_sev is None or raw_sev == "":
        min_severity = existing["min_severity"] if existing is not None else "high"
    elif isinstance(raw_sev, str) and raw_sev.strip().lower() in SEVERITIES:
        min_severity = raw_sev.strip().lower()
    else:
        raise InvalidFinding(f"min_severity must be one of {', '.join(SEVERITIES)}")

    if "services" not in data or data.get("services") is None:
        services = _decode_json_list(existing["services"]) or [] if existing is not None else []
    else:
        services = _validate_str_list(data["services"], "services", max_items=100, max_len=120, lower=False)

    if "environments" not in data or data.get("environments") is None:
        environments = _decode_json_list(existing["environments"]) or [] if existing is not None else []
    else:
        environments = _validate_str_list(data["environments"], "environments", max_items=50, max_len=40, lower=True)

    raw_cd = data.get("cooldown_seconds")
    if raw_cd is None or raw_cd == "":
        cooldown_seconds = int(existing["cooldown_seconds"]) if existing is not None else 300
    else:
        if isinstance(raw_cd, bool):
            raise InvalidFinding("cooldown_seconds must be an integer between 0 and 86400")
        try:
            cooldown_seconds = int(raw_cd)
        except (TypeError, ValueError) as exc:
            raise InvalidFinding("cooldown_seconds must be an integer between 0 and 86400") from exc
        if cooldown_seconds < 0 or cooldown_seconds > 86400:
            raise InvalidFinding("cooldown_seconds must be between 0 and 86400")

    return {
        "name": name,
        "kind": kind,
        "url": url,
        "secret": secret,
        "enabled": enabled,
        "events": events,
        "min_severity": min_severity,
        "services": services,
        "environments": environments,
        "cooldown_seconds": cooldown_seconds,
    }


def _webhook_dict(row: sqlite3.Row, include_secrets: bool = False) -> dict:
    item = {
        "id": row["id"],
        "name": row["name"],
        "kind": row["kind"],
        "url_masked": mask_webhook_url(row["url"]),
        "has_secret": bool(row["secret"]),
        "enabled": bool(row["enabled"]),
        "events": _decode_json_list(row["events"]) or list(DEFAULT_WEBHOOK_EVENTS),
        "min_severity": row["min_severity"],
        "services": _decode_json_list(row["services"]) or [],
        "environments": _decode_json_list(row["environments"]) or [],
        "cooldown_seconds": int(row["cooldown_seconds"] or 0),
        "from_env": bool(row["env_key"]),
        "last_status": row["last_status"],
        "last_error": row["last_error"],
        "last_sent_at": row["last_sent_at"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }
    if include_secrets:
        item["url"] = row["url"]
        item["secret"] = row["secret"]
    return item


def _delivery_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "webhook_id": row["webhook_id"],
        "event": row["event"],
        "finding_id": row["finding_id"],
        "service": row["service"],
        "status_code": row["status_code"],
        "ok": bool(row["ok"]),
        "error": row["error"],
        "duration_ms": int(row["duration_ms"] or 0),
        "sent_at": row["sent_at"],
    }


def _twin_of(conn: sqlite3.Connection, row) -> Optional[sqlite3.Row]:
    """The other kind of report on the same code and input (see _TWIN), if there is one."""
    other = "exploit" if row["kind"] == "vulnerable" else "vulnerable"
    fingerprint = _fingerprint(row["service"], row["rule"], other, row["file"], row["function"], row["sink"],
                               row["source_origin"], row["source_name"])
    return conn.execute("SELECT * FROM findings WHERE fingerprint = ?", (fingerprint,)).fetchone()


def _share_status(conn: sqlite3.Connection, finding_id: int, status: str, entry: str, now: str) -> None:
    """Triage is the vulnerability's; its attack is a record of what happened, so its status follows.
    Marked a false positive, the attack was none either and leaves the history."""
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None or row["kind"] != "vulnerable":
        return
    twin = _twin_of(conn, row)
    if twin is not None and twin["status"] != status:
        conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, twin["id"]))
        conn.execute("INSERT INTO notes (finding_id, kind, text, created_at) VALUES (?, 'status', ?, ?)",
                     (twin["id"], entry, now))


def _twin_key(row) -> tuple:
    """What makes two reports of one app twins (see _TWIN): the same code, reached through the same input."""
    return (row["rule"], row["file"], row["function"], row["sink"], row["source_origin"], row["source_name"])


def _fingerprint(service, rule, kind, file, function, sink, origin, name) -> str:
    """What makes reports one finding. Not the line: code that moves keeps its finding."""
    key = ["v2", service, rule, kind, file, function, sink, origin, name]
    return hashlib.sha256(json.dumps(key, default=str).encode()).hexdigest()


def _adopt_legacy(conn: sqlite3.Connection, row: dict) -> Optional[sqlite3.Row]:
    """Agents before fingerprint version 2 sent a method or an inner function by its bare name
    (get, not UserView.get). A finding they recorded becomes this one, instead of staying behind as
    a duplicate."""
    function = row["function"] or ""
    bare = function.rsplit(".", 1)[-1]
    if bare == function:
        return None  # nothing to adopt: the fingerprint is the one the migration gave it
    found = conn.execute(
        """SELECT id, status, occurrences, blocked_count, environment, release
           FROM findings WHERE scheme = 1 AND service = ? AND rule = ? AND kind = ? AND file = ?
               AND function = ? AND sink IS ? AND source_origin IS ? AND source_name IS ?
           ORDER BY last_seen DESC LIMIT 1""",
        (row["service"], row["rule"], row["kind"], row["file"], bare, row["sink"], row["source_origin"],
         row["source_name"]),
    ).fetchone()
    if found is not None:
        conn.execute("UPDATE findings SET fingerprint = ?, function = ? WHERE id = ?",
                     (row["fingerprint"], function, found["id"]))
    return found


def _refingerprint(conn: sqlite3.Connection) -> None:
    """Fingerprints used to include the line, so code that moved became a new finding. Recompute
    them without it and merge the findings that turn out to be one: the latest stays, with the
    occurrences and reports of all, and a triage decision taken on any of them."""
    if "scheme" not in {column[1] for column in conn.execute("PRAGMA table_info(findings)")}:
        conn.execute("ALTER TABLE findings ADD COLUMN scheme INTEGER NOT NULL DEFAULT 1")
    groups: Dict[str, List[sqlite3.Row]] = {}
    for row in conn.execute("SELECT * FROM findings ORDER BY last_seen DESC, id DESC").fetchall():
        fingerprint = _fingerprint(row["service"], row["rule"], row["kind"], row["file"], row["function"],
                                   row["sink"], row["source_origin"], row["source_name"])
        groups.setdefault(fingerprint, []).append(row)
    for fingerprint, rows in groups.items():
        keep, merged = rows[0], rows[1:]
        status = keep["status"]
        if status == "open":
            status = next((r["status"] for r in merged if r["status"] in _TRIAGED), status)
        for row in merged:
            conn.execute("UPDATE events SET finding_id = ? WHERE finding_id = ?", (keep["id"], row["id"]))
            conn.execute("UPDATE notes SET finding_id = ? WHERE finding_id = ?", (keep["id"], row["id"]))
            conn.execute("DELETE FROM findings WHERE id = ?", (row["id"],))
        conn.execute(
            "UPDATE findings SET fingerprint = ?, status = ?, occurrences = ?, first_seen = ?, blocked = ? WHERE id = ?",
            (fingerprint, status, sum(r["occurrences"] for r in rows), min(r["first_seen"] for r in rows),
             max(r["blocked"] for r in rows), keep["id"]),
        )


# A parameter in a route template, in every framework's style: {id} (FastAPI, Spring, JAX-RS,
# Go 1.22 and its {path...}), <id> (Flask, Django), :id (Express, Fastify, Koa, Gin, Chi; with an
# Express constraint such as :id(\\d+)) and *wildcard (Express, Fastify, Gin).
_PARAM_TOKEN = re.compile(r"\{[^{}]+\}|<[^<>]+>|(?<=/):[A-Za-z_][\w-]*(?:\([^)/]*\))?\??|(?<=/)\*[\w-]*")


def _unify_severity(conn: sqlite3.Connection) -> None:
    """Version 6: findings stored before took their severity from the verdict (an SQL injection
    with no attack seen was high); they, and their events, now take their rule's."""
    for rule, severity in _RULE_SEVERITY.items():
        conn.execute("UPDATE findings SET severity = ? WHERE rule = ? AND severity != ?", (severity, rule, severity))
    conn.execute(
        """UPDATE events SET severity = (SELECT f.severity FROM findings f WHERE f.id = events.finding_id)
           WHERE EXISTS (SELECT 1 FROM findings f WHERE f.id = events.finding_id AND f.severity != events.severity)"""
    )


def _reclassify_whole_paths(conn: sqlite3.Connection) -> None:
    """Version 7: a whole file path from a request used to count as an attack wherever it pointed,
    though an app's own frontend may send the paths it shows. Read again with the agent's rule, one
    that goes nowhere sensitive is the code letting a request pick any file: a vulnerability, and
    its reports no attacks."""
    if _path_rule is None:
        return
    for row in conn.execute("SELECT * FROM findings WHERE rule = 'path-traversal' AND kind = 'exploit'").fetchall():
        if _path_rule.classify(row["sink_value"] or "", row["source_value"] or "") != _path_rule.ABSOLUTE:
            continue
        conn.execute("UPDATE events SET kind = 'vulnerable', blocked = 0 WHERE finding_id = ?", (row["id"],))
        twin = _twin_of(conn, row)
        if twin is None:
            fingerprint = _fingerprint(row["service"], row["rule"], "vulnerable", row["file"], row["function"],
                                       row["sink"], row["source_origin"], row["source_name"])
            conn.execute(  # the agent's message for this verdict
                "UPDATE findings SET kind = 'vulnerable', blocked = 0, fingerprint = ?, message = ? WHERE id = ?",
                (fingerprint, "Request input chose the whole file path", row["id"]))
            continue
        # Already reported as vulnerable code: one finding, with the reports and decisions of both.
        status = twin["status"] if twin["status"] != "open" or row["status"] not in _TRIAGED else row["status"]
        conn.execute("UPDATE events SET finding_id = ? WHERE finding_id = ?", (twin["id"], row["id"]))
        conn.execute("UPDATE notes SET finding_id = ? WHERE finding_id = ?", (twin["id"], row["id"]))
        conn.execute(
            "UPDATE findings SET status = ?, occurrences = occurrences + ?, first_seen = MIN(first_seen, ?), "
            "last_seen = MAX(last_seen, ?) WHERE id = ?",
            (status, row["occurrences"], row["first_seen"], row["last_seen"], twin["id"]))
        conn.execute("DELETE FROM findings WHERE id = ?", (row["id"],))


def _count_blocked(conn: sqlite3.Connection) -> None:
    """Version 8: a finding counts its blocked attempts, not only whether the latest one was blocked,
    so an attack that got through once and was blocked after says both. Findings from before take
    the count from their events, and the attempts older than those from their latest state."""
    if "blocked_count" not in {column[1] for column in conn.execute("PRAGMA table_info(findings)")}:
        conn.execute("ALTER TABLE findings ADD COLUMN blocked_count INTEGER NOT NULL DEFAULT 0")
    conn.execute(
        """UPDATE findings SET blocked_count = MIN(occurrences,
               (SELECT COUNT(*) FROM events e WHERE e.finding_id = findings.id AND e.blocked = 1)
               + CASE WHEN blocked = 1 THEN MAX(0, occurrences - (SELECT COUNT(*) FROM events e
                                                                   WHERE e.finding_id = findings.id))
                      ELSE 0 END)"""
    )


def _add_language(conn: sqlite3.Connection) -> None:
    """Version 9: findings and routes say which language their agent reports for. Every row stored
    before came from the Python agent, the only one there was."""
    for table in ("findings", "routes"):
        if "language" not in {column[1] for column in conn.execute(f"PRAGMA table_info({table})")}:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN language TEXT")
        conn.execute(f"UPDATE {table} SET language = 'python' WHERE language IS NULL OR language = ''")


def _add_env_release(conn: sqlite3.Connection) -> None:
    """Version 10: findings and routes carry optional deployment environment and release tags."""
    for table in ("findings", "routes"):
        cols = {column[1] for column in conn.execute(f"PRAGMA table_info({table})")}
        if "environment" not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN environment TEXT")
        if "release" not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN release TEXT")


def _add_route_hits(conn: sqlite3.Connection) -> None:
    """Version 5: routes count the requests they served. Older databases get the columns."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(routes)")}
    if "hits" not in columns:
        conn.execute("ALTER TABLE routes ADD COLUMN hits INTEGER NOT NULL DEFAULT 0")
    if "last_hit" not in columns:
        conn.execute("ALTER TABLE routes ADD COLUMN last_hit TEXT")


def _route_for(method: str, path: str, exact: dict, matchers: list) -> Optional[int]:
    """The discovered route a counted request belongs to: its own template first, then a route
    for any method (Django), then a route template that matches the raw path. HEAD falls back to
    GET, which serves it."""
    methods = (method, "ANY", "GET") if method == "HEAD" else (method, "ANY")
    for candidate in methods:
        route_id = exact.get((candidate, path))
        if route_id is not None:
            return route_id
    for r_method, route_id, pattern in matchers:
        if pattern is not None and r_method in methods and pattern.match(path):
            return route_id
    return None


def _compile_route_pattern(template: str):
    if not _PARAM_TOKEN.search(template):
        return None
    parts = []
    pos = 0
    for m in _PARAM_TOKEN.finditer(template):
        parts.append(re.escape(template[pos:m.start()]))
        token = m.group(0).lower()
        # The rest of the path: a wildcard, a path converter, or Go's {name...}.
        rest = token.startswith("*") or token.endswith("...}") or ":path" in token or "path:" in token
        parts.append(".+" if rest else "[^/]+")
        pos = m.end()
    parts.append(re.escape(template[pos:]))
    return re.compile("^" + "".join(parts) + "$")


def _normalize_finding_path(method: str, raw_path: str, source_origin: str, source_name: str,
                            source_value: str, endpoints: dict, route_matchers: list) -> str:
    if (method, raw_path) in endpoints:
        return raw_path
    for r_method, r_path, pattern in route_matchers:
        if (r_method == method or r_method == "ANY") and pattern.match(raw_path):
            return r_path
    if source_origin == "path" and source_name and source_value and not _PARAM_TOKEN.search(raw_path):
        pname = re.sub(r"[^a-zA-Z0-9_]+", "_", source_name).strip("_") or "param"
        placeholder = "{" + pname + "}"
        candidates = []
        for cand in (source_value, unquote(source_value)):
            if cand and cand not in candidates:
                candidates.append(cand)
        segments = raw_path.split("/")
        for i in range(len(segments) - 1, 0, -1):
            if segments[i] in candidates:
                segments[i] = placeholder
                return "/".join(segments)
        for cand in candidates:
            suffix = "/" + cand
            if raw_path.endswith(suffix):
                return raw_path[:-len(suffix)] + "/" + placeholder
    return raw_path


def _route_search_path(path: str) -> str:
    m = _PARAM_TOKEN.search(path)
    if not m:
        return path
    return path[:m.start()] or "/"


_RULE_CATEGORY = {
    "sql-injection": "database", "nosql-injection": "database",
    "command-injection": "command", "argument-injection": "command",
    "path-traversal": "filesystem",
    "ssrf": "network",
    "code-injection": "code", "insecure-deserialization": "code",
    "ssti": "template",
    "xxe": "xml",
    "ldap-injection": "ldap",
    "open-redirect": "response", "reflected-xss": "response", "insecure-cookie": "response",
    "cors-misconfiguration": "response",
    "weak-hash": "crypto", "insecure-jwt": "crypto",
    "regex-injection": "regex",
    "prototype-pollution": "code",  # Node.js: request keys that reach an object merge
}
# For a rule the collector does not know, the sink's name says what kind of thing it is.
# Matched in order, so the names that could mislead come first (Go's os/exec before os.).
_SINK_HINTS = (
    ("database", ("sqlite", "psycopg", "asyncpg", "mysql", "pymongo",  # Python
                  "pg.client", "pg.pool", "mssql", "mongodb", "mongoose", "knex", "sequelize", "typeorm",
                  "prisma",  # Node.js
                  "java.sql", "jdbc", "javax.persistence", "jakarta.persistence", "hibernate",  # Java
                  "database/sql", "gorm", "sqlx")),  # Go
    ("command", ("os.system", "subprocess", "popen", "child_process", "processbuilder", "runtime.exec",
                 "os/exec")),
    ("network", ("urllib", "http.client", "httpx", "aiohttp", "requests.", "undici", "fetch", "axios", "got.",
                 "http.request", "https.request", "http.get", "https.get", "java.net", "httpclient", "okhttp",
                 "resttemplate", "webclient", "net/http")),
    ("filesystem", ("builtins.open", "io.open", "os.open", "os.remove", "os.unlink", "send_file", "pathlib",
                    "fs.", "fs/promises", "sendfile", "createreadstream", "java.nio.file", "java.io.file",
                    "fileinputstream", "os.openfile", "os.readfile", "ioutil")),
    ("code", ("eval", "exec", "pickle", "vm.", "new function", "node-serialize", "js-yaml", "objectinputstream",
              "readobject", "encoding/gob")),
    ("template", ("jinja", "mako", "ejs", "pug", "handlebars", "nunjucks", "html/template", "text/template",
                  "thymeleaf", "freemarker", "velocity", "spel", "expressionparser")),
    ("xml", ("lxml", "xml.", "libxmljs", "xml2js", "fast-xml-parser", "javax.xml", "documentbuilder",
             "saxparser", "xmlinputfactory", "encoding/xml")),
    ("ldap", ("ldap", "jndi", "javax.naming", "initialdircontext")),
    ("response", ("redirect", "html", "cookie")),
    ("crypto", ("hashlib", "crypto.createhash", "messagedigest", "crypto/md5", "crypto/sha1")),
    ("regex", ("re.", "regex", "regexp", "java.util.regex", "pattern.compile")),
)


def _sink_category(sink: str, rule: Optional[str]) -> str:
    """What kind of thing a sink is, for grouping on the map. The rule decides when the collector
    knows it; a sink's name can mislead (urllib's urlopen is no file)."""
    category = _RULE_CATEGORY.get((rule or "").lower())
    if category:
        return category
    name = (sink or "").lower()
    for category, hints in _SINK_HINTS:
        if any(hint in name for hint in hints):
            return category
    return "other"


def _public(row: sqlite3.Row) -> dict:
    item = dict(row)
    item.pop("fingerprint", None)
    item.pop("scheme", None)
    item["stack"] = json.loads(item.get("stack") or "[]")
    item["blocked"] = bool(item["blocked"])
    return item
