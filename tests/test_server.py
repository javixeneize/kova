"""The collector's API, and an agent sending findings to it. These tests need Flask."""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest

try:
    import flask  # noqa: F401

    HAS_FLASK = True
except Exception:  # not installed, or installed without its dependencies
    HAS_FLASK = False
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "wsgi_app.py")
AUTH = {"Authorization": "Bearer s3cret"}


def finding(**overrides):
    base = {
        "rule": "sql-injection", "cwe": "CWE-89", "kind": "exploit", "severity": "critical", "confidence": "high",
        "message": "Request input changed the structure of an SQL query", "sink": "sqlite3.Cursor.execute",
        "sink_value": "SELECT * FROM users WHERE name = '' OR '1'='1'",
        "source": {"origin": "query", "name": "name", "value": "' OR '1'='1"},
        "request": {"method": "GET", "path": "/user", "framework": "flask"},
        "location": {"file": "/srv/app/main.py", "relative": "main.py", "line": 20, "function": "user"},
        "stack": ["main.py:20 in user"], "service": "demo", "blocked": True,
    }
    base.update(overrides)
    return base


@unittest.skipUnless(HAS_FLASK, "the collector needs Flask")
class Collector(unittest.TestCase):
    def setUp(self):
        from iast_server.app import create_app

        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.client = create_app(os.path.join(self.tmp, "iast.db"), token="s3cret").test_client()

    def post(self, payload, headers=AUTH):
        return self.client.post("/api/findings", json=payload, headers=headers)

    def test_agents_need_the_token(self):
        self.assertEqual(self.post(finding(), headers={}).status_code, 401)
        self.assertEqual(self.post(finding(), headers={"Authorization": "Bearer nope"}).status_code, 401)
        self.assertEqual(self.post(finding()).get_json(), {"new": 1, "updated": 0, "rejected": 0})

    def test_moved_code_keeps_its_finding(self):
        def at(line, function="user"):
            return finding(location={"file": "/srv/app/main.py", "relative": "main.py", "line": line,
                                     "function": function})

        self.assertEqual(self.post(at(20)).get_json()["new"], 1)
        self.assertEqual(self.post(at(35)).get_json()["updated"], 1)  # lines were added above it
        [item] = self.client.get("/api/findings").get_json()
        self.assertEqual((item["line"], item["occurrences"]), (35, 2))
        self.assertEqual(self.post(at(35, "admin")).get_json()["new"], 1)  # another function: another finding

    def test_old_databases_are_migrated(self):
        from iast_server import store
        from iast_server.app import create_app

        # A database from before: fingerprints with the line, and no scheme column.
        path = os.path.join(self.tmp, "old.db")
        conn = sqlite3.connect(path)
        conn.executescript(store._SCHEMA.replace("    scheme INTEGER NOT NULL DEFAULT 2,\n", ""))
        columns = ("fingerprint, service, rule, kind, severity, sink, source_origin, source_name, file, line, "
                   "function, stack, status, occurrences, first_seen, last_seen, blocked")
        sql_injection = ("demo", "sql-injection", "exploit", "critical", "sqlite3.Cursor.execute", "query", "name",
                         "main.py")
        ssrf = ("demo", "ssrf", "vulnerable", "high", "urllib.request.urlopen", "query", "url", "views.py")
        conn.executemany(f"INSERT INTO findings ({columns}) VALUES ({', '.join('?' * 17)})", [
            # One finding, before and after its code moved; the old copy had been marked fixed.
            ("a", *sql_injection, 20, "user", "[]", "fixed", 2, "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", 1),
            ("b", *sql_injection, 31, "user", "[]", "open", 3, "2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z", 0),
            # A method, triaged as a false positive before its code moved.
            ("c", *ssrf, 10, "get", "[]", "false_positive", 1, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", 0),
            ("d", *ssrf, 12, "get", "[]", "open", 1, "2026-01-05T00:00:00Z", "2026-01-05T00:00:00Z", 0),
        ])
        conn.executemany("INSERT INTO events (finding_id, service, at, kind, severity) VALUES (?, 'demo', ?, ?, ?)",
                         [(1, time.time(), "exploit", "critical"), (2, time.time(), "exploit", "critical"),
                          (3, time.time(), "vulnerable", "high")])
        conn.commit()
        conn.close()

        client = create_app(path, token="s3cret").test_client()
        found = {f["rule"]: f for f in client.get("/api/findings?status=").get_json()}
        self.assertEqual(len(client.get("/api/findings?status=").get_json()), 2)
        merged = found["sql-injection"]
        self.assertEqual((merged["line"], merged["status"], merged["occurrences"], merged["blocked"]),
                         (31, "open", 5, True))
        self.assertEqual(merged["first_seen"], "2026-01-01T00:00:00Z")
        self.assertEqual(found["ssrf"]["status"], "false_positive")  # the decision carries over
        self.assertEqual(len(client.get("/api/events").get_json()), 3)  # no report is lost
        # Stored with the verdict's severity (an SSRF without an attack was high): now the rule's.
        self.assertEqual(found["ssrf"]["severity"], "critical")
        check = sqlite3.connect(path)
        self.addCleanup(check.close)
        self.assertEqual({row[0] for row in check.execute("SELECT severity FROM events")}, {"critical"})

        # The new agent sends the method's full name: the finding is still the same one.
        method = finding(rule="ssrf", kind="vulnerable", severity="high", sink="urllib.request.urlopen",
                         source={"origin": "query", "name": "url", "value": "http://example.invalid/"},
                         location={"file": "/srv/app/views.py", "relative": "views.py", "line": 14,
                                   "function": "PageView.get"})
        self.assertEqual(self.client_post(client, method)["updated"], 1)
        [ssrf_now] = [f for f in client.get("/api/findings?status=").get_json() if f["rule"] == "ssrf"]
        self.assertEqual((ssrf_now["function"], ssrf_now["status"], ssrf_now["line"]),
                         ("PageView.get", "false_positive", 14))
        other = dict(method, location=dict(method["location"], function="OtherView.get"))
        self.assertEqual(self.client_post(client, other)["new"], 1)

    def client_post(self, client, payload):
        return client.post("/api/findings", json=payload, headers=AUTH).get_json()

    def test_recent_events_for_the_live_feed(self):
        self.post([finding(), finding(service="other", rule="ssrf", kind="vulnerable", blocked=False)])
        latest, first = self.client.get("/api/events").get_json()
        self.assertEqual((latest["rule"], latest["service"], latest["blocked"]), ("ssrf", "other", False))
        self.assertEqual((first["rule"], first["path"], first["blocked"]), ("sql-injection", "/user", True))
        self.assertEqual(len(self.client.get("/api/events?limit=1").get_json()), 1)
        self.assertEqual(len(self.client.get("/api/events?service=demo").get_json()), 1)
        self.assertEqual(self.client.get(f"/api/events?after={latest['id']}").get_json(), [])

    def test_stream_sends_reports_as_they_arrive(self):
        self.post(finding())
        response = self.client.get("/api/stream", buffered=False)
        self.addCleanup(response.close)
        self.assertEqual(response.mimetype, "text/event-stream")
        chunks = (chunk.decode() for chunk in response.response)
        self.assertTrue(next(chunks).startswith("retry:"))
        self.post(finding(rule="ssrf"))  # only what comes after the page connects
        event = next(chunks)
        self.assertIn("event: reports", event)
        data = json.loads(event.split("data: ", 1)[1])
        self.assertEqual([r["rule"] for r in data], ["ssrf"])

        # A browser that reconnects says where it was, and gets what it missed.
        last_id = int(event.split("id: ", 1)[1].split("\n", 1)[0])
        self.post(finding(rule="ssti"))
        again = self.client.get("/api/stream", headers={"Last-Event-ID": str(last_id)}, buffered=False)
        self.addCleanup(again.close)
        chunks = (chunk.decode() for chunk in again.response)
        next(chunks)
        self.assertEqual([r["rule"] for r in json.loads(next(chunks).split("data: ", 1)[1])], ["ssti"])

    def test_repeats_are_counted_and_fixed_findings_open_again(self):
        self.post([finding(), finding()])
        [item] = self.client.get("/api/findings").get_json()
        self.assertEqual(item["occurrences"], 2)
        self.assertEqual(self.client.patch(f"/api/findings/{item['id']}", json={"status": "fixed"}).status_code, 200)
        self.assertEqual(self.client.get("/api/findings?status=open").get_json(), [])
        self.post(finding())
        [again] = self.client.get("/api/findings?status=open").get_json()
        self.assertEqual(again["occurrences"], 3)

    def test_filters_search_and_summary(self):
        # The rule sets the severity, whatever an agent sends: an SQL injection is critical with or
        # without an attack, and a path traversal is high.
        path_traversal = finding(rule="path-traversal", kind="vulnerable", severity="critical", blocked=False,
                                 sink="builtins.open", sink_value="/srv/files/report.pdf",
                                 source={"origin": "query", "name": "file", "value": "report.pdf"})
        self.post([finding(), finding(kind="vulnerable", severity="high", blocked=False, service="other"),
                   path_traversal])
        self.assertEqual(len(self.client.get("/api/findings?severity=critical").get_json()), 2)
        [high] = self.client.get("/api/findings?severity=high").get_json()
        self.assertEqual(high["rule"], "path-traversal")
        self.assertEqual(len(self.client.get("/api/findings?q=OR '1'").get_json()), 2)
        self.assertEqual(self.client.get("/api/findings?q=100%_").get_json(), [])
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual((summary["open"]["critical"], summary["open"]["high"], summary["blocked"]), (2, 1, 1))
        self.assertEqual([s["service"] for s in summary["services"]], ["demo", "other"])

    def test_a_finding_comes_with_its_attempts_and_its_other_verdict(self):
        # The same code, reported three times as an attack and once as plain vulnerable code.
        self.post([finding(), finding(blocked=False), finding()])
        self.post(finding(kind="vulnerable", blocked=False,
                          source={"origin": "query", "name": "name", "value": "alice"}))
        rows = {f["kind"]: f for f in self.client.get("/api/findings").get_json()}

        attack = self.client.get(f"/api/findings/{rows['exploit']['id']}").get_json()
        self.assertEqual([e["blocked"] for e in attack["events"]], [True, False, True])  # newest first
        self.assertTrue(all(e["at"].endswith("Z") for e in attack["events"]))
        self.assertEqual([(r["id"], r["kind"]) for r in attack["related"]], [(rows["vulnerable"]["id"], "vulnerable")])

        vulnerable = self.client.get(f"/api/findings/{rows['vulnerable']['id']}").get_json()
        self.assertEqual([(r["id"], r["kind"], r["occurrences"]) for r in vulnerable["related"]],
                         [(rows["exploit"]["id"], "exploit", 3)])
        self.assertEqual(len(vulnerable["events"]), 1)

    def test_backlog_counts_what_stays_open_each_day(self):
        from datetime import datetime, timezone
        from iast_server.store import Store

        store = Store(os.path.join(self.tmp, "backlog.db"))
        day = lambda d, h=10: datetime(2026, 3, d, h, tzinfo=timezone.utc)  # noqa: E731
        iso = lambda d: day(d).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
        store.ingest(finding())  # an SQL injection: critical, open since the 20th
        store.ingest(finding(rule="path-traversal", sink="builtins.open", kind="vulnerable", blocked=False))  # high
        store.ingest(finding(rule="open-redirect", sink="flask.redirect", kind="vulnerable", blocked=False))  # medium
        with sqlite3.connect(store.path) as conn:
            ids = {rule: fid for fid, rule in conn.execute("SELECT id, rule FROM findings")}
            conn.execute("UPDATE findings SET first_seen = ?, last_seen = ?, status = 'open' WHERE id = ?",
                         (iso(20), iso(20), ids["sql-injection"]))
            # Found on the 10th, fixed on the 25th.
            conn.execute("UPDATE findings SET first_seen = ?, status = 'fixed' WHERE id = ?", (iso(10), ids["path-traversal"]))
            # Found on the 15th, fixed on the 18th, reported again on the 28th (so open again).
            conn.execute("UPDATE findings SET first_seen = ?, last_seen = ?, status = 'open' WHERE id = ?",
                         (iso(15), iso(28), ids["open-redirect"]))
            conn.executemany("INSERT INTO notes (finding_id, kind, text, created_at) VALUES (?, 'status', ?, ?)", [
                (ids["path-traversal"], "Status changed to fixed: patched", iso(25)),
                (ids["open-redirect"], "Status changed to fixed", iso(18)),
            ])

        backlog = store.backlog(now=day(31, 12).timestamp(), window_key="30d")
        self.assertEqual((backlog["window"], backlog["step"], len(backlog["buckets"])), (30 * 86400, 86400, 30))

        def on(d):
            ts = day(d, 12).timestamp()
            bucket = next(b for b in backlog["buckets"] if b["start"] <= ts < b["start"] + backlog["step"])
            return bucket["critical"], bucket["high"], bucket["medium"]

        self.assertEqual(on(12), (0, 1, 0))
        self.assertEqual(on(16), (0, 1, 1))
        self.assertEqual(on(19), (0, 1, 0))  # the redirect was fixed on the 18th
        self.assertEqual(on(21), (1, 1, 0))  # nothing new found that day: the backlog stays
        self.assertEqual(on(26), (1, 0, 0))
        self.assertEqual(on(29), (1, 0, 1))  # reported again after the fix: open again
        self.assertEqual(on(31), (1, 0, 1))

    def test_summary_counts_attack_attempts(self):
        self.post([finding(), finding(blocked=False), finding(kind="vulnerable", blocked=False)])
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual((summary["attacks"], summary["blocked"]), (2, 1))
        self.assertEqual((summary["services"][0]["attacks"], summary["services"][0]["blocked"]), (2, 1))
        self.assertEqual(len(self.client.get("/api/backlog?service=demo").get_json()["buckets"]), 30)

    def test_a_vulnerability_lists_once_with_its_attacks(self):
        traversal = {"rule": "path-traversal", "cwe": "CWE-22", "severity": "high", "sink": "open"}
        self.post([finding(kind="vulnerable", blocked=False), finding(), finding(), finding(**traversal),
                   finding(service="other", kind="vulnerable", blocked=False)])
        rows = self.client.get("/api/findings?view=vulnerabilities&services=demo").get_json()
        self.assertEqual([(r["rule"], r["kind"], r["attacks"], r["attacks_blocked"]) for r in rows],
                         [("sql-injection", "vulnerable", 2, 2), ("path-traversal", "exploit", 1, 1)])
        attack = next(f for f in self.client.get("/api/findings?kind=exploit&rule=sql-injection").get_json())
        self.assertEqual(rows[0]["attack_id"], attack["id"])
        self.assertEqual(len(self.client.get("/api/findings?services=demo,other").get_json()), 4)

        summary = self.client.get("/api/summary").get_json()
        self.assertEqual(summary["open"], {"critical": 2, "high": 1, "medium": 0, "low": 0})  # demo 1 + 1, other 1
        self.assertEqual({s["service"]: s["open"] for s in summary["services"]}, {"demo": 2, "other": 1})
        self.assertEqual(summary["exploits"], 2)  # the attack vectors are still both there
        self.assertEqual(sum(e["open"] for e in self.client.get("/api/map?service=demo").get_json()["endpoints"]), 2)

        # An attack marked a false positive stops counting as the vulnerability's attacks.
        self.client.patch(f"/api/findings/{attack['id']}", json={"status": "false_positive"})
        rows = self.client.get("/api/findings?view=vulnerabilities&services=demo").get_json()
        self.assertEqual((rows[0]["attacks"], rows[0]["attacks_blocked"], rows[0]["attack_id"]), (0, 0, None))

    def test_an_attack_follows_its_vulnerability(self):
        self.post([finding(kind="vulnerable", blocked=False), finding()])
        rows = {f["kind"]: f for f in self.client.get("/api/findings?status=").get_json()}
        vuln, attack = rows["vulnerable"], rows["exploit"]
        # Triage is the vulnerability's: its attack takes the same status.
        self.client.patch(f"/api/findings/{vuln['id']}", json={"status": "fixed"})
        self.assertEqual(self.client.get(f"/api/findings/{attack['id']}").get_json()["status"], "fixed")
        # Attacked again, the code was not fixed: both reopen.
        self.post(finding())
        statuses = {f["kind"]: f["status"] for f in self.client.get("/api/findings?status=").get_json()}
        self.assertEqual(statuses, {"vulnerable": "open", "exploit": "open"})
        # A false positive on the code was no attack either: its attacks leave the history.
        self.client.post("/api/findings/bulk", json={"ids": [vuln["id"]], "status": "false_positive"})
        self.assertEqual(self.client.get(f"/api/findings/{attack['id']}").get_json()["status"], "false_positive")
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual((summary["attacks"], summary["exploits"]), (0, 0))

    def test_a_decision_on_the_code_holds_for_its_first_attack(self):
        self.post(finding(kind="vulnerable", blocked=False))
        vuln = self.client.get("/api/findings").get_json()[0]
        self.client.patch(f"/api/findings/{vuln['id']}", json={"status": "accepted"})
        self.post(finding())
        attack = self.client.get("/api/findings?status=&kind=exploit").get_json()[0]
        self.assertEqual(attack["status"], "accepted")
        # Accepted, the attack still happened: it counts, and so does its vector.
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual((summary["attacks"], summary["exploits"]), (1, 1))

    def test_a_whole_path_going_nowhere_sensitive_was_no_attack(self):
        from iast_server import store

        # As an agent from before reported them: a whole path from the request was always an attack.
        path = os.path.join(self.tmp, "paths.db")
        before = store.Store(path)
        for name, value in (("filename", "/Users/me/videos/GX010024.mp4"), ("file", "/etc/passwd")):
            before.ingest(finding(rule="path-traversal", cwe="CWE-22", severity="high", sink="builtins.open",
                                  sink_value=value, source={"origin": "query", "name": name, "value": value},
                                  blocked=False))
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA user_version = 6")
        conn.close()

        after = store.Store(path)
        rows = {r["source_name"]: r for r in after.list({})}
        self.assertEqual((rows["filename"]["kind"], rows["filename"]["message"]),
                         ("vulnerable", "Request input chose the whole file path"))
        self.assertEqual(rows["file"]["kind"], "exploit")  # /etc/passwd: an attack still
        self.assertEqual((after.summary()["attacks"], after.summary()["exploits"]), (1, 1))

    def test_an_endpoint_says_when_it_was_last_exercised(self):
        # Even with no request counted (agents before counting), its reports say a request ran it.
        self.post(finding())
        seen = self.client.get("/api/findings").get_json()[0]["last_seen"]
        endpoints = self.client.get("/api/map?service=demo").get_json()["endpoints"]
        self.assertEqual(next(e for e in endpoints if e["path"] == "/user")["last_exercised"], seen)

    def test_an_attack_blocked_only_sometimes_says_both(self):
        # Report mode first (the attack got through), then block mode: one vector, both outcomes.
        self.post([finding(kind="vulnerable", blocked=False), finding(blocked=False), finding(), finding()])
        vuln = self.client.get("/api/findings?view=vulnerabilities").get_json()[0]
        self.assertEqual((vuln["attacks"], vuln["attacks_blocked"]), (3, 2))
        attack = self.client.get(f"/api/findings/{vuln['attack_id']}").get_json()
        self.assertEqual((attack["occurrences"], attack["blocked_count"]), (3, 2))
        self.assertEqual(next(r for r in self.client.get(f"/api/findings/{vuln['id']}").get_json()["related"]
                              if r["kind"] == "exploit")["blocked_count"], 2)
        endpoint = next(e for e in self.client.get("/api/map?service=demo").get_json()["endpoints"] if e["path"] == "/user")
        self.assertEqual(sorted((f["kind"], f["blocked_count"]) for f in endpoint["findings"]),
                         [("exploit", 2), ("vulnerable", 0)])
        self.assertEqual(self.client.get("/api/summary").get_json()["services"][0]["allowed_exploits"], 1)

    def test_blocked_attempts_are_counted_in_older_databases(self):
        from iast_server import store

        path = os.path.join(self.tmp, "counts.db")
        before = store.Store(path)
        for blocked in (True, False, True):
            before.ingest(finding(blocked=blocked))
        # As version 7 left it: no count, and two attempts older than the events kept.
        conn = sqlite3.connect(path)
        conn.execute("UPDATE findings SET blocked_count = 0, occurrences = 5")
        conn.execute("PRAGMA user_version = 7")
        conn.commit()
        conn.close()

        after = store.Store(path).list({})[0]
        # 2 blocked events, and the 2 attempts without events take the latest state: blocked.
        self.assertEqual((after["occurrences"], after["blocked_count"]), (5, 4))

    def test_each_app_says_its_language(self):
        node = {"language": "node.js", "agent_version": "0.1.0", "runtime": "node v22.11.0",
                "request": {"method": "GET", "path": "/user", "framework": "express"}}
        self.post([finding(service="shop-node", **node), finding(service="shop-py")])
        rows = {f["service"]: f for f in self.client.get("/api/findings?status=").get_json()}
        self.assertEqual((rows["shop-node"]["language"], rows["shop-py"]["language"]), ("nodejs", "python"))
        self.client.post("/api/routes", json={"service": "shop-java", "framework": "spring-boot", "language": "java",
                                              "routes": [{"method": "GET", "path": "/users/{id}"}]}, headers=AUTH)
        apps = {s["service"]: s["language"] for s in self.client.get("/api/summary").get_json()["services"]}
        self.assertEqual(apps, {"shop-java": "java", "shop-node": "nodejs", "shop-py": "python"})
        self.assertEqual(self.client.get("/api/map?service=shop-java").get_json()["language"], "java")
        self.assertEqual(self.client.get("/api/map?service=shop-node").get_json()["language"], "nodejs")
        csv_text = self.client.get("/api/export?format=csv&service=shop-node").get_data(as_text=True)
        self.assertTrue(csv_text.startswith("id,service,language,"))
        self.assertIn(",shop-node,nodejs,", csv_text)
        sarif = self.client.get("/api/export?format=sarif&service=shop-node").get_json()
        self.assertEqual(sarif["runs"][0]["results"][0]["properties"]["language"], "nodejs")

    def test_an_agent_that_does_not_say_its_language_is_known_by_its_framework(self):
        self.post([finding(service="gin-app", request={"method": "GET", "path": "/user", "framework": "gin"}),
                   finding(service="mystery", request={"method": "GET", "path": "/user"})])
        languages = {f["service"]: f["language"] for f in self.client.get("/api/findings?status=").get_json()}
        self.assertEqual(languages, {"gin-app": "go", "mystery": None})

    def test_route_templates_of_every_framework_count_their_requests(self):
        routes = [{"method": "GET", "path": "/users/:id"}, {"method": "GET", "path": "/files/*filepath"},
                  {"method": "GET", "path": "/static/{path...}"}, {"method": "GET", "path": "/orders/:id(\\d+)/items"}]
        self.client.post("/api/routes", json={"service": "demo", "framework": "express", "routes": routes},
                         headers=AUTH)
        hits = [{"method": "GET", "path": p, "count": 1}
                for p in ("/users/42", "/files/a/b.txt", "/static/css/app.css", "/orders/7/items")]
        self.client.post("/api/hits", json={"service": "demo", "hits": hits}, headers=AUTH)
        counted = {e["path"]: e["hits"] for e in self.client.get("/api/map?service=demo").get_json()["endpoints"]}
        self.assertEqual(counted, {r["path"]: 1 for r in routes})

    def test_sinks_of_every_language_have_their_kind(self):
        from iast_server.store import _sink_category

        cases = {"pg.Client.query": "database", "mysql2.Connection.execute": "database",
                 "child_process.exec": "command", "undici.request": "network", "fs.readFile": "filesystem",
                 "java.sql.Statement.executeQuery": "database", "java.lang.ProcessBuilder.start": "command",
                 "java.io.ObjectInputStream.readObject": "code", "javax.xml.parsers.DocumentBuilder.parse": "xml",
                 "database/sql.DB.Query": "database", "os/exec.Command": "command", "net/http.Get": "network",
                 "html/template.Template.Parse": "template", "crypto/md5.Sum": "crypto"}
        self.assertEqual({sink: _sink_category(sink, None) for sink in cases}, cases)
        self.assertEqual(_sink_category("lodash.merge", "prototype-pollution"), "code")

    def test_databases_from_before_languages_are_python(self):
        from iast_server import store

        path = os.path.join(self.tmp, "languages.db")
        before = store.Store(path)
        before.ingest(finding())
        before.ingest_routes("demo", "flask", [{"method": "GET", "path": "/user"}])
        # As version 8 left it: no language anywhere.
        conn = sqlite3.connect(path)
        conn.execute("UPDATE findings SET language = NULL")
        conn.execute("UPDATE routes SET language = NULL")
        conn.execute("PRAGMA user_version = 8")
        conn.commit()
        conn.close()

        after = store.Store(path)
        self.assertEqual(after.list({})[0]["language"], "python")
        self.assertEqual(after.app_map("demo")["language"], "python")
        self.assertEqual(after.summary()["services"][0]["language"], "python")

    def test_false_positives_are_not_attacks(self):
        traversal = {"rule": "path-traversal", "cwe": "CWE-22", "severity": "high", "sink": "open", "blocked": False}
        self.post([finding(), finding(blocked=False), finding(**traversal), finding(**traversal)])
        ids = {f["rule"]: f["id"] for f in self.client.get("/api/findings?status=").get_json()}
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual((summary["attacks"], summary["blocked"]), (4, 1))

        self.client.patch(f"/api/findings/{ids['path-traversal']}", json={"status": "false_positive"})
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual((summary["attacks"], summary["blocked"]), (2, 1))
        self.assertEqual((summary["services"][0]["attacks"], summary["services"][0]["blocked"]), (2, 1))
        activity = self.client.get("/api/activity").get_json()
        self.assertEqual(sum(b["exploit"] for b in activity["buckets"]), 2)

        # Accepted or fixed, the attacks did happen and still count.
        self.client.patch(f"/api/findings/{ids['path-traversal']}", json={"status": "accepted"})
        self.assertEqual(self.client.get("/api/summary").get_json()["attacks"], 4)

    def test_bad_input_is_rejected(self):
        answer = self.post([{"rule": "x"}, "text", finding(severity="extreme")]).get_json()
        self.assertEqual(answer, {"new": 0, "updated": 0, "rejected": 3})
        self.assertEqual(self.client.post("/api/findings", data="not json", headers=AUTH).status_code, 400)
        self.post(finding())
        self.assertEqual(self.client.patch("/api/findings/1", json={"status": "gone"}).status_code, 400)

    def test_activity_and_breakdowns(self):
        self.post([finding(), finding(), finding(kind="vulnerable", severity="high", blocked=False)])
        activity = self.client.get("/api/activity").get_json()
        self.assertEqual((activity["window"], activity["step"], len(activity["buckets"])), (3600, 300, 12))
        totals = {k: sum(b[k] for b in activity["buckets"]) for k in ("exploit", "vulnerable", "blocked")}
        self.assertEqual(totals, {"exploit": 2, "vulnerable": 1, "blocked": 2})
        summary = self.client.get("/api/summary").get_json()
        self.assertEqual((summary["exploits"], summary["blocked"]), (1, 2))
        # The attack and the vulnerable-code report are on the same code: one vulnerability.
        self.assertEqual(summary["by_rule"], [{"rule": "sql-injection", "open": 1}])
        self.assertEqual(summary["top_paths"][0], {"method": "GET", "path": "/user", "open": 1, "exploits": 1})
        self.assertEqual(summary["services"][0]["worst"], "critical")
        self.assertEqual(self.client.get("/api/activity?service=nobody").get_json()["buckets"][0]["exploit"], 0)

    def test_host_check_and_security_headers(self):
        self.assertEqual(self.client.get("/api/summary", base_url="http://evil.example").status_code, 400)
        response = self.client.get("/api/summary")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")

    def test_serves_the_dashboard(self):
        response = self.client.get("/")
        self.addCleanup(response.close)
        self.assertIn(response.status_code, (200, 503))
        if response.status_code == 200:
            self.assertIn(b'<div id="app">', response.data)


@unittest.skipUnless(HAS_FLASK, "the collector needs Flask")
class AgentToCollector(unittest.TestCase):
    def test_findings_reach_the_collector(self):
        from werkzeug.serving import make_server
        from iast_server.app import create_app

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        app = create_app(os.path.join(tmp, "iast.db"), token="s3cret")
        server = make_server("127.0.0.1", 0, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)

        command = [sys.executable, "-m", "iast_agent", "--collector", f"http://127.0.0.1:{server.server_port}",
                   "--token", "s3cret", "--service", "fixture", "--output", os.path.join(tmp, "f.jsonl"), "--",
                   sys.executable, FIXTURE, "/user?name=alice", "/echo?msg=hi%3Bid"]
        env = dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1")
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)

        stored = app.extensions["iast_store"].list({})
        self.assertEqual(sorted((f["rule"], f["kind"]) for f in stored),
                         [("command-injection", "exploit"), ("sql-injection", "vulnerable")])
        self.assertEqual({f["service"] for f in stored}, {"fixture"})
        self.assertEqual({f["file"] for f in stored}, {"tests/fixtures/wsgi_app.py"}, stored)
        self.assertEqual({f["language"] for f in stored}, {"python"})  # the agent says it (docs/protocol.md)

        # What the agent wrote is what it sent: it must follow the published protocol.
        try:
            import jsonschema
        except ImportError:
            return
        with open(os.path.join(ROOT, "spec", "protocol", "finding.schema.json"), encoding="utf-8") as handle:
            schema = json.load(handle)
        with open(os.path.join(tmp, "f.jsonl"), encoding="utf-8") as handle:
            reports = [json.loads(line) for line in handle if line.strip()]
        self.assertTrue(reports)
        jsonschema.validate(reports, schema)


if __name__ == "__main__":
    unittest.main()
