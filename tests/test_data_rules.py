"""NoSQL, LDAP and XXE: the detection on its own, then a Flask app run through the launcher."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from urllib.parse import urlencode

from iast_agent import sarif
from iast_agent.detection import ldap, nosql, sql, xmldoc


def has(*modules):
    try:
        for module in modules:
            __import__(module)
        return True
    except Exception:
        return False


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURE = os.path.join(ROOT, "tests", "fixtures", "data_app.py")


class Detection(unittest.TestCase):
    def test_ldap_filters(self):
        login = "(&(uid=alice)(userPassword=wonderland))"
        self.assertEqual(ldap.classify_filter(login, "alice"), ldap.VALUE)
        self.assertEqual(ldap.classify_filter(login, "uid"), ldap.ATTRIBUTE)
        self.assertIsNone(ldap.classify_filter(login, "ali"))  # part of a longer value: a coincidence
        self.assertEqual(ldap.classify_filter("(&(uid=*)(userPassword=*))", "*"), ldap.WILDCARD)
        bypass = "(&(uid=alice)(|(userPassword=*)(userPassword=x)))"
        self.assertEqual(ldap.classify_filter(bypass, "alice)(|(userPassword=*"), ldap.STRUCTURE)
        self.assertTrue(ldap.is_broken_filter("(uid=a))"))
        self.assertFalse(ldap.is_broken_filter(login))

    def test_ldap_dns(self):
        self.assertEqual(ldap.classify_dn("uid=alice,ou=people,dc=example", "alice"), ldap.VALUE)
        self.assertEqual(ldap.classify_dn("uid=alice,ou=admins,ou=people", "alice,ou=admins"), ldap.STRUCTURE)
        self.assertEqual(ldap.classify_dn("uid=a\\,b,ou=people", "a\\,b"), ldap.VALUE)  # an escaped comma

    def test_mongo_documents(self):
        self.assertEqual(nosql.parse_operators('{"$ne": null}'), {"$ne": None})
        self.assertIsNone(nosql.parse_operators('{"name": "bob"}'))
        self.assertEqual(nosql.canonical({"b": 1, "a": {"$gt": ""}}), nosql.canonical({"a": {"$gt": ""}, "b": 1}))
        self.assertEqual(sorted(nosql.operator_keys({"$or": [{"a": {"$ne": 1}}]})), ["$ne", "$or"])
        self.assertEqual(list(nosql.javascript({"$where": "this.a == 1"})), ["this.a == 1"])

    def test_javascript(self):
        self.assertEqual(sql.classify("this.name == 'bob'", "bob", dialect=sql.JAVASCRIPT), sql.LITERAL)
        self.assertEqual(sql.classify("this.name == 'x' || '1'=='1'", "x' || '1'=='1", dialect=sql.JAVASCRIPT),
                         sql.STRUCTURE)

    def test_external_entities(self):
        self.assertTrue(xmldoc.external_entities('<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>'))
        self.assertTrue(xmldoc.external_entities('<!DOCTYPE r SYSTEM "http://example.invalid/r.dtd"><r/>'))
        self.assertTrue(xmldoc.external_entities('<!DOCTYPE r [<!ENTITY % p SYSTEM "http://x/p.dtd"> %p;]><r/>'))
        self.assertFalse(xmldoc.external_entities('<!DOCTYPE r [<!ENTITY x "internal">]><r>&x;</r>'))


def get(path, **params):
    return {"method": "GET", "path": f"{path}?{urlencode(params)}"}


def post(path, **extra):
    return {"method": "POST", "path": path, **extra}


def xml(body):
    return {"data": body, "content_type": "application/xml"}


@unittest.skipUnless(has("flask", "pymongo", "ldap3", "lxml"), "needs Flask, pymongo, ldap3 and lxml")
class DataRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.addClassCleanup(shutil.rmtree, cls.tmp, ignore_errors=True)
        secret = os.path.join(cls.tmp, "secret.txt")
        with open(secret, "w") as handle:
            handle.write("TOPSECRET")

        def xxe(entity):  # a document that reads the secret file; each case has its own text
            return f'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY {entity} SYSTEM "file://{secret}">]><r>&{entity};</r>'

        # (request, (rule, kind) it must produce, or None when the code is safe)
        cls.cases = [
            (post("/mongo/login", json={"user": "admin", "password": {"$ne": None}}), ("nosql-injection", "exploit")),
            (post("/mongo/login", json={"user": "carol", "password": "plain-secret"}), None),  # values are data
            (get("/mongo/where", name="bobby"), ("nosql-injection", "vulnerable")),
            (get("/mongo/where", name="x' || '1'=='1"), ("nosql-injection", "exploit")),
            (get("/mongo/field", field="$where", value="sleep(100)"), ("nosql-injection", "exploit")),
            (get("/mongo/field", field="nickname", value="dave"), None),
            (get("/mongo/filter", q='{"user": {"$gt": ""}}'), ("nosql-injection", "exploit")),
            (post("/mongo/async", json={"user": {"$regex": ".*"}}), ("nosql-injection", "exploit")),
            (get("/ldap/login", user="alice", pw="wonderland"), ("ldap-injection", "vulnerable")),
            (get("/ldap/login", user="alice)(|(userPassword=*", pw="x)"), ("ldap-injection", "exploit")),
            (get("/ldap/login", user="*", pw="*"), ("ldap-injection", "exploit")),  # the wildcard bypass
            (get("/ldap/escaped", user="fr*nk"), None),
            (get("/ldap/escaped", user="erin"), None),
            (get("/ldap/dn", user="grace"), ("ldap-injection", "vulnerable")),
            (get("/ldap/dn", user="alice,ou=admins"), ("ldap-injection", "exploit")),
            (post("/xml/unsafe", **xml("<r>hello</r>")), ("xxe", "vulnerable")),
            (post("/xml/unsafe", **xml(xxe("a"))), ("xxe", "exploit")),
            (post("/xml/safe", **xml(xxe("b"))), None),  # lxml 5 and later do not resolve them
            (post("/xml/form", form={"doc": xxe("c")}), ("xxe", "exploit")),
            (post("/xml/sax", **xml(xxe("d"))), ("xxe", "exploit")),
        ]

    def run_app(self, mode):
        output = os.path.join(self.tmp, f"{mode}.jsonl")
        command = [sys.executable, "-m", "iast_agent", "--mode", mode, "--output", output, "--",
                   sys.executable, FIXTURE, *(json.dumps(request) for request, _ in self.cases)]
        env = dict(os.environ, PYTHONPATH=ROOT, IAST_QUIET="1")
        done = subprocess.run(command, env=env, capture_output=True, text=True, timeout=240)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        statuses = {int(i): status for status, i in
                    (line.split("\t", 1) for line in done.stdout.splitlines() if "\t" in line)}
        self.assertEqual(len(statuses), len(self.cases), done.stdout + done.stderr)
        return statuses, sarif.load(output)

    def test_report_mode(self):
        statuses, findings = self.run_app("report")
        for request, expected in self.cases:
            path = request["path"].split("?", 1)[0]
            if expected is None:
                values = {str(v) for v in _values(request)}
                self.assertFalse([f for f in findings if f["source"]["value"] in values], request)
            else:
                found = {(f["rule"], f["kind"]) for f in findings if f["request"]["path"] == path}
                self.assertIn(expected, found, request)
        self.assertNotIn("403", statuses.values(), statuses)
        bodies = {f["source"]["origin"] for f in findings if f["rule"] == "xxe" and f["sink"].startswith("lxml")}
        self.assertIn("body", bodies)  # the raw XML body, read by the app, is a request value too

    def test_block_mode(self):
        statuses, _ = self.run_app("block")
        for i, (request, expected) in enumerate(self.cases):
            if expected and expected[1] == "exploit":
                self.assertEqual(statuses[i], "403", request)
            else:
                self.assertNotEqual(statuses[i], "403", request)


def _values(request):
    """The values a test request sends, as the agent sees them."""
    out = []
    if "?" in request["path"]:
        from urllib.parse import parse_qsl

        out += [v for _, v in parse_qsl(request["path"].split("?", 1)[1])]
    for name in ("json", "form"):
        if isinstance(request.get(name), dict):
            out += [v for v in request[name].values() if isinstance(v, str)]
    if isinstance(request.get("data"), str):
        out.append(request["data"])
    return out


if __name__ == "__main__":
    unittest.main()
