"""Kova's conformance vectors (spec/vectors), run through the Python agent.

Each vector says what reached a dangerous call, what the request sent, and what an agent must report:
an exploit, a vulnerability, or nothing. Every agent runs the same files (docs/conformance.md); this
is the Python agent's runner. It feeds each vector to the analysis the agent's sinks run, so the
Python agent must pass every vector that applies to it.
"""

import base64
import glob
import json
import os
import shutil
import tempfile
import unittest

from iast_agent import agent, config
from iast_agent import sinks
from iast_agent.context import RequestContext, Source, begin, end
from iast_agent.rules import RULES
from iast_agent.sinks import commands, deserialize, hashes, network, responses

try:
    import jsonschema
except ImportError:  # the schema check runs where jsonschema is installed
    jsonschema = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "spec", "vectors")
SCHEMA = os.path.join(VECTORS, "vectors.schema.json")
LANGUAGE = "python"
RANK = {"none": 0, "vulnerable": 1, "exploit": 2}


def suites():
    """(file name, contents) of every vector file."""
    found = []
    for path in sorted(glob.glob(os.path.join(VECTORS, "*.json"))):
        if path != SCHEMA:
            with open(path, encoding="utf-8") as fh:
                found.append((os.path.basename(path), json.load(fh)))
    return found


def applies(vector) -> bool:
    return LANGUAGE in vector.get("languages", [LANGUAGE])


# What each sink of the vectors is in this agent: the analysis its hooks run.
def _sql(ctx, v):
    return [sinks.analyze_sql(ctx, v["statement"], "sql", v.get("dialect", "sqlite"))]


def _shell(ctx, v):
    return [sinks.analyze_shell(ctx, v["command"], "shell")]


def _argv(ctx, v):
    return [commands._check_argv_or_subshell(ctx, list(v["argv"]), "exec")]


def _path(ctx, v):
    return [sinks.analyze_path(ctx, v["path"], "file")]


def _fetch(ctx, v):
    found = [sinks.analyze_fetch(ctx, v["url"], "fetch")]
    source = network._source_for_fetch(ctx, v["url"])
    if source is not None:  # the hops of a fetch the request chose are checked too
        ctx.notes["_active_fetch_source"] = source
        found += [network._check_redirect_target(ctx, hop, "fetch (redirect)") for hop in v.get("redirects", ())]
    return found


def _code(ctx, v):
    return [sinks.analyze_code(ctx, v["code"], "eval")]


def _template(ctx, v):
    return [sinks.analyze_template(ctx, v["template"], "template")]


def _regex(ctx, v):
    return [sinks.analyze_regex(ctx, v["pattern"], "regex")]


def _mongo(ctx, v):
    return [sinks.analyze_mongo(ctx, v["query"], "mongo")]


def _ldap_filter(ctx, v):
    return [sinks.analyze_ldap_filter(ctx, v["filter"], "ldap (filter)")]


def _ldap_dn(ctx, v):
    return [sinks.analyze_ldap_dn(ctx, v["dn"], "ldap (dn)")]


def _xml(ctx, v):
    return [sinks.analyze_xml(ctx, v["document"], "xml")]


def _deserialize(ctx, v):
    if v["format"] == "pickle":
        return [sinks.analyze_pickle(ctx, base64.b64decode(v["data_base64"]), "pickle.loads")]
    return [deserialize._analyze_yaml(ctx, v["data"], "yaml.unsafe_load")]


def _hash(ctx, v):
    label = hashes._WEAK.get(v["algorithm"].lower().replace("-", "").replace("_", ""))
    return [sinks.analyze_hash(ctx, v["data"].encode("utf-8"), label, "hash")] if label else []


def _redirect(ctx, v):
    return [responses._redirect(ctx, v["location"], v["host"], None, True)]


def _html(ctx, v):
    return [responses._reflection(ctx, v["body"], None, True)]


def _cookie(ctx, v):
    return [responses._cookie(ctx, name, attributes, v.get("https", False), None)
            for name, attributes in responses._set_cookies([("Set-Cookie", v["set_cookie"])])]


def _cors(ctx, v):
    return [responses._cors(ctx, v["allow_origin"], bool(v["allow_credentials"]), v["host"], None, True,
                            req_origin=v["origin"])]


def _jwt(ctx, v):
    return [responses._jwt(ctx, int(v["status"]), None, True, explicit_token=v["token"])]


SINKS = {
    "sql": _sql, "shell": _shell, "argv": _argv, "path": _path, "fetch": _fetch, "code": _code,
    "template": _template, "regex": _regex, "mongo": _mongo, "ldap-filter": _ldap_filter,
    "ldap-dn": _ldap_dn, "xml": _xml, "deserialize": _deserialize, "hash": _hash,
    "redirect": _redirect, "html": _html, "cookie": _cookie, "cors": _cors, "jwt": _jwt,
}


def outcome(vector):
    """(rule, kind) of the worst finding the agent reports for the vector, or (None, "none")."""
    values = vector.get("input", [])
    values = [values] if isinstance(values, str) else list(values)
    request = [Source("query", f"p{i}", value) for i, value in enumerate(values)]
    ctx = RequestContext("conformance", "GET", "/conformance", lambda: request)
    escaped = {"filter": sinks.LDAP_FILTER_ESCAPED, "dn": sinks.LDAP_DN_ESCAPED}.get(vector.get("escaped"))
    if escaped:  # the app ran the values through the LDAP library's escaping first
        ctx.notes[escaped] = set(values)
    token = begin(ctx)
    try:
        findings = [f for f in SINKS[vector["sink"]](ctx, vector) if f is not None]
    finally:
        end(token, notify=False)
    if not findings:
        return None, "none"
    worst = max(findings, key=lambda f: RANK[f["kind"]])
    return worst["rule"], worst["kind"]


class ConformanceVectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.saved = agent._config
        agent._config = config.Config(output=os.path.join(cls.tmp, "findings.jsonl"), quiet=True)
        cls.suites = suites()

    @classmethod
    def tearDownClass(cls):
        agent._config = cls.saved
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_python_agent_passes_every_vector(self):
        ran = 0
        for name, suite in self.suites:
            for vector in suite["vectors"]:
                if not applies(vector):
                    continue
                ran += 1
                with self.subTest(file=name, vector=vector["id"]):
                    expected = (suite["rule"] if vector["expect"] != "none" else None, vector["expect"])
                    self.assertEqual(outcome(vector), expected, vector.get("about", ""))
        self.assertGreater(ran, 0)

    def test_every_rule_has_attacks_and_harmless_input(self):
        rules = {}
        for name, suite in self.suites:
            self.assertEqual(name, f"{suite['rule']}.json")
            rules[suite["rule"]] = {v["expect"] for v in suite["vectors"]}
        # Every rule of this agent has its file; rules of other agents' own may have theirs too.
        self.assertLessEqual(set(RULES), set(rules), "a vector file for every rule")
        for rule, kinds in rules.items():
            self.assertIn("none", kinds, f"{rule}: no harmless input")
            self.assertTrue(kinds & {"exploit", "vulnerable"}, f"{rule}: no finding")

    def test_vector_ids_are_unique(self):
        ids = [v["id"] for _, suite in self.suites for v in suite["vectors"]]
        self.assertEqual(sorted(set(ids)), sorted(ids))

    @unittest.skipIf(jsonschema is None, "needs jsonschema")
    def test_files_follow_the_schema(self):
        with open(SCHEMA, encoding="utf-8") as fh:
            schema = json.load(fh)
        for name, suite in self.suites:
            with self.subTest(file=name):
                jsonschema.validate(suite, schema)


if __name__ == "__main__":
    unittest.main()
