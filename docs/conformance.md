# 🧪 Conformance test vectors

Every Kova agent — Python, Node.js, Java, Go — shares the same detection contract. When the same
request value reaches the same dangerous call, every agent should agree on whether it is an
`exploit` (an attack), `vulnerable` (tainted sink, harmless value), or `none` (safe / no finding).

The canonical test vectors live in [`spec/vectors/`](../spec/vectors), validated by
[`vectors.schema.json`](../spec/vectors/vectors.schema.json).

## 📁 Layout

There is one JSON file per rule, named `<rule>.json`:

| File | Rule | CWE | Sink(s) |
|---|---|---|---|
| [`sql-injection.json`](../spec/vectors/sql-injection.json) | `sql-injection` | CWE-89 | `sql` (`sqlite`, `postgres`, `mysql`) |
| [`nosql-injection.json`](../spec/vectors/nosql-injection.json) | `nosql-injection` | CWE-943 | `mongo` |
| [`ldap-injection.json`](../spec/vectors/ldap-injection.json) | `ldap-injection` | CWE-90 | `ldap-filter`, `ldap-dn` |
| [`command-injection.json`](../spec/vectors/command-injection.json) | `command-injection` | CWE-78 | `shell`, `argv` |
| [`argument-injection.json`](../spec/vectors/argument-injection.json) | `argument-injection` | CWE-88 | `argv` |
| [`path-traversal.json`](../spec/vectors/path-traversal.json) | `path-traversal` | CWE-22 | `path` |
| [`ssrf.json`](../spec/vectors/ssrf.json) | `ssrf` | CWE-918 | `fetch` (including `redirects`) |
| [`code-injection.json`](../spec/vectors/code-injection.json) | `code-injection` | CWE-94 | `code` |
| [`ssti.json`](../spec/vectors/ssti.json) | `ssti` | CWE-1336 | `template` |
| [`insecure-deserialization.json`](../spec/vectors/insecure-deserialization.json) | `insecure-deserialization` | CWE-502 | `deserialize` |
| [`xxe.json`](../spec/vectors/xxe.json) | `xxe` | CWE-611 | `xml` |
| [`regex-injection.json`](../spec/vectors/regex-injection.json) | `regex-injection` | CWE-1333 | `regex` |
| [`reflected-xss.json`](../spec/vectors/reflected-xss.json) | `reflected-xss` | CWE-79 | `html` |
| [`open-redirect.json`](../spec/vectors/open-redirect.json) | `open-redirect` | CWE-601 | `redirect` |
| [`weak-hash.json`](../spec/vectors/weak-hash.json) | `weak-hash` | CWE-328 | `hash` |
| [`insecure-cookie.json`](../spec/vectors/insecure-cookie.json) | `insecure-cookie` | CWE-1004 | `cookie` |

## 📐 Vector format

Each file declares `rule`, `cwe`, `about`, and an array of `vectors`:

```json
{
  "$schema": "./vectors.schema.json",
  "rule": "sql-injection",
  "cwe": "CWE-89",
  "about": "SQL statement analysis across sqlite, postgres, and mysql dialects.",
  "vectors": [
    {
      "id": "sql-tautology",
      "about": "Classic single-quote breakout with OR tautology",
      "sink": "sql",
      "input": "' OR '1'='1",
      "statement": "SELECT * FROM users WHERE name = '' OR '1'='1'",
      "expect": "exploit"
    }
  ]
}
```

Key fields on every vector:

- `id`: globally unique slug across all vector files.
- `sink`: one of the 17 sink shapes defined in [`vectors.schema.json`](../spec/vectors/vectors.schema.json).
- `input`: a single request value or an array of request values present in the request context (omitted for `cookie`, which inspects response headers regardless of input).
- `expect`: the worst finding kind the agent must emit for this call:
  - `exploit` — input altered syntax, command, destination, or dangerous structure (blocked in `block` mode).
  - `vulnerable` — input reached the sink unsafely without breaking out of its slot (IAST finding, not blocked).
  - `none` — safe call (parameterized, properly escaped, safe host, strong hash, secure cookie, etc.).
- `languages` (optional): restrict a vector to specific agent languages (e.g. `["python"]` for `pickle` or Python `eval` expressions). When omitted, every agent runs the vector.

## 🏃 Running the suite

### Python agent

The Python runner lives in [`tests/test_conformance.py`](../tests/test_conformance.py) and is part of the standard `unittest` suite:

```sh
python -m unittest tests.test_conformance -v
```

To also validate every vector file against `vectors.schema.json`, install `jsonschema`:

```sh
pip install jsonschema
python -m unittest tests.test_conformance -v
```

### Adding a new agent runner

When implementing a Kova agent in another language:

1. Load every `spec/vectors/*.json` file except `vectors.schema.json`.
2. Filter vectors by `languages`: run a vector if `languages` is omitted or includes your agent's canonical language (`nodejs`, `java`, `go`, …).
3. Construct a request context populated with the vector's `input` value(s), dispatch `sink` to the exact analyzer your runtime hook invokes, and take the highest-severity outcome (`exploit` > `vulnerable` > `none`).
4. Assert `(reported_rule, reported_kind)` matches `(suite.rule, vector.expect)` (or `(null, "none")` when `expect == "none"`).
5. Run the conformance test in CI so every language agent stays locked to the same detection behavior.

## ➕ Adding vectors

Whenever a false positive or false negative is fixed in any agent:

1. Add a regression vector (with a clear `about` and unique `id`) to the matching file in `spec/vectors/`.
2. Validate against `vectors.schema.json` and run every agent's conformance suite.
3. Keep every rule covered by both positive cases (`exploit` / `vulnerable`) and harmless / safe cases (`none`).
