'use strict';

/**
 * Kova's cross-language conformance vectors (`spec/vectors/*.json`), run through the Node.js agent.
 * Mirrors `tests/test_conformance.py` so Python, Node.js, Java, and Go agree on every vector.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const kova = require('../src');
const core = kova.sinks.core;
const responses = kova.responses;

const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');
const VECTORS_DIR = path.join(REPO_ROOT, 'spec', 'vectors');
const LANGUAGE = 'nodejs';
const RANK = { none: 0, vulnerable: 1, exploit: 2 };

function loadSuites() {
  const files = fs
    .readdirSync(VECTORS_DIR)
    .filter((f) => f.endsWith('.json') && f !== 'vectors.schema.json')
    .sort();
  return files.map((name) => ({
    name,
    suite: JSON.parse(fs.readFileSync(path.join(VECTORS_DIR, name), 'utf8')),
  }));
}

function applies(vector) {
  if (!Array.isArray(vector.languages)) return true;
  return vector.languages.includes(LANGUAGE);
}

const SINKS = {
  sql: (ctx, v) => [core.analyzeSql(ctx, v.statement, 'sql', v.dialect || 'sqlite')],
  shell: (ctx, v) => [core.analyzeShell(ctx, v.command, 'shell')],
  argv: (ctx, v) => [core.checkArgvOrSubshell(ctx, [...v.argv], 'exec')],
  path: (ctx, v) => [core.analyzePath(ctx, v.path, 'file')],
  fetch: (ctx, v) => {
    const found = [core.analyzeFetch(ctx, v.url, 'fetch')];
    const src = core.sourceForFetch(ctx, v.url);
    if (src && Array.isArray(v.redirects)) {
      ctx.notes._activeFetchSource = src;
      for (const hop of v.redirects) {
        found.push(core.checkRedirectTarget(ctx, hop, 'fetch (redirect)'));
      }
    }
    return found;
  },
  code: (ctx, v) => [core.analyzeCode(ctx, v.code, 'eval')],
  template: (ctx, v) => [core.analyzeTemplate(ctx, v.template, 'template')],
  regex: (ctx, v) => [core.analyzeRegex(ctx, v.pattern, 'regex')],
  mongo: (ctx, v) => [core.analyzeMongo(ctx, v.query, 'mongo')],
  'ldap-filter': (ctx, v) => [core.analyzeLdapFilter(ctx, v.filter, 'ldap (filter)')],
  'ldap-dn': (ctx, v) => [core.analyzeLdapDn(ctx, v.dn, 'ldap (dn)')],
  xml: (ctx, v) => [core.analyzeXml(ctx, v.document, 'xml')],
  deserialize: (ctx, v) => [core.analyzeDeserialize(ctx, v.data || '', v.format, 'deserialize')],
  hash: (ctx, v) => [core.analyzeHash(ctx, Buffer.from(v.data || '', 'utf8'), v.algorithm, 'hash')],
  redirect: (ctx, v) => [responses.analyzeRedirect(ctx, v.location, v.host, null, true)],
  html: (ctx, v) => [responses.analyzeReflection(ctx, v.body, null, true)],
  cookie: (ctx, v) =>
    responses
      .parseSetCookies([['Set-Cookie', v.set_cookie]])
      .map(([name, attrs]) => responses.analyzeCookie(ctx, name, attrs, Boolean(v.https), null)),
  cors: (ctx, v) => [
    responses.analyzeCors(ctx, v.allow_origin, Boolean(v.allow_credentials), v.host, null, true, v.origin),
  ],
  jwt: (ctx, v) => [responses.analyzeJwt(ctx, Number(v.status), null, true, v.token)],
};

function runVector(vector) {
  const rawInput = vector.input;
  const values =
    rawInput === undefined ? [] : Array.isArray(rawInput) ? rawInput : [rawInput];
  const reqSources = values.map((val, i) => new kova.context.Source('query', `p${i}`, val));
  const ctx = new kova.context.RequestContext('conformance', 'GET', '/conformance', () => reqSources);
  if (vector.escaped === 'filter') {
    ctx.notes[core.LDAP_FILTER_ESCAPED] = new Set(values);
  } else if (vector.escaped === 'dn') {
    ctx.notes[core.LDAP_DN_ESCAPED] = new Set(values);
  }

  const findings = kova.context.runWithContext(
    ctx,
    () => SINKS[vector.sink](ctx, vector).filter(Boolean),
    { notify: false }
  );
  if (findings.length === 0) return [null, 'none'];
  let worst = findings[0];
  for (const f of findings) {
    if (RANK[f.kind] > RANK[worst.kind]) worst = f;
  }
  return [worst.rule, worst.kind];
}

test('Node.js agent passes 100% of applicable shared conformance vectors', async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kova-node-conf-'));
  kova.reset();
  kova.setConfig({ output: path.join(dir, 'conf.jsonl'), service: 'conformance', mode: 'report', quiet: true });

  const suites = loadSuites();
  let ran = 0;

  try {
    for (const { name, suite } of suites) {
      for (const vector of suite.vectors) {
        if (!applies(vector)) continue;
        ran += 1;
        await t.test(`${name} :: ${vector.id}`, () => {
          const expected = [vector.expect !== 'none' ? suite.rule : null, vector.expect];
          const actual = runVector(vector);
          assert.deepEqual(actual, expected, vector.about || vector.id);
        });
      }
    }
    assert.ok(ran >= 90, `expected at least 90 conformance vectors to run, ran ${ran}`);
  } finally {
    kova.reset();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
