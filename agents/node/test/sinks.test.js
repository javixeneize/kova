'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const cp = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const kova = require('../src');
kova.install({ quiet: true });

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kova-sinks-test-'));
}

function withReq(sourcesList, fn) {
  const ctx = new kova.context.RequestContext('express', 'GET', '/test', () => sourcesList);
  return kova.context.runWithContext(ctx, () => fn(ctx), { notify: false });
}

test('child_process hooks detect & block shell injection, subshell sh -c, and argument injection', () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'cp.jsonl');
  kova.reset();
  kova.setConfig({ output: out, service: 'cp-app', mode: 'block', quiet: true });

  // Shell injection via execSync is blocked BEFORE execution
  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'host', '127.0.0.1; id')], () => {
        cp.execSync('echo 127.0.0.1; id');
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'command-injection'
  );

  // Subshell spawnSync("sh", ["-c", ...]) is caught and blocked
  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'msg', 'hi; whoami')], () => {
        cp.spawnSync('sh', ['-c', 'echo hi; whoami']);
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'command-injection'
  );

  // Argument injection via spawnSync with --option is blocked, while after `--` is safe!
  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'arg', '--checkpoint-action=exec=id')], () => {
        cp.spawnSync('echo', ['--checkpoint-action=exec=id']);
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'argument-injection'
  );

  const safe = withReq([new kova.context.Source('query', 'arg', '-rf')], () =>
    cp.spawnSync(process.execPath, ['-e', 'process.exit(0)', '--', '-rf'])
  );
  assert.equal(safe.status, 0);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('fs & fs.promises hooks detect and block path traversal', async () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'fs.jsonl');
  kova.reset();
  kova.setConfig({ output: out, service: 'fs-app', mode: 'block', quiet: true });

  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'file', '../../etc/passwd')], () => {
        fs.readFileSync('/srv/uploads/../../etc/passwd', 'utf8');
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'path-traversal'
  );

  await assert.rejects(
    async () =>
      withReq([new kova.context.Source('query', 'file', '../../etc/shadow')], async () => {
        await fsp.readFile('/srv/uploads/../../etc/shadow', 'utf8');
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'path-traversal'
  );

  fs.rmSync(dir, { recursive: true, force: true });
});

test('SSRF hooks block internal http.request and global fetch redirects to metadata IPs', async () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'ssrf.jsonl');
  kova.reset();
  kova.setConfig({ output: out, service: 'ssrf-app', mode: 'block', quiet: true });

  // Direct http.request to metadata IP is blocked before socket connects
  assert.throws(
    () =>
      withReq(
        [new kova.context.Source('query', 'url', 'http://169.254.169.254/latest/meta-data/')],
        () => {
          http.request('http://169.254.169.254/latest/meta-data/');
        }
      ),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'ssrf'
  );

  // Direct global fetch to IPv6 NAT64 metadata IP is blocked
  await assert.rejects(
    async () =>
      withReq(
        [new kova.context.Source('query', 'url', 'http://[64:ff9b::169.254.169.254]/latest/')],
        () => fetch('http://[64:ff9b::169.254.169.254]/latest/')
      ),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'ssrf'
  );

  // Live redirect-hop SSRF: local server redirecting to 169.254.169.254
  // First in report mode so the initial 127.0.0.1 request isn't blocked, wait — use a host alias or verify checkRedirectTarget directly + live redirect!
  const redirector = http.createServer((req, res) => {
    res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
    res.end();
  });
  await new Promise((r) => redirector.listen(0, '127.0.0.1', r));
  const port = redirector.address().port;
  try {
    // In report mode, fetch follows the redirect hop and emits SSRF on the redirect hop!
    kova.setConfig({ output: out, service: 'ssrf-app', mode: 'report', quiet: true });
    await withReq(
      [new kova.context.Source('query', 'url', `http://127.0.0.1:${port}/hop`)],
      async () => {
        try {
          await fetch(`http://127.0.0.1:${port}/hop`, { signal: AbortSignal.timeout(500) });
        } catch (_) {
          // 169.254.169.254 is unreachable in test env; finding was already recorded before connecting
        }
      }
    );
    const findings = kova.sarif.load(out);
    assert.ok(findings.some((f) => f.rule === 'ssrf' && f.sink === 'fetch (redirect)'));
  } finally {
    await new Promise((r) => redirector.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('vm.runInNewContext and crypto.createHash detect code injection and weak hashing', () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'vm-crypto.jsonl');
  kova.reset();
  kova.setConfig({ output: out, service: 'vm-app', mode: 'block', quiet: true });

  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'expr', "1 + process.exit(1)")], () => {
        vm.runInNewContext('const x = 1 + process.exit(1);');
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'code-injection'
  );

  // Weak hash (md5) records vulnerable finding (and redacts the secret password!)
  withReq([new kova.context.Source('form', 'password', 'superSecret123')], () => {
    crypto.createHash('md5').update('superSecret123').digest('hex');
  });
  // Strong hash (sha256) produces no finding
  withReq([new kova.context.Source('form', 'password', 'superSecret123')], () => {
    crypto.createHash('sha256').update('superSecret123').digest('hex');
  });

  const findings = kova.sarif.load(out);
  const weakHash = findings.find((f) => f.rule === 'weak-hash');
  assert.ok(weakHash);
  assert.equal(weakHash.source.value, '<redacted>');
  assert.equal(findings.filter((f) => f.rule === 'weak-hash').length, 1);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('driver wrappers catch SQL, MongoDB, LDAP, EJS SSTI, YAML deser, XXE, and Prototype Pollution', () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'drivers.jsonl');
  kova.reset();
  kova.setConfig({ output: out, service: 'drivers-app', mode: 'block', quiet: true });

  // 1. pg.Client.query (PostgreSQL)
  class FakePgClient {
    query(sql) {
      return sql;
    }
  }
  const pgMod = kova.sinks.sql.patchPg({ Client: FakePgClient });
  const pgClient = new pgMod.Client();
  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'u', "' OR '1'='1")], () => {
        pgClient.query("SELECT * FROM users WHERE name = '' OR '1'='1'");
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'sql-injection'
  );
  // Parameterized $1 query is safe!
  assert.equal(
    withReq([new kova.context.Source('query', 'u', "' OR '1'='1")], () =>
      pgClient.query('SELECT * FROM users WHERE name = $1', ["' OR '1'='1"])
    ),
    'SELECT * FROM users WHERE name = $1'
  );

  // 2. mongodb.Collection.find
  class FakeMongoCollection {
    find(filter) {
      return filter;
    }
  }
  const mongoMod = kova.sinks.nosql.patchMongoDb({ Collection: FakeMongoCollection });
  const coll = new mongoMod.Collection();
  assert.throws(
    () =>
      withReq([new kova.context.Source('json', 'password', '{"$ne": null}')], () => {
        coll.find({ user: 'admin', password: { $ne: null } });
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'nosql-injection'
  );

  // 3. ldapjs.Client.search
  class FakeLdapClient {
    search(base, opts) {
      return [base, opts];
    }
  }
  const ldapMod = kova.sinks.ldap.patchLdapjs({ Client: FakeLdapClient });
  const ldapClient = new ldapMod.Client();
  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'u', '*)(uid=*))(|(uid=*')], () => {
        ldapClient.search('dc=example,dc=com', { filter: '(uid=*)(uid=*))(|(uid=*)' });
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'ldap-injection'
  );

  // 4. EJS SSTI
  const ejsMod = kova.sinks.code.patchEjs({ render: (tpl) => tpl });
  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'name', '<%= process.env.SECRET %>')], () => {
        ejsMod.render('Hello <%= process.env.SECRET %>');
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'ssti'
  );

  // 5. js-yaml unsafe deserialization
  const yamlMod = kova.sinks.deserialize.patchJsYaml({ load: (s) => s });
  assert.throws(
    () =>
      withReq(
        [new kova.context.Source('body', 'yaml', 'fn: !!js/function "function(){ return 1; }"')],
        () => {
          yamlMod.load('fn: !!js/function "function(){ return 1; }"');
        }
      ),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'insecure-deserialization'
  );

  // 6. fast-xml-parser XXE with processEntities: true
  class FakeXMLParser {
    parse(xml) {
      return xml;
    }
  }
  const fxpMod = kova.sinks.deserialize.patchFastXmlParser({ XMLParser: FakeXMLParser });
  const xxeDoc =
    '<!DOCTYPE r [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>';
  const unsafeXmlParser = new fxpMod.XMLParser({ processEntities: true });
  assert.throws(
    () =>
      withReq([new kova.context.Source('xml', 'body', xxeDoc)], () => {
        unsafeXmlParser.parse(xxeDoc);
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'xxe'
  );
  const safeXmlParser = new fxpMod.XMLParser({ processEntities: false });
  assert.equal(
    withReq([new kova.context.Source('xml', 'body', xxeDoc)], () => safeXmlParser.parse(xxeDoc)),
    xxeDoc
  );

  // 7. Prototype Pollution via lodash.merge & lodash.set
  const lodashMod = kova.sinks.cryptoRegex.patchLodash({
    merge: (t, s) => Object.assign(t, s),
    set: (o, p, v) => ({ o, p, v }),
  });
  const evilPayload = JSON.parse('{"__proto__":{"isAdmin":true}}');
  const protoSources = kova.sources.fromJsonObject(evilPayload);
  assert.throws(
    () =>
      withReq(protoSources, () => {
        lodashMod.merge({}, evilPayload);
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'prototype-pollution'
  );
  assert.throws(
    () =>
      withReq([new kova.context.Source('query', 'key', 'constructor.prototype.polluted')], () => {
        lodashMod.set({}, 'constructor.prototype.polluted', true);
      }),
    (err) => err instanceof kova.KovaBlocked && err.finding.rule === 'prototype-pollution'
  );
  // Ensure Object.prototype was NOT polluted!
  assert.equal(({}).isAdmin, undefined);
  assert.equal(({}).polluted, undefined);

  fs.rmSync(dir, { recursive: true, force: true });
});
