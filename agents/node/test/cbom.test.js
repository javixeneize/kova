'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');

const kova = require('../src');
const cbom = require('../src/cbom');
const { Config } = require('../src/config');
const context = require('../src/context');
const responses = require('../src/sinks/responses');
const sarif = require('../src/sarif');
const sender = require('../src/sender');

function makeJwt(header, payload, sig = 'fake-sig') {
  const b64 = (obj) =>
    Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj), 'utf8').toString('base64url');
  return `${b64(header)}.${b64(payload)}.${b64(sig)}`;
}

test('Node CBOM: captures node:crypto hashes, HMAC, ciphers, KDFs, keygen & deduplicates', () => {
  kova.install({ output: '/dev/null', quiet: true, service: 'node-cbom-test' });
  cbom.reset();
  cbom.configure({
    enabled: true,
    getService: () => 'node-cbom-test',
    getEnvironment: () => 'ci',
    getRelease: () => 'v0.4.0',
  });

  crypto.createHash('md5').update('a').digest('hex');
  for (let i = 0; i < 4; i += 1) {
    crypto.createHash('sha256').update(`item-${i}`).digest('hex');
  }
  crypto.createHmac('sha256', 'secret').update('payload').digest('hex');

  const key32 = crypto.randomBytes(32);
  const iv12 = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key32, iv12);
  cipher.update('hello', 'utf8');
  cipher.final();

  const key16 = crypto.randomBytes(16);
  const ecb = crypto.createCipheriv('aes-128-ecb', key16, null);
  ecb.update('block12345678901', 'utf8');
  ecb.final();

  crypto.pbkdf2Sync('password', 'salt', 1000, 32, 'sha256');
  crypto.scryptSync('password', 'salt', 32);
  crypto.generateKeyPairSync('ed25519');
  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

  const snap = cbom.snapshot();
  const byAlg = new Map();
  for (const item of snap) {
    if (!byAlg.has(item.algorithm)) byAlg.set(item.algorithm, []);
    byAlg.get(item.algorithm).push(item);
  }

  assert.ok(byAlg.has('MD5'));
  assert.ok(byAlg.has('SHA-256'));
  const shaLoop = byAlg.get('SHA-256').find((a) => a.uses === 4);
  assert.ok(shaLoop, `expected 4-use deduplicated SHA-256 entry, got ${JSON.stringify(byAlg.get('SHA-256'))}`);
  assert.ok(shaLoop.file && shaLoop.file.endsWith('cbom.test.js'));
  assert.ok(shaLoop.line > 0);

  assert.ok(byAlg.has('HMAC-SHA256'));
  assert.equal(byAlg.get('HMAC-SHA256')[0].primitive, 'mac');

  assert.ok(byAlg.has('AES-256-GCM'));
  assert.equal(byAlg.get('AES-256-GCM')[0].primitive, 'ae');
  assert.equal(byAlg.get('AES-256-GCM')[0].mode, 'gcm');
  assert.equal(byAlg.get('AES-256-GCM')[0].key_bits, 256);

  assert.ok(byAlg.has('AES-128-ECB'));
  assert.equal(byAlg.get('AES-128-ECB')[0].mode, 'ecb');

  assert.ok(byAlg.has('PBKDF2-HMAC-SHA256'));
  assert.equal(byAlg.get('PBKDF2-HMAC-SHA256')[0].primitive, 'kdf');
  assert.ok(byAlg.has('scrypt'));
  assert.ok(byAlg.has('Ed25519'));
  assert.ok(byAlg.has('RSA-2048'));
  assert.equal(byAlg.get('RSA-2048')[0].key_bits, 2048);

  const doc = cbom.toCycloneDx();
  assert.equal(doc.bomFormat, 'CycloneDX');
  assert.equal(doc.specVersion, '1.6');
  const riskByName = Object.fromEntries(
    doc.components.map((c) => [c.name, c.properties.find((p) => p.name === 'kova:risk').value])
  );
  assert.equal(riskByName.MD5, 'weak');
  assert.equal(riskByName['AES-128-ECB'], 'weak');
  assert.equal(riskByName['AES-256-GCM'], 'quantum-safe');
  assert.equal(riskByName['RSA-2048'], 'quantum-vulnerable');
  assert.equal(riskByName.Ed25519, 'quantum-vulnerable');
});

test('Node CBOM: guard() and internal agent crypto (SARIF) are excluded', () => {
  kova.install({ output: '/dev/null', quiet: true });
  cbom.reset();
  context.guard(() => {
    crypto.createHash('sha256').update('internal').digest('hex');
    crypto.createHmac('sha256', 'k').update('v').digest('hex');
  });
  sarif.toSarif([
    {
      rule: 'sql-injection',
      kind: 'exploit',
      severity: 'critical',
      location: { file: 'app.js', line: 10, function: 'login' },
      source: { origin: 'query', name: 'q' },
      sink: 'db.query',
    },
  ]);
  assert.deepEqual(cbom.snapshot(), []);
});

test('Node CBOM: records JWT header.alg including healthy RS256', () => {
  kova.install({ output: '/dev/null', quiet: true });
  cbom.reset();
  const rsTok = makeJwt({ alg: 'RS256', typ: 'JWT' }, { sub: 'u1' }, 'sig');
  const ctx = new context.RequestContext('http', 'GET', '/me', () => [
    new context.Source('header', 'Authorization', `Bearer ${rsTok}`),
  ]);
  context.runWithContext(ctx, () => {
    responses.inspect({
      status: 200,
      headers: [],
      body: '',
      ownHost: 'example.com',
      location: { file: 'routes.js', relative: 'routes.js', line: 15, function: 'me' },
    });
  });

  const snap = cbom.snapshot();
  const jwt = snap.find((a) => a.algorithm === 'RS256');
  assert.ok(jwt, `expected RS256 JWT asset, got ${JSON.stringify(snap)}`);
  assert.equal(jwt.library, 'jwt');
  assert.equal(jwt.primitive, 'signature');
});

test('Node CBOM: Config parses IAST_CBOM and IAST_CBOM_OUTPUT', () => {
  const def = Config.fromEnv({}, {});
  assert.equal(def.cbomEnabled, true);
  assert.equal(def.cbomOutput, '');

  const custom = Config.fromEnv({}, { IAST_CBOM: '0', IAST_CBOM_OUTPUT: 'out/app.cdx.json' });
  assert.equal(custom.cbomEnabled, false);
  assert.ok(custom.cbomOutput.endsWith(path.join('out', 'app.cdx.json')));
});

test('Node CBOM: posts batches to POST /api/crypto with Bearer token', async () => {
  const received = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.method === 'POST' && req.url === '/api/crypto') {
        received.push({
          url: req.url,
          auth: req.headers.authorization,
          body: JSON.parse(Buffer.concat(chunks).toString('utf8')),
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end('{"stored":2,"new":2}');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  try {
    const url = `http://127.0.0.1:${port}`;
    kova.setConfig(
      Config.fromEnv({
        collector: url,
        token: 'node-cbom-tok',
        service: 'checkout-node',
        environment: 'staging',
        release: 'v2.1.0',
        flushOnRequest: true,
        output: '/dev/null',
        quiet: true,
      })
    );
    cbom.reset();
    crypto.createHash('md5').update('legacy').digest('hex');
    crypto.createHash('sha256').update('modern').digest('hex');
    await kova.flush(3000);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    sender.reset();
    cbom.reset();
  }

  assert.equal(received.length, 1);
  assert.equal(received[0].url, '/api/crypto');
  assert.equal(received[0].auth, 'Bearer node-cbom-tok');
  assert.equal(received[0].body.service, 'checkout-node');
  assert.equal(received[0].body.language, 'nodejs');
  assert.equal(received[0].body.environment, 'staging');
  assert.equal(received[0].body.release, 'v2.1.0');
  const algs = new Set(received[0].body.assets.map((a) => a.algorithm));
  assert.ok(algs.has('MD5'));
  assert.ok(algs.has('SHA-256'));
});

test('Node CBOM: kova-node --cbom writes CycloneDX 1.6 file end-to-end', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'kova-node-cbom-'));
  try {
    const cbomFile = path.join(tmp, 'node.cdx.json');
    const outFile = path.join(tmp, 'findings.jsonl');
    const cliBin = path.resolve(__dirname, '..', 'bin', 'kova-node.js');
    const code =
      "const c = require('node:crypto'); " +
      "c.createHash('md5').update('x').digest('hex'); " +
      "c.createHmac('sha256', 'k').update('m').digest('hex'); " +
      "c.createCipheriv('aes-256-gcm', c.randomBytes(32), c.randomBytes(12)).final();";
    const res = spawnSync(
      process.execPath,
      [cliBin, '--service', 'node-cli-demo', '--output', outFile, '--cbom', cbomFile, '--', process.execPath, '-e', code],
      { encoding: 'utf8', timeout: 20000 }
    );
    assert.equal(res.status, 0, res.stderr);
    assert.ok(fs.existsSync(cbomFile), `missing CBOM file. stderr:\n${res.stderr}`);
    assert.ok(res.stderr.includes('CBOM (CycloneDX 1.6)'));

    const doc = JSON.parse(fs.readFileSync(cbomFile, 'utf8'));
    assert.equal(doc.bomFormat, 'CycloneDX');
    assert.equal(doc.specVersion, '1.6');
    assert.equal(doc.metadata.component.name, 'node-cli-demo');
    const names = new Set(doc.components.map((c) => c.name));
    assert.ok(names.has('MD5'));
    assert.ok(names.has('HMAC-SHA256'));
    assert.ok(names.has('AES-256-GCM'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
