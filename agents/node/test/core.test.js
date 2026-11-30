'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const kova = require('../src');
const cli = require('../src/cli');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kova-node-test-'));
}

test('Config parses environment variables and overrides', () => {
  const cfg = kova.Config.fromEnv(
    { mode: 'block', quiet: true },
    {
      IAST_ENABLED: '1',
      IAST_SERVICE: 'shop-api',
      IAST_COLLECTOR: 'http://localhost:8800',
      IAST_TOKEN: 'secret-tok',
      IAST_MIN_LENGTH: '4',
      IAST_DISABLE: 'regex-injection, weak-hash',
      IAST_APP_PACKAGES: '@acme/web',
    }
  );
  assert.equal(cfg.enabled, true);
  assert.equal(cfg.mode, 'block');
  assert.equal(cfg.quiet, true);
  assert.equal(cfg.service, 'shop-api');
  assert.equal(cfg.collector, 'http://localhost:8800');
  assert.equal(cfg.token, 'secret-tok');
  assert.equal(cfg.minLength, 4);
  assert.equal(cfg.disabled.has('regex-injection'), true);
  assert.equal(cfg.disabled.has('weak-hash'), true);
  assert.equal(cfg.appPackages.has('@acme/web'), true);

  assert.throws(() => kova.Config.fromEnv({ unknownFlag: 1 }), TypeError);
});

test('AsyncLocalStorage isolates concurrent async requests and guard() prevents re-entrancy', async () => {
  const ended = [];
  kova.context.onRequestEnd((ctx) => ended.push(ctx.path));

  const ctxA = new kova.context.RequestContext('express', 'GET', '/users/a', () => [
    new kova.context.Source('query', 'q', 'alice'),
  ]);
  const ctxB = new kova.context.RequestContext('express', 'POST', '/users/b', () => [
    new kova.context.Source('query', 'q', 'bob'),
  ]);

  const [resA, resB] = await Promise.all([
    kova.context.runWithContext(ctxA, async () => {
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(kova.context.current(), ctxA);
      assert.equal(kova.context.busy(), false);
      const insideBusy = kova.context.guard(() => {
        assert.equal(kova.context.busy(), true);
        assert.equal(kova.context.current(), ctxA);
        return 'guarded';
      });
      assert.equal(insideBusy, 'guarded');
      assert.equal(kova.context.busy(), false);
      return kova.context.current().sources[0].value;
    }),
    kova.context.runWithContext(ctxB, async () => {
      await new Promise((r) => setTimeout(r, 5));
      assert.equal(kova.context.current(), ctxB);
      return kova.context.current().sources[0].value;
    }),
  ]);

  assert.equal(resA, 'alice');
  assert.equal(resB, 'bob');
  assert.equal(kova.context.current(), null);
  assert.ok(ended.includes('/users/a'));
  assert.ok(ended.includes('/users/b'));
});

test('sources extracts query, params, headers (first-wins), cookies, forms, multipart, JSON BFS and XML', () => {
  const q = kova.sources.fromQuery('/search?name=alice&role=admin');
  assert.deepEqual(
    q.map((s) => [s.origin, s.name, s.value]),
    [
      ['query', 'name', 'alice'],
      ['query', 'role', 'admin'],
    ]
  );

  const p = kova.sources.fromParams({ id: '42', slug: 'kova' });
  assert.equal(p.length, 2);
  assert.equal(p[0].origin, 'path');

  const h = kova.sources.fromHeaders(
    {},
    ['X-User', 'first', 'x-user', 'second', 'Cookie', 'sid=abc%20123; theme=dark', 'Host', 'example.com']
  );
  const byOrigin = Object.fromEntries(h.map((s) => [`${s.origin}:${s.name}`, s.value]));
  assert.equal(byOrigin['header:x-user'], 'first');
  assert.equal(byOrigin['cookie:sid'], 'abc 123');
  assert.equal(byOrigin['cookie:theme'], 'dark');
  assert.equal(byOrigin['header:host'], undefined);

  // Cyclic JSON object does not crash or infinite-loop
  const cyclic = { user: { name: 'eve' }, filter: { $ne: '' } };
  cyclic.self = cyclic;
  const j = kova.sources.fromJsonObject(cyclic);
  assert.ok(j.some((s) => s.origin === 'json' && s.name === 'user.name' && s.value === 'eve'));
  assert.ok(j.some((s) => s.origin === 'json' && s.value === '$ne'));

  // Multipart form field + uploaded filename
  const boundary = '----KovaTestBoundary';
  const mpBody =
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="title"\r\n\r\nhello world\r\n` +
    `--${boundary}\r\n` +
    `Content-Disposition: form-data; name="avatar"; filename="../evil.png"\r\n` +
    `Content-Type: image/png\r\n\r\nPNGDATA\r\n` +
    `--${boundary}--\r\n`;
  const mp = kova.sources.fromBody(mpBody, `multipart/form-data; boundary=${boundary}`);
  assert.ok(mp.some((s) => s.origin === 'form' && s.name === 'title' && s.value === 'hello world'));
  assert.ok(mp.some((s) => s.origin === 'filename' && s.name === 'avatar' && s.value === '../evil.png'));

  // XML body
  const xml = kova.sources.fromBody('<root><user>alice</user></root>', 'application/xml');
  assert.ok(xml.some((s) => s.origin === 'xml' && s.value === 'alice'));
});

test('scrub redacts cookies, sensitive headers/params, and inline Bearer/Basic tokens', () => {
  const ctx = new kova.context.RequestContext('express', 'POST', '/login', () => [
    new kova.context.Source('cookie', 'session', 'sess-987654'),
    new kova.context.Source('header', 'authorization', 'Bearer supersecretjwt12345'),
    new kova.context.Source('form', 'user_password', 'myP@ssw0rd!'),
  ]);
  const raw =
    'SELECT * FROM t WHERE c="sess-987654" AND p="myP@ssw0rd!" AND h="Bearer supersecretjwt12345" AND b="Basic dXNlcjpwYXNzMTIz"';
  const scrubbed = kova.scrub.scrubSecrets(ctx, raw);
  assert.equal(scrubbed.includes('sess-987654'), false);
  assert.equal(scrubbed.includes('myP@ssw0rd!'), false);
  assert.equal(scrubbed.includes('supersecretjwt12345'), false);
  assert.equal(scrubbed.includes('dXNlcjpwYXNzMTIz'), false);
  assert.ok(scrubbed.includes('<redacted>'));
});

test('frames attributes findings to app code and exposes location + stack', () => {
  function sampleAppHandler() {
    return kova.frames.appLocation();
  }
  const { location, stack } = sampleAppHandler();
  assert.ok(location.file.endsWith('core.test.js'));
  assert.ok(location.line > 0);
  assert.equal(location.function, 'sampleAppHandler');
  assert.ok(stack.length >= 1);
  assert.equal(kova.frames.classifyFile('/app/node_modules/express/index.js'), kova.frames.LIBRARY);
  assert.equal(kova.frames.classifyFile('node:internal/http'), kova.frames.STDLIB);
});

test('emit + reporter + SARIF 2.1.0 + guarded block mode work end-to-end', () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'findings.jsonl');
  const sarifOut = path.join(dir, 'findings.sarif');

  kova.reset();
  kova.setConfig({ output: out, service: 'unit-app', mode: 'block', quiet: true });

  const ctx = new kova.context.RequestContext('express', 'GET', '/user', () => [
    new kova.context.Source('query', 'name', "' OR '1'='1"),
  ]);

  assert.throws(
    () =>
      kova.context.runWithContext(
        ctx,
        () => {
          kova.guarded((activeCtx) =>
            kova.emit(
              activeCtx,
              {
                rule: 'sql-injection',
                cwe: 89,
                kind: 'exploit',
                confidence: 'high',
                message: 'Request input changed the structure of an SQL query',
              },
              'pg.Client.query',
              "SELECT * FROM users WHERE name = '' OR '1'='1'",
              activeCtx.sources[0]
            )
          );
        },
        { notify: false }
      ),
    (err) => err instanceof kova.KovaBlocked && err.statusCode === 403 && err.finding.blocked === true
  );

  const loaded = kova.sarif.load(out);
  assert.equal(loaded.length, 1);
  assert.equal(loaded[0].language, 'nodejs');
  assert.equal(loaded[0].agent_version, kova.identity.AGENT_VERSION);
  assert.ok(loaded[0].runtime.startsWith('node v'));
  assert.equal(loaded[0].blocked, true);

  kova.sarif.write(loaded, sarifOut);
  const sarifDoc = JSON.parse(fs.readFileSync(sarifOut, 'utf8'));
  assert.equal(sarifDoc.version, '2.1.0');
  assert.equal(sarifDoc.runs[0].tool.driver.name, 'kova');
  assert.equal(sarifDoc.runs[0].results.length, 1);
  assert.equal(sarifDoc.runs[0].results[0].ruleId, 'sql-injection');
  assert.ok(sarifDoc.runs[0].results[0].partialFingerprints['iastFinding/v2']);

  fs.rmSync(dir, { recursive: true, force: true });
});

test('sender posts findings, routes and hits with Bearer token and refuses redirects', async () => {
  const received = { findings: [], routes: [], hits: [], authHeaders: [] };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      received.authHeaders.push(req.headers.authorization || '');
      if (req.url === '/redirect/api/findings') {
        res.writeHead(302, { Location: 'http://evil.invalid/steal' });
        res.end();
        return;
      }
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      if (req.url === '/api/findings') received.findings.push(...(Array.isArray(body) ? body : [body]));
      if (req.url === '/api/routes') received.routes.push(body);
      if (req.url === '/api/hits') received.hits.push(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  const collectorUrl = `http://127.0.0.1:${port}`;

  try {
    kova.reset();
    kova.sender.configure(collectorUrl, 'tok-abc');
    kova.sender.sendRoutes('shop', 'express', [{ method: 'GET', path: '/users/:id' }]);
    kova.sender.send({
      rule: 'path-traversal',
      kind: 'vulnerable',
      severity: 'high',
      service: 'shop',
      ...kova.identity.fields(),
    });
    await kova.sender.waitForRoutes();
    await kova.sender.postHits('shop', [{ method: 'GET', path: '/users/:id', count: 3 }]);
    await kova.sender.flush();

    assert.equal(received.routes.length, 1);
    assert.equal(received.routes[0].language, 'nodejs');
    assert.equal(received.findings.length, 1);
    assert.equal(received.hits.length, 1);
    assert.equal(received.hits[0].hits[0].count, 3);
    assert.ok(received.authHeaders.every((h) => h === 'Bearer tok-abc'));

    // Redirect must be rejected (never followed)
    await assert.rejects(
      () => kova.sender.postJson(`${collectorUrl}/redirect/api/findings`, [], 'tok-abc'),
      /unexpected redirect \(302\)/
    );
  } finally {
    kova.sender.reset();
    await new Promise((resolve) => server.close(resolve));
  }
});

test('coverage caps unmatched routes so matched routes are never starved', () => {
  kova.coverage.reset();
  kova.coverage.configure({ getService: () => 'app', hasCollector: () => true });

  for (let i = 0; i < 250; i += 1) {
    const unmatched = new kova.context.RequestContext('express', 'GET', `/404-${i}`, null, () => null);
    kova.coverage.record(unmatched);
  }
  const matched = new kova.context.RequestContext('express', 'GET', '/users/1', null, () => '/users/:id');
  kova.coverage.record(matched);
  kova.coverage.record(matched);

  const hits = kova.coverage.take();
  const matchedEntry = hits.find((h) => h.path === '/users/:id');
  assert.ok(matchedEntry);
  assert.equal(matchedEntry.count, 2);
  assert.equal(hits.length, kova.coverage.MAX_UNMATCHED + 1);
  kova.coverage.reset();
});

test('kova-node CLI injects agent into CJS and ESM scripts, writes SARIF, and enforces --fail-on', async () => {
  const dir = makeTempDir();
  const cjsScript = path.join(dir, 'app.cjs');
  const esmScript = path.join(dir, 'app.mjs');
  const outJsonl = path.join(dir, 'out.jsonl');
  const outSarif = path.join(dir, 'out.sarif');
  const agentIndexPath = path.resolve(__dirname, '..', 'src', 'index.js');
  const registerMjsUrl = pathToFileURL(path.resolve(__dirname, '..', 'register.mjs')).href;

  fs.writeFileSync(
    cjsScript,
    `'use strict';
const kova = require(${JSON.stringify(agentIndexPath)});
if (!kova.isInstalled()) process.exit(42);
const ctx = new kova.context.RequestContext('http', 'GET', '/file', () => [
  new kova.context.Source('query', 'name', '../secret.txt'),
]);
kova.context.runWithContext(ctx, () => {
  kova.emit(ctx, { rule: 'path-traversal', cwe: 22, kind: 'exploit', confidence: 'high', message: 'Traversal' }, 'fs.readFile', '../secret.txt', ctx.sources[0]);
}, { notify: false });
`
  );

  // Run via kova-node CLI with --fail-on high (should exit 1 because path-traversal is high!)
  const codeFail = await cli.runMain([
    '--service',
    'cli-demo',
    '--output',
    outJsonl,
    '--sarif',
    outSarif,
    '--fail-on',
    'high',
    '--',
    process.execPath,
    cjsScript,
  ]);
  assert.equal(codeFail, 1);
  assert.ok(fs.existsSync(outSarif));
  const doc = JSON.parse(fs.readFileSync(outSarif, 'utf8'));
  assert.equal(doc.version, '2.1.0');
  assert.equal(doc.runs[0].results.length, 1);

  // Verify ESM `--import register.mjs` also installs the agent cleanly
  fs.writeFileSync(
    esmScript,
    `import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const kova = require(${JSON.stringify(agentIndexPath)});
if (!kova.isInstalled()) process.exit(43);
console.log('ESM_OK:' + kova.identity.LANGUAGE);
`
  );
  const stdout = execFileSync(process.execPath, ['--import', registerMjsUrl, esmScript], {
    encoding: 'utf8',
    env: { ...process.env, IAST_QUIET: '1' },
  });
  assert.ok(stdout.includes('ESM_OK:nodejs'));

  fs.rmSync(dir, { recursive: true, force: true });
});
