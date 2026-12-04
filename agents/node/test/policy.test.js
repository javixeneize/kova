'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const kova = require('../src');

test('Config.shouldBlock defaults to blocking all blockable rules in block mode and honors unblock/block lists', () => {
  const blockAll = kova.Config.fromEnv({}, { IAST_MODE: 'block' });
  assert.equal(blockAll.shouldBlock('sql-injection', 'exploit', true), true);
  assert.equal(blockAll.shouldBlock('reflected-xss', 'exploit', true), true);
  assert.equal(blockAll.shouldBlock('prototype-pollution', 'exploit', true), true);
  assert.equal(blockAll.shouldBlock('sql-injection', 'vulnerable', true), false);
  assert.equal(blockAll.shouldBlock('weak-hash', 'exploit', false), false);

  const report = kova.Config.fromEnv({}, { IAST_MODE: 'report' });
  assert.equal(report.shouldBlock('sql-injection', 'exploit', true), false);

  const unblocked = kova.Config.fromEnv({}, {
    IAST_MODE: 'block',
    IAST_UNBLOCK_RULES: 'reflected-xss, open-redirect',
  });
  assert.equal(unblocked.shouldBlock('sql-injection', 'exploit', true), true);
  assert.equal(unblocked.shouldBlock('command-injection', 'exploit', true), true);
  assert.equal(unblocked.shouldBlock('reflected-xss', 'exploit', true), false);
  assert.equal(unblocked.shouldBlock('open-redirect', 'exploit', true), false);

  const allowlist = kova.Config.fromEnv({}, {
    IAST_MODE: 'block',
    IAST_BLOCK_RULES: 'sql-injection,command-injection',
    IAST_UNBLOCK_RULES: 'command-injection',
  });
  assert.equal(allowlist.shouldBlock('sql-injection', 'exploit', true), true);
  assert.equal(allowlist.shouldBlock('command-injection', 'exploit', true), false);
  assert.equal(allowlist.shouldBlock('ssrf', 'exploit', true), false);
});

test('globMatch and excludePaths match linear-time globs safely', () => {
  assert.equal(kova.globMatch('/health', '/health'), true);
  assert.equal(kova.globMatch('/health', '/healthz'), false);
  assert.equal(kova.globMatch('/health*', '/healthz'), true);
  assert.equal(kova.globMatch('/static/*', '/static/js/app.js'), true);
  assert.equal(kova.globMatch('/static/*', '/static'), false);
  assert.equal(kova.globMatch('/api/*/status', '/api/v1/status'), true);
  assert.equal(kova.globMatch(`*${'a*'.repeat(25)}b`, 'a'.repeat(500)), false);

  const cfg = kova.Config.fromEnv({}, { IAST_EXCLUDE_PATHS: '/health, /metrics, /static/*' });
  assert.equal(cfg.isPathExcluded('/health'), true);
  assert.equal(cfg.isPathExcluded('/health?probe=1'), true);
  assert.equal(cfg.isPathExcluded('/static/bundle.js'), true);
  assert.equal(cfg.isPathExcluded('/users/1'), false);
  assert.equal(cfg.shouldInspectPath('/health'), false);
  assert.equal(cfg.shouldInspectPath('/users/1'), true);
});

test('Config.fromEnv parses env, release, and serverless policy poll defaults', () => {
  const normal = kova.Config.fromEnv({}, {
    IAST_ENV: 'Production',
    IAST_RELEASE: 'v1.4.2+abc',
    IAST_COLLECTOR: 'http://127.0.0.1:8800',
  });
  assert.equal(normal.environment, 'production');
  assert.equal(normal.release, 'v1.4.2+abc');
  assert.equal(normal.policyPollSeconds, 30);

  const faas = kova.Config.fromEnv({}, {
    AWS_LAMBDA_FUNCTION_NAME: 'checkout-fn',
    IAST_COLLECTOR: 'http://127.0.0.1:8800',
  });
  assert.equal(faas.policyPollSeconds, 0);

  const faasOverride = kova.Config.fromEnv({}, {
    AWS_LAMBDA_FUNCTION_NAME: 'checkout-fn',
    IAST_POLICY_POLL_SECONDS: '15',
  });
  assert.equal(faasOverride.policyPollSeconds, 15);
});

test('Live policy poller handles ETag/304, Bearer auth, fail-open, hot-reload unblock, exclude_paths, and reset', async () => {
  kova.install({ output: '/dev/null', quiet: true, mode: 'block' });

  const state = {
    etag: '"v1-aaa"',
    status: 200,
    policy: {
      service: 'node-live',
      version: 1,
      enabled: true,
      mode: 'block',
      block_rules: [],
      unblock_rules: ['reflected-xss'],
      disabled_rules: null,
      exclude_paths: ['/health', '/static/*'],
    },
    seenAuth: [],
    seenInm: [],
    receivedFindings: [],
  };

  const collector = http.createServer((req, res) => {
    if (req.url.startsWith('/api/policy')) {
      state.seenAuth.push(req.headers.authorization || '');
      const inm = req.headers['if-none-match'] || '';
      state.seenInm.push(inm);
      if (state.status !== 200) {
        res.writeHead(state.status);
        res.end();
        return;
      }
      if (inm === state.etag) {
        res.writeHead(304, { ETag: state.etag });
        res.end();
        return;
      }
      const body = JSON.stringify(state.policy);
      res.writeHead(200, { 'Content-Type': 'application/json', ETag: state.etag });
      res.end(body);
      return;
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.url === '/api/findings') {
        try {
          const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          if (Array.isArray(parsed)) state.receivedFindings.push(...parsed);
        } catch (_) {}
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"new":1,"updated":0,"rejected":0}');
    });
  });
  collector._kovaIgnore = true;

  await new Promise((resolve) => collector.listen(0, '127.0.0.1', resolve));
  const collectorPort = collector.address().port;

  // Instrumented node:http app server
  const appServer = http.createServer((req, res) => {
    const parsedUrl = new URL(req.url, 'http://127.0.0.1');
    if (parsedUrl.pathname === '/search' || parsedUrl.pathname === '/health') {
      const q = parsedUrl.searchParams.get('q') || '';
      kova.guarded((ctx) =>
        kova.sinks.core.analyzeSql(ctx, `SELECT * FROM users WHERE name = '${q}'`, 'pg.Client.query', 'postgres')
      );
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('ok');
      return;
    }
    if (parsedUrl.pathname === '/greet') {
      const name = parsedUrl.searchParams.get('name') || '';
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<html><body>Hello ${name}</body></html>`);
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => appServer.listen(0, '127.0.0.1', resolve));
  const appPort = appServer.address().port;

  const getStatus = (reqPath) =>
    new Promise((resolve, reject) => {
      kova.context.guard(() => {
        http
          .get(`http://127.0.0.1:${appPort}${reqPath}`, (res) => {
            res.resume();
            res.on('end', () => resolve(res.statusCode));
          })
          .on('error', reject);
      });
    });

  try {
    kova.reset();
    kova.setConfig({
      enabled: true,
      mode: 'block',
      output: '/dev/null',
      quiet: true,
      service: 'node-live',
      collector: `http://127.0.0.1:${collectorPort}`,
      token: 'node-secret',
      environment: 'production',
      release: 'v2.5.0',
      policyPollSeconds: 0, // trigger syncPolicy explicitly
    });

    // 1. Default in block mode: BOTH sql-injection and reflected-xss return HTTP 403!
    assert.equal(await getStatus(`/search?q=${encodeURIComponent("' OR '1'='1")}`), 403);
    assert.equal(await getStatus(`/greet?name=${encodeURIComponent('<script>alert(1)</script>')}`), 403);

    // 2. Sync live policy v1 -> unblocks reflected-xss + excludes /health (no app restart!).
    assert.equal(await kova.syncPolicy(), true);
    assert.equal(state.seenAuth.at(-1), 'Bearer node-secret');
    // Second immediate sync sends If-None-Match -> 304 -> returns false.
    assert.equal(await kova.syncPolicy(), false);
    assert.equal(state.seenInm.at(-1), '"v1-aaa"');

    // Reflected XSS is now 200 (still reported), SQLi stays 403, /health is completely excluded!
    assert.equal(await getStatus(`/greet?name=${encodeURIComponent('<script>alert(1)</script>')}`), 200);
    assert.equal(await getStatus(`/search?q=${encodeURIComponent("' OR '1'='1")}`), 403);
    assert.equal(await getStatus(`/health?q=${encodeURIComponent("' OR '1'='1")}`), 200);

    // 3. Collector HTTP 500 fails open and preserves active config.
    state.status = 500;
    assert.equal(await kova.syncPolicy(), false);
    assert.equal(await getStatus(`/greet?name=${encodeURIComponent('<script>alert(1)</script>')}`), 200);

    // 4. Kill-switch enabled=false stops inspection/blocking immediately.
    state.status = 200;
    state.etag = '"v2-off"';
    state.policy = { ...state.policy, version: 2, enabled: false };
    assert.equal(await kova.syncPolicy(), true);
    assert.equal(await getStatus(`/search?q=${encodeURIComponent("' OR '1'='1")}`), 200);

    // 5. Reset policy (all nulls) restores startup block-all defaults cleanly!
    state.etag = '"v0-reset"';
    state.policy = {
      service: 'node-live',
      version: 0,
      enabled: null,
      mode: null,
      block_rules: null,
      unblock_rules: null,
      disabled_rules: null,
      exclude_paths: null,
    };
    assert.equal(await kova.syncPolicy(), true);
    assert.equal(await getStatus(`/search?q=${encodeURIComponent("' OR '1'='1")}`), 403);
    assert.equal(await getStatus(`/greet?name=${encodeURIComponent('<script>alert(1)</script>')}`), 403);

    // 6. Flush findings and verify environment/release tags & no /health findings.
    await kova.flush(2000);
    assert.ok(state.receivedFindings.length >= 2);
    for (const f of state.receivedFindings) {
      assert.equal(f.environment, 'production');
      assert.equal(f.release, 'v2.5.0');
      assert.notEqual(f.request.path, '/health');
    }
  } finally {
    kova.reset();
    kova.setConfig({ enabled: true, mode: 'report', output: '/dev/null', quiet: true });
    if (typeof appServer.closeAllConnections === 'function') appServer.closeAllConnections();
    if (typeof collector.closeAllConnections === 'function') collector.closeAllConnections();
    await new Promise((resolve) => appServer.close(resolve));
    await new Promise((resolve) => collector.close(resolve));
  }
});
