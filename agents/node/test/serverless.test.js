'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const kova = require('../src');

function startMockCollector({ delayMs = 0 } = {}) {
  const received = { '/api/routes': [], '/api/findings': [], '/api/hits': [] };
  const openTimers = new Set();

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const finish = () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let parsed = null;
        try {
          parsed = text ? JSON.parse(text) : null;
        } catch (_) {
          parsed = text;
        }
        if (received[req.url]) {
          received[req.url].push(parsed);
        }
        if (!res.destroyed) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{}');
        }
      };
      if (delayMs > 0) {
        const t = setTimeout(() => {
          openTimers.delete(t);
          finish();
        }, delayMs);
        if (typeof t.unref === 'function') t.unref();
        openTimers.add(t);
      } else {
        finish();
      }
    });
  });

  return new Promise((resolve) => {
    server._kovaIgnore = true;
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        received,
        close: () =>
          new Promise((done) => {
            for (const t of openTimers) clearTimeout(t);
            openTimers.clear();
            server.close(() => done());
            if (typeof server.closeAllConnections === 'function') {
              server.closeAllConnections();
            }
          }),
      });
    });
  });
}

test('serverless platform detection, auto-defaults, and explicit overrides', () => {
  assert.equal(kova.detectServerlessPlatform({}), '');
  assert.equal(kova.isServerless({}), false);

  const awsEnv = { AWS_LAMBDA_FUNCTION_NAME: 'orders-lambda' };
  assert.equal(kova.detectServerlessPlatform(awsEnv), 'aws-lambda');
  assert.equal(kova.isServerless(awsEnv), true);
  assert.equal(kova.serverlessServiceName(awsEnv), 'orders-lambda');
  assert.ok(kova.identity.runtime(awsEnv).includes('(aws-lambda)'));
  assert.ok(kova.identity.runtime(awsEnv).length <= 80);

  const cfgAws = kova.Config.fromEnv({}, awsEnv);
  assert.equal(cfgAws.flushOnRequest, true);
  assert.equal(cfgAws.flushTimeoutMs, 1500);
  assert.equal(cfgAws.service, 'orders-lambda');
  assert.ok(cfgAws.output.startsWith(path.resolve(os.tmpdir())));

  const gcpRun = kova.Config.fromEnv({}, { K_SERVICE: 'billing-run' });
  assert.equal(kova.detectServerlessPlatform({ K_SERVICE: 'billing-run' }), 'gcp-cloud-run');
  assert.equal(gcpRun.flushOnRequest, true);
  assert.equal(gcpRun.service, 'billing-run');

  const gcfEnv = { K_SERVICE: 'hook-fn', FUNCTION_SIGNATURE_TYPE: 'http' };
  assert.equal(kova.detectServerlessPlatform(gcfEnv), 'gcp-functions');

  const azEnv = { FUNCTIONS_WORKER_RUNTIME: 'node', WEBSITE_SITE_NAME: 'az-api' };
  assert.equal(kova.detectServerlessPlatform(azEnv), 'azure-functions');
  assert.equal(kova.serverlessServiceName(azEnv), 'az-api');

  // Explicit overrides & clamping
  const explicit = kova.Config.fromEnv(
    {},
    {
      AWS_LAMBDA_FUNCTION_NAME: 'orders-lambda',
      IAST_SERVICE: 'custom-node-svc',
      IAST_FLUSH_ON_REQUEST: '0',
      IAST_FLUSH_TIMEOUT_MS: '10',
      IAST_OUTPUT: '/dev/null',
    }
  );
  assert.equal(explicit.flushOnRequest, false);
  assert.equal(explicit.flushTimeoutMs, 50);
  assert.equal(explicit.service, 'custom-node-svc');
  assert.equal(explicit.output, '/dev/null');

  const capped = kova.Config.fromEnv({}, { IAST_FLUSH_TIMEOUT_MS: '999999' });
  assert.equal(capped.flushTimeoutMs, 10000);
  assert.equal(capped.flushOnRequest, false);
});

test('freeze-safe flush awaits routes, findings, and hits before async handler resolves', async () => {
  const mock = await startMockCollector();
  try {
    kova.reset();
    kova.install({
      collector: mock.url,
      service: 'lambda-node-test',
      output: '/dev/null',
      quiet: true,
      flushOnRequest: true,
      flushTimeoutMs: 1000,
    });

    kova.sender.sendRoutes('lambda-node-test', 'lambda', [{ method: 'GET', path: '/items/{id}' }]);

    const ctx = new kova.context.RequestContext(
      'lambda',
      'GET',
      '/items/7',
      () => [new kova.context.Source('query', 'name', "' OR '1'='1")],
      () => '/items/{id}'
    );

    const response = await kova.context.runWithContext(ctx, async () => {
      kova.emit(
        ctx,
        {
          rule: 'sql-injection',
          cwe: 89,
          kind: 'exploit',
          confidence: 'high',
          message: 'SQL injection',
        },
        'pg.Client.query',
        "SELECT * FROM items WHERE name = '' OR '1'='1'",
        ctx.sources[0]
      );
      return { statusCode: 200, body: 'ok' };
    });

    assert.deepEqual(response, { statusCode: 200, body: 'ok' });

    // Right when the async handler Promise resolves — before any timer or process exit —
    // all telemetry must already have landed at the collector.
    assert.equal(mock.received['/api/routes'].length, 1);
    assert.equal(mock.received['/api/findings'].length, 1);
    assert.equal(mock.received['/api/findings'][0][0].rule, 'sql-injection');
    assert.equal(mock.received['/api/hits'].length, 1);
    assert.deepEqual(mock.received['/api/hits'][0].hits, [
      { method: 'GET', path: '/items/{id}', count: 1 },
    ]);
  } finally {
    kova.reset();
    await mock.close();
  }
});

test('freeze-safe flush obeys strict fail-open timeout when collector hangs', async () => {
  const mock = await startMockCollector({ delayMs: 5000 });
  try {
    kova.reset();
    kova.install({
      collector: mock.url,
      service: 'hang-node-lambda',
      output: '/dev/null',
      quiet: true,
      flushOnRequest: true,
      flushTimeoutMs: 200,
    });

    const ctx = new kova.context.RequestContext(
      'lambda',
      'GET',
      '/slow',
      () => [new kova.context.Source('query', 'file', '../../etc/passwd')],
      () => '/slow'
    );

    const started = Date.now();
    const res = await kova.context.runWithContext(ctx, async () => {
      kova.emit(
        ctx,
        {
          rule: 'path-traversal',
          cwe: 22,
          kind: 'exploit',
          confidence: 'high',
          message: 'Path traversal',
        },
        'fs.readFileSync',
        '/var/task/../../etc/passwd',
        ctx.sources[0]
      );
      return { statusCode: 200 };
    });
    const elapsed = Date.now() - started;

    assert.deepEqual(res, { statusCode: 200 });
    assert.ok(elapsed < 1200, `flush took too long against hanging collector: ${elapsed}ms`);

    const started2 = Date.now();
    await kova.flush(120);
    assert.ok(Date.now() - started2 < 1000);
  } finally {
    kova.reset();
    await mock.close();
  }
});
