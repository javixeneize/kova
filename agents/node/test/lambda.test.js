'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');
const zlib = require('node:zlib');

const execFileAsync = promisify(execFile);

const kova = require('../src');

const WRAPPER_SCRIPT = path.resolve(__dirname, '../bin/kova-lambda-wrapper');

function startMockCollector() {
  const received = { '/api/routes': [], '/api/findings': [], '/api/hits': [] };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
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
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  server._kovaIgnore = true;
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        url: `http://127.0.0.1:${port}`,
        received,
        close: () =>
          new Promise((done) => {
            server.close(() => done());
            if (typeof server.closeAllConnections === 'function') {
              server.closeAllConnections();
            }
          }),
      });
    });
  });
}

function apigwV2Event(overrides = {}) {
  return {
    version: '2.0',
    routeKey: 'GET /users/{id}',
    rawPath: '/users/42',
    rawQueryString: 'name=alice',
    cookies: ['session=tok-abc123'],
    headers: { host: 'api.example.com', 'x-forwarded-proto': 'https' },
    queryStringParameters: { name: 'alice' },
    pathParameters: { id: '42' },
    requestContext: {
      domainName: 'api.example.com',
      http: { method: 'GET', path: '/users/42', protocol: 'HTTP/1.1' },
    },
    isBase64Encoded: false,
    ...overrides,
  };
}

function apigwV1Event(overrides = {}) {
  return {
    resource: '/orders/{id}',
    path: '/orders/7',
    httpMethod: 'POST',
    headers: {
      Host: 'rest.example.com',
      'X-Forwarded-Proto': 'https',
      'Content-Type': 'application/json',
      Cookie: 'sid=v1cookie; theme=dark',
    },
    multiValueHeaders: { 'X-Custom': ['first-hdr', 'second-hdr'] },
    queryStringParameters: { q: 'hello' },
    multiValueQueryStringParameters: { q: ['hello', 'world'] },
    pathParameters: { id: '7' },
    requestContext: { domainName: 'rest.example.com' },
    isBase64Encoded: false,
    ...overrides,
  };
}

function albEvent(overrides = {}) {
  return {
    requestContext: {
      elb: { targetGroupArn: 'arn:aws:elasticloadbalancing:us-east-1:123:targetgroup/app/1' },
    },
    httpMethod: 'GET',
    path: '/search',
    queryStringParameters: { file: '..%2F..%2Fetc%2Fpasswd' },
    headers: { host: 'alb.example.com', 'x-forwarded-proto': 'http' },
    body: '',
    isBase64Encoded: false,
    ...overrides,
  };
}

test('Lambda parser handles API Gateway v2, Function URL, API Gateway v1, ALB, and ignores non-HTTP', () => {
  const { parseEvent, extractSources } = kova.frameworks.lambda;

  // API Gateway v2 with base64 JSON body
  const v2 = apigwV2Event({
    headers: { host: 'api.example.com', 'content-type': 'application/json' },
    body: Buffer.from(JSON.stringify({ user: { name: 'eve' } })).toString('base64'),
    isBase64Encoded: true,
  });
  const p2 = parseEvent(v2);
  assert.equal(p2.schema, 'apigw-v2');
  assert.equal(p2.method, 'GET');
  assert.equal(p2.routeTemplate, '/users/{id}');
  assert.equal(p2.ownHost, 'api.example.com');
  assert.equal(p2.secure, true);
  const s2 = extractSources(v2, p2);
  assert.ok(s2.some((s) => s.origin === 'query' && s.name === 'name' && s.value === 'alice'));
  assert.ok(s2.some((s) => s.origin === 'path' && s.name === 'id' && s.value === '42'));
  assert.ok(s2.some((s) => s.origin === 'cookie' && s.name === 'session' && s.value === 'tok-abc123'));
  assert.ok(s2.some((s) => s.origin === 'json' && s.name === 'user.name' && s.value === 'eve'));

  // Function URL ($default routeKey)
  const fnUrl = apigwV2Event({ routeKey: '$default', rawPath: '/fn/ping' });
  const pf = parseEvent(fnUrl);
  assert.equal(pf.schema, 'apigw-v2');
  assert.equal(pf.routeTemplate, null);
  assert.equal(pf.rawPath, '/fn/ping');

  // API Gateway v1 (REST)
  const v1 = apigwV1Event({
    body: Buffer.from(JSON.stringify({ item: 'book' })).toString('base64'),
    isBase64Encoded: true,
  });
  const p1 = parseEvent(v1);
  assert.equal(p1.schema, 'apigw-v1');
  assert.equal(p1.method, 'POST');
  assert.equal(p1.routeTemplate, '/orders/{id}');
  const s1 = extractSources(v1, p1);
  assert.ok(s1.some((s) => s.origin === 'query' && s.name === 'q' && s.value === 'hello'));
  assert.ok(s1.some((s) => s.origin === 'query' && s.name === 'q' && s.value === 'world'));
  assert.ok(s1.some((s) => s.origin === 'header' && s.name === 'x-custom' && s.value === 'first-hdr'));
  assert.equal(
    s1.some((s) => s.origin === 'header' && s.name === 'x-custom' && s.value === 'second-hdr'),
    false
  );
  assert.ok(s1.some((s) => s.origin === 'cookie' && s.name === 'sid' && s.value === 'v1cookie'));
  assert.ok(s1.some((s) => s.origin === 'json' && s.name === 'item' && s.value === 'book'));

  // ALB (URL-decoded query string)
  const alb = albEvent();
  const pa = parseEvent(alb);
  assert.equal(pa.schema, 'alb');
  assert.equal(pa.secure, false);
  const sa = extractSources(alb, pa);
  assert.ok(sa.some((s) => s.origin === 'query' && s.name === 'file' && s.value === '../../etc/passwd'));

  // Non-HTTP events return null
  assert.equal(parseEvent({ Records: [{ eventSource: 'aws:sqs', body: 'msg' }] }), null);
  assert.equal(parseEvent({ source: 'aws.events', 'detail-type': 'Scheduled Event' }), null);
  assert.equal(parseEvent('not an object'), null);
});

test('wrapLambda detects, flushes, blocks (async, callback, ALB HEAD, swallowed catch), and inspects responses', async () => {
  const mock = await startMockCollector();
  try {
    kova.reset();
    kova.frameworks.lambda.resetReportedRoutes();
    kova.install({
      collector: mock.url,
      service: 'orders-node-lambda',
      mode: 'report',
      output: '/dev/null',
      quiet: true,
      flushOnRequest: true,
      flushTimeoutMs: 1000,
    });

    // 1. Async handler with path traversal (swallows error in catch to test RASP resilience)
    const fileHandler = kova.wrapLambda(async (event) => {
      const name = (event.queryStringParameters && event.queryStringParameters.file) || 'safe.txt';
      const target = `/srv/public/${name}`;
      try {
        fs.readFileSync(target, 'utf8');
      } catch (_) {
        return { statusCode: 404, body: 'not found' };
      }
      return { statusCode: 200, body: 'ok' };
    });

    const attackEv = apigwV2Event({
      routeKey: 'GET /files/{id}',
      rawPath: '/files/1',
      rawQueryString: 'file=../../etc/passwd',
      queryStringParameters: { file: '../../etc/passwd' },
    });

    const repRes = await fileHandler(attackEv, {});
    assert.equal(repRes.statusCode, 404);
    assert.equal(mock.received['/api/routes'].length, 1);
    assert.equal(mock.received['/api/routes'][0].framework, 'aws-lambda');
    assert.equal(mock.received['/api/routes'][0].routes[0].path, '/files/{id}');
    assert.ok(
      mock.received['/api/findings']
        .flat()
        .some((f) => f.rule === 'path-traversal' && f.kind === 'exploit' && f.blocked === false)
    );
    assert.deepEqual(mock.received['/api/hits'][0].hits, [
      { method: 'GET', path: '/files/{id}', count: 1 },
    ]);

    // 2. Switch to block mode -> returns 403 even though handler swallowed the error
    mock.received['/api/findings'].length = 0;
    kova.setConfig({
      collector: mock.url,
      service: 'orders-node-lambda',
      mode: 'block',
      output: '/dev/null',
      quiet: true,
      flushOnRequest: true,
      flushTimeoutMs: 1000,
    });

    const blkRes = await fileHandler(attackEv, {});
    assert.equal(blkRes.statusCode, 403);
    assert.ok(blkRes.body.includes('Kova RASP'));
    assert.ok(
      mock.received['/api/findings']
        .flat()
        .some((f) => f.rule === 'path-traversal' && f.blocked === true)
    );

    // 3. ALB HEAD block returns statusDescription + empty body
    const albRes = await fileHandler(
      albEvent({
        httpMethod: 'HEAD',
        queryStringParameters: { file: '../../etc/passwd' },
      }),
      {}
    );
    assert.equal(albRes.statusCode, 403);
    assert.equal(albRes.statusDescription, '403 Forbidden');
    assert.equal(albRes.body, '');

    // 4. Legacy callback-style handler awaits flush and blocks reflected XSS (gzip+base64) + insecure v2 cookie
    mock.received['/api/findings'].length = 0;
    const cbHandler = kova.wrapLambda((event, _ctx, callback) => {
      const q = (event.queryStringParameters && event.queryStringParameters.q) || '';
      const gz = zlib.gzipSync(Buffer.from(`<html><body>Hi ${q}</body></html>`, 'utf8'));
      setTimeout(() => {
        callback(null, {
          statusCode: 200,
          headers: { 'Content-Type': 'text/html; charset=utf-8', 'Content-Encoding': 'gzip' },
          cookies: ['sid=abc123; Path=/'],
          body: gz.toString('base64'),
          isBase64Encoded: true,
        });
      }, 5);
    });

    const cbRes = await new Promise((resolve, reject) => {
      cbHandler(
        apigwV2Event({
          routeKey: 'GET /greet',
          rawPath: '/greet',
          rawQueryString: 'q=%3Cscript%3Ealert(1)%3C%2Fscript%3E',
          queryStringParameters: { q: '<script>alert(1)</script>' },
        }),
        {},
        (err, res) => (err ? reject(err) : resolve(res))
      );
    });
    assert.equal(cbRes.statusCode, 403);

    // 5. Open redirect via Location header blocked in block mode
    const redirHandler = kova.wrapLambda(async (event) => ({
      statusCode: 302,
      headers: { Location: event.queryStringParameters.next },
      body: '',
    }));
    const redirRes = await redirHandler(
      apigwV2Event({
        routeKey: 'GET /go',
        rawPath: '/go',
        rawQueryString: 'next=https%3A%2F%2Fevil.example%2F',
        queryStringParameters: { next: 'https://evil.example/' },
      }),
      {}
    );
    assert.equal(redirRes.statusCode, 403);

    const rules = new Set(mock.received['/api/findings'].flat().map((f) => f.rule));
    assert.ok(rules.has('reflected-xss'));
    assert.ok(rules.has('insecure-cookie'));
    assert.ok(rules.has('open-redirect'));

    // 6. Non-HTTP event passes through untouched
    const sqsHandler = kova.wrapLambda(async (ev) => ({ count: ev.Records.length }));
    assert.deepEqual(await sqsHandler({ Records: [{ body: 'a' }] }, {}), { count: 1 });
  } finally {
    kova.reset();
    kova.frameworks.lambda.resetReportedRoutes();
    await mock.close();
  }
});

test('zero-code AWS_LAMBDA_EXEC_WRAPPER auto-instruments unmodified CJS Lambda handler', async () => {
  const mock = await startMockCollector();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kova-lambda-node-'));
  try {
    fs.writeFileSync(
      path.join(dir, 'app.js'),
      [
        "'use strict';",
        "const fs = require('node:fs');",
        'exports.handler = async (event) => {',
        "  const name = (event.queryStringParameters && event.queryStringParameters.name) || 'a.txt';",
        '  try {',
        "    return { statusCode: 200, body: fs.readFileSync(`/srv/data/${name}`, 'utf8') };",
        '  } catch (_) {',
        "    return { statusCode: 404, body: 'missing' };",
        '  }',
        '};',
      ].join('\n')
    );

    const runner = path.join(dir, 'invoke.js');
    fs.writeFileSync(
      runner,
      [
        "'use strict';",
        'const path = require("node:path");',
        'const mod = require(path.join(process.env.LAMBDA_TASK_ROOT, "app"));',
        '(async () => {',
        '  const res = await mod.handler({',
        '    version: "2.0",',
        '    routeKey: "GET /files",',
        '    rawPath: "/files",',
        '    rawQueryString: "name=../../etc/passwd",',
        '    queryStringParameters: { name: "../../etc/passwd" },',
        '    headers: { host: "fn.example.com" },',
        '    requestContext: { http: { method: "GET", path: "/files" } },',
        '  }, {});',
        '  process.stdout.write(JSON.stringify(res) + "\\n");',
        '})();',
      ].join('\n')
    );

    const { stdout } = await execFileAsync(WRAPPER_SCRIPT, [process.execPath, runner], {
      env: {
        ...process.env,
        LAMBDA_TASK_ROOT: dir,
        AWS_LAMBDA_FUNCTION_NAME: 'zero-code-node-fn',
        _HANDLER: 'app.handler',
        IAST_COLLECTOR: mock.url,
        IAST_MODE: 'block',
        IAST_QUIET: '1',
        IAST_OUTPUT: '/dev/null',
      },
      encoding: 'utf8',
      timeout: 30000,
    });

    const resp = JSON.parse(stdout.trim().split('\n').pop());
    assert.equal(resp.statusCode, 403);

    const findings = mock.received['/api/findings'].flat();
    assert.ok(
      findings.some(
        (f) =>
          f.rule === 'path-traversal' &&
          f.blocked === true &&
          f.service === 'zero-code-node-fn' &&
          String(f.runtime).includes('(aws-lambda)')
      )
    );
    assert.ok(mock.received['/api/hits'].some((h) => h.service === 'zero-code-node-fn'));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    await mock.close();
  }
});
