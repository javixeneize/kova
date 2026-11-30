'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const zlib = require('node:zlib');

// Install Kova BEFORE requiring Express/Fastify/Koa, just as `--require @kova/agent/register` does!
const kova = require('../src');
kova.install({ quiet: true });

const express = require('express');
const fastify = require('fastify');
const Koa = require('koa');
const KoaRouter = require('@koa/router');

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'kova-fw-test-'));
}

function httpRequest(port, reqPath, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { hostname: '127.0.0.1', port, path: reqPath, method, headers },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            rawBody: Buffer.concat(chunks),
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

async function startMockCollector() {
  const received = { findings: [], routes: [], hits: [] };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      if (req.url === '/api/findings') {
        received.findings.push(...(Array.isArray(parsed) ? parsed : [parsed]));
      } else if (req.url === '/api/routes') {
        received.routes.push(parsed);
      } else if (req.url === '/api/hits') {
        received.hits.push(parsed);
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    received,
    url: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((r) => server.close(r)),
  };
}

test('node:http server detects gzipped/brotli XSS, open redirect, insecure cookie, and blocks with 403', async () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'http.jsonl');
  kova.reset();
  kova.setConfig({ output: out, service: 'raw-http', mode: 'report', quiet: true });

  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://localhost');
    if (u.pathname === '/xss-gzip') {
      const html = `<html><body>Hello ${u.searchParams.get('q') || ''}</body></html>`;
      const gz = zlib.gzipSync(Buffer.from(html, 'utf8'));
      res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Encoding': 'gzip' });
      res.end(gz);
    } else if (u.pathname === '/xss-br') {
      const html = `<html><body>Hi ${u.searchParams.get('q') || ''}</body></html>`;
      const br = zlib.brotliCompressSync(Buffer.from(html, 'utf8'));
      res.writeHead(200, { 'Content-Type': 'text/html', 'Content-Encoding': 'br' });
      res.end(br);
    } else if (u.pathname === '/redir') {
      res.writeHead(302, { Location: u.searchParams.get('next') || '/' });
      res.end();
    } else if (u.pathname === '/cookie') {
      res.writeHead(200, {
        'Content-Type': 'text/plain',
        'Set-Cookie': ['sid=abc123; Path=/', 'old=gone; Max-Age=0; Path=/'],
      });
      res.end('ok');
    } else {
      res.writeHead(404);
      res.end('not found');
    }
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;

  try {
    // Report mode
    const r1 = await httpRequest(port, '/xss-gzip?q=%3Cscript%3Ealert(1)%3C/script%3E');
    assert.equal(r1.status, 200);
    const r2 = await httpRequest(port, '/xss-br?q=%3Cimg%20src=x%20onerror=alert(1)%3E');
    assert.equal(r2.status, 200);
    const r3 = await httpRequest(port, '/redir?next=https://evil.com%5C@127.0.0.1', {
      headers: { Host: `127.0.0.1:${port}` },
    });
    assert.equal(r3.status, 302);
    await httpRequest(port, '/cookie', { headers: { 'X-Forwarded-Proto': 'https' } });

    const findings = kova.sarif.load(out);
    const rules = new Set(findings.map((f) => f.rule));
    assert.ok(rules.has('reflected-xss'), 'expected reflected-xss');
    assert.ok(rules.has('open-redirect'), 'expected open-redirect');
    assert.ok(rules.has('insecure-cookie'), 'expected insecure-cookie');
    // Deletion cookie (Max-Age=0) must NOT be flagged
    assert.equal(
      findings.some((f) => f.rule === 'insecure-cookie' && f.source && f.source.name === 'old'),
      false
    );
    // HTTPS cookie missing HttpOnly, SameSite, and Secure
    const cookieFinding = findings.find((f) => f.rule === 'insecure-cookie');
    assert.ok(cookieFinding.message.includes('Secure'));

    // Block mode: XSS and offsite redirect return 403 (and empty body on HEAD)
    kova.setConfig({ output: out, service: 'raw-http', mode: 'block', quiet: true });
    const b1 = await httpRequest(port, '/xss-gzip?q=%3Cscript%3Ealert(1)%3C/script%3E');
    assert.equal(b1.status, 403);
    const b2 = await httpRequest(port, '/redir?next=https://evil.example/phish', {
      headers: { Host: `127.0.0.1:${port}` },
    });
    assert.equal(b2.status, 403);
    const bHead = await httpRequest(port, '/redir?next=https://evil.example/phish', {
      method: 'HEAD',
      headers: { Host: `127.0.0.1:${port}` },
    });
    assert.equal(bHead.status, 403);
    assert.equal(bHead.rawBody.length, 0);
  } finally {
    await new Promise((r) => server.close(r));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Express: discovers routes, counts hits, blocks exploits even with catch-all error handler', async () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'express.jsonl');
  const collector = await startMockCollector();

  kova.reset();
  kova.setConfig({
    output: out,
    service: 'express-shop',
    collector: collector.url,
    mode: 'block',
    quiet: true,
  });

  const app = express();
  app.use(express.json());

  const api = express.Router();
  api.get('/items/:id', (req, res) => {
    res.json({ id: req.params.id });
  });
  app.use('/api', api);

  app.get('/search', (req, res) => {
    res.type('html').send(`<h1>${req.query.q || ''}</h1>`);
  });

  app.post('/trigger-block', (req, res) => {
    kova.guarded((ctx) =>
      kova.emit(
        ctx,
        {
          rule: 'sql-injection',
          cwe: 89,
          kind: 'exploit',
          confidence: 'high',
          message: 'SQL injection exploit',
        },
        'pg.Client.query',
        `SELECT * FROM u WHERE name='${req.body.name}'`,
        ctx.sources.find((s) => s.name === 'name') || ctx.sources[0]
      )
    );
    res.send('should not reach');
  });

  // Catch-all error handler that tries to swallow errors with 200 OK
  app.use((err, req, res, _next) => {
    res.status(200).send(`swallowed: ${err.message}`);
  });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = server.address().port;

  try {
    const rItem = await httpRequest(port, '/api/items/42');
    assert.equal(rItem.status, 200);
    await httpRequest(port, '/api/items/99');

    // Reflected XSS blocked
    const rXss = await httpRequest(port, '/search?q=%3Cscript%3Ealert(1)%3C/script%3E');
    assert.equal(rXss.status, 403);

    // KovaBlocked thrown inside route is NOT swallowed by catch-all error handler
    const rBlocked = await httpRequest(port, '/trigger-block', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: "' OR '1'='1" }),
    });
    assert.equal(rBlocked.status, 403);
    assert.equal(rBlocked.body.includes('swallowed'), false);

    await kova.coverage.report();
    await kova.sender.flush();

    assert.ok(collector.received.routes.length >= 1);
    const routePaths = collector.received.routes[0].routes.map((r) => `${r.method} ${r.path}`);
    assert.ok(routePaths.includes('GET /api/items/:id'), `got routes: ${routePaths.join(', ')}`);
    assert.ok(routePaths.includes('GET /search'));
    assert.ok(routePaths.includes('POST /trigger-block'));

    const allHits = collector.received.hits.flatMap((h) => h.hits);
    const itemHits = allHits.find((h) => h.method === 'GET' && h.path === '/api/items/:id');
    assert.ok(itemHits, `expected hit for /api/items/:id, got: ${JSON.stringify(allHits)}`);
    assert.equal(itemHits.count, 2);

    const sqli = collector.received.findings.find((f) => f.rule === 'sql-injection');
    assert.ok(sqli);
    assert.equal(sqli.request.framework, 'express');
    assert.equal(sqli.blocked, true);
  } finally {
    await new Promise((r) => server.close(r));
    kova.reset();
    await collector.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Fastify: discovers routes, counts hits, inspects responses, and prevents swallowing KovaBlocked', async () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'fastify.jsonl');
  const collector = await startMockCollector();

  kova.reset();
  kova.setConfig({
    output: out,
    service: 'fastify-api',
    collector: collector.url,
    mode: 'block',
    quiet: true,
  });

  const app = fastify({ logger: false });

  // Custom error handler that attempts to return 200 for every error
  app.setErrorHandler((err, req, reply) => {
    reply.code(200).send({ swallowed: err.message });
  });

  app.get('/users/:id', async (req) => ({ user: req.params.id }));
  app.get('/xss', async (req, reply) => {
    reply.type('text/html').send(`<div>${req.query.name || ''}</div>`);
  });
  app.get('/go', async (req, reply) => {
    reply.redirect(req.query.to || '/');
  });
  app.post('/attack', async (req) => {
    kova.guarded((ctx) =>
      kova.emit(
        ctx,
        {
          rule: 'command-injection',
          cwe: 78,
          kind: 'exploit',
          confidence: 'high',
          message: 'Command injection exploit',
        },
        'child_process.exec',
        `echo ${req.body.cmd}`,
        ctx.sources.find((s) => s.name === 'cmd') || ctx.sources[0]
      )
    );
    return { ok: true };
  });

  await app.listen({ port: 0, host: '127.0.0.1' });
  const port = app.server.address().port;

  try {
    const rOk = await httpRequest(port, '/users/7');
    assert.equal(rOk.status, 200);

    const rXss = await httpRequest(port, '/xss?name=%3Csvg%20onload=alert(1)%3E');
    assert.equal(rXss.status, 403);

    const rRedir = await httpRequest(port, '/go?to=javascript:alert(1)');
    assert.equal(rRedir.status, 403);

    const rAttack = await httpRequest(port, '/attack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cmd: '; id' }),
    });
    assert.equal(rAttack.status, 403);
    assert.equal(rAttack.body.includes('swallowed'), false);

    await kova.coverage.report();
    await kova.sender.flush();

    assert.ok(collector.received.routes.length >= 1);
    const routePaths = collector.received.routes[0].routes.map((r) => `${r.method} ${r.path}`);
    assert.ok(routePaths.includes('GET /users/:id'), `got: ${routePaths.join(', ')}`);
    assert.ok(routePaths.includes('POST /attack'));

    const allHits = collector.received.hits.flatMap((h) => h.hits);
    assert.ok(allHits.some((h) => h.method === 'GET' && h.path === '/users/:id' && h.count === 1));

    const cmdFinding = collector.received.findings.find((f) => f.rule === 'command-injection');
    assert.ok(cmdFinding);
    assert.equal(cmdFinding.request.framework, 'fastify');
    assert.equal(cmdFinding.blocked, true);
  } finally {
    await app.close();
    kova.reset();
    await collector.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Koa + @koa/router: discovers routes, counts hits, and blocks exploits even with try/catch middleware', async () => {
  const dir = makeTempDir();
  const out = path.join(dir, 'koa.jsonl');
  const collector = await startMockCollector();

  kova.reset();
  kova.setConfig({
    output: out,
    service: 'koa-svc',
    collector: collector.url,
    mode: 'block',
    quiet: true,
  });

  const app = new Koa();
  const router = new KoaRouter();

  // User middleware that tries to swallow any thrown error
  app.use(async (ctx, next) => {
    try {
      await next();
    } catch (e) {
      ctx.status = 200;
      ctx.body = `caught: ${e.message}`;
    }
  });

  router.get('/orders/:id', (ctx) => {
    ctx.body = { order: ctx.params.id };
  });

  router.get('/danger', (ctx) => {
    kova.guarded((kCtx) =>
      kova.emit(
        kCtx,
        {
          rule: 'path-traversal',
          cwe: 22,
          kind: 'exploit',
          confidence: 'high',
          message: 'Path traversal exploit',
        },
        'fs.readFile',
        `/data/${ctx.query.f}`,
        kCtx.sources[0]
      )
    );
    ctx.body = 'ok';
  });

  app.use(router.routes());

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = server.address().port;

  try {
    const rOrder = await httpRequest(port, '/orders/123');
    assert.equal(rOrder.status, 200);

    const rDanger = await httpRequest(port, '/danger?f=../../etc/passwd');
    assert.equal(rDanger.status, 403);
    assert.equal(rDanger.body.includes('caught'), false);

    await kova.coverage.report();
    await kova.sender.flush();

    assert.ok(collector.received.routes.length >= 1);
    const routePaths = collector.received.routes[0].routes.map((r) => `${r.method} ${r.path}`);
    assert.ok(routePaths.includes('GET /orders/:id'));
    assert.ok(routePaths.includes('GET /danger'));

    const allHits = collector.received.hits.flatMap((h) => h.hits);
    assert.ok(allHits.some((h) => h.method === 'GET' && h.path === '/orders/:id' && h.count === 1));
  } finally {
    await new Promise((r) => server.close(r));
    kova.reset();
    await collector.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
