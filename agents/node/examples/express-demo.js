'use strict';

/**
 * Intentionally vulnerable Express demo app for Kova IAST + RASP.
 * Notice there are ZERO Kova imports here — launch it with `kova-node`:
 *
 *   kova-node --collector http://localhost:8800 --service express-demo -- \
 *     node examples/express-demo.js "GET /file?name=hello.txt" "GET /file?name=../secret.txt"
 *
 * Or start it as a long-running HTTP server:
 *
 *   kova-node --collector http://localhost:8800 --service express-demo -- \
 *     node examples/express-demo.js
 */
const cp = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const vm = require('node:vm');
const express = require('express');

const app = express();
app.use(express.json());

app.get('/health', (_req, res) => {
  res.json({ ok: true });
});

app.get('/file', (req, res) => {
  const name = String(req.query.name || 'hello.txt');
  const fullPath = path.join(__dirname, name);
  try {
    const content = fs.readFileSync(fullPath, 'utf8');
    res.type('text/plain').send(content.slice(0, 120));
  } catch (err) {
    if (err && err.isKovaBlocked) throw err;
    res.status(404).send('file not found');
  }
});

app.get('/ping', (req, res) => {
  const host = String(req.query.host || 'localhost');
  const out = cp.execSync(`echo ping ${host}`, { encoding: 'utf8' });
  res.type('text/plain').send(out);
});

app.get('/arg', (req, res) => {
  const target = String(req.query.target || 'README.md');
  const result = cp.spawnSync('echo', [target], { encoding: 'utf8' });
  res.type('text/plain').send(result.stdout || '');
});

app.get('/fetch', async (req, res) => {
  const target = String(req.query.url || 'https://example.invalid/');
  try {
    const resp = await fetch(target, { signal: AbortSignal.timeout(400) });
    res.status(resp.status).send('fetched');
  } catch (err) {
    if (err && err.isKovaBlocked) throw err;
    res.status(502).send('upstream unreachable');
  }
});

app.get('/calc', (req, res) => {
  const expr = String(req.query.expr || '1+1');
  const val = vm.runInNewContext(`(${expr})`, {});
  res.json({ result: val });
});

app.get('/hash', (req, res) => {
  const secret = String(req.query.secret || 'default123');
  const digest = crypto.createHash('md5').update(secret).digest('hex');
  res.json({ md5: digest });
});

app.get('/greet', (req, res) => {
  const name = String(req.query.name || 'world');
  res.type('text/html').send(`<html><body><h1>Hello ${name}</h1></body></html>`);
});

app.get('/redirect', (req, res) => {
  const next = String(req.query.next || '/health');
  res.redirect(next);
});

app.get('/cookie', (_req, res) => {
  res.setHeader('Set-Cookie', 'session_id=demo-token-12345; Path=/');
  res.send('cookie set');
});

function sendOne(port, spec) {
  const parts = spec.trim().split(/\s+/);
  const method = parts.length > 1 ? parts[0].toUpperCase() : 'GET';
  const targetPath = parts.length > 1 ? parts[1] : parts[0];
  return new Promise((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path: targetPath, method }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        resolve({
          spec,
          status: res.statusCode,
          body: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  const specs = process.argv.slice(2);
  const port = specs.length > 0 ? 0 : Number(process.env.PORT || 3000);
  const server = await new Promise((resolve) => {
    const s = app.listen(port, '127.0.0.1', () => resolve(s));
  });
  const actualPort = server.address().port;

  if (specs.length === 0) {
    console.log(`Express demo listening on http://127.0.0.1:${actualPort}`);
    return;
  }

  try {
    for (const spec of specs) {
      const result = await sendOne(actualPort, spec);
      console.log(`${result.status} ${result.spec}`);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
