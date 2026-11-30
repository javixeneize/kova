'use strict';

/**
 * Intentionally vulnerable Fastify demo app for Kova IAST + RASP (zero Kova imports).
 *
 *   kova-node --collector http://localhost:8800 --service fastify-demo -- \
 *     node examples/fastify-demo.js "GET /users/42" "GET /greet?name=<script>alert(1)</script>"
 */
const cp = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const fastify = require('fastify');

const app = fastify({ logger: false });

app.get('/users/:id', async (req) => ({ id: req.params.id }));

app.get('/file', async (req, reply) => {
  const name = String(req.query.name || 'hello.txt');
  const fullPath = path.join(__dirname, name);
  try {
    return fs.readFileSync(fullPath, 'utf8').slice(0, 120);
  } catch (err) {
    if (err && err.isKovaBlocked) throw err;
    reply.code(404);
    return { error: 'not found' };
  }
});

app.get('/exec', async (req) => {
  const msg = String(req.query.msg || 'ok');
  return { out: cp.execSync(`echo ${msg}`, { encoding: 'utf8' }) };
});

app.get('/hash', async (req) => {
  const pw = String(req.query.password || 'demo1234');
  return { sha1: crypto.createHash('sha1').update(pw).digest('hex') };
});

app.get('/greet', async (req, reply) => {
  const name = String(req.query.name || 'guest');
  reply.type('text/html');
  return `<html><body>Hi ${name}</body></html>`;
});

app.get('/redirect', async (req, reply) => {
  const to = String(req.query.to || '/users/1');
  return reply.redirect(to);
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
        resolve({ spec, status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') });
      });
    });
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  const specs = process.argv.slice(2);
  const port = specs.length > 0 ? 0 : Number(process.env.PORT || 3001);
  await app.listen({ port, host: '127.0.0.1' });
  const actualPort = app.server.address().port;

  if (specs.length === 0) {
    console.log(`Fastify demo listening on http://127.0.0.1:${actualPort}`);
    return;
  }

  try {
    for (const spec of specs) {
      const result = await sendOne(actualPort, spec);
      console.log(`${result.status} ${result.spec}`);
    }
  } finally {
    await app.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
