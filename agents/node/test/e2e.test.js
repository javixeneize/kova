'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const KOVA_NODE = path.resolve(__dirname, '..', 'bin', 'kova-node.js');
const EXPRESS_DEMO = path.resolve(__dirname, '..', 'examples', 'express-demo.js');
const FASTIFY_DEMO = path.resolve(__dirname, '..', 'examples', 'fastify-demo.js');

function runCmd(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => err.push(c));
    child.on('error', reject);
    child.on('close', (status) => {
      resolve({
        status,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    });
  });
}

async function startCollector() {
  const data = { findings: [], routes: [], hits: [] };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
      if (req.url === '/api/findings') data.findings.push(...(Array.isArray(body) ? body : [body]));
      if (req.url === '/api/routes') data.routes.push(body);
      if (req.url === '/api/hits') data.hits.push(body);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return {
    data,
    url: `http://127.0.0.1:${server.address().port}`,
    close: () => new Promise((r) => server.close(r)),
  };
}

test('E2E: kova-node runs unmodified Express demo in report & block modes with SARIF & collector', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kova-e2e-express-'));
  const outReport = path.join(dir, 'report.jsonl');
  const sarifReport = path.join(dir, 'report.sarif');
  const outBlock = path.join(dir, 'block.jsonl');
  const sarifBlock = path.join(dir, 'block.sarif');
  const collector = await startCollector();

  try {
    // 1. Report mode + --fail-on high
    const resReport = await runCmd(
      process.execPath,
      [
        KOVA_NODE,
        '--collector',
        collector.url,
        '--service',
        'express-demo',
        '--output',
        outReport,
        '--sarif',
        sarifReport,
        '--fail-on',
        'high',
        '--',
        process.execPath,
        EXPRESS_DEMO,
        'GET /file?name=express-demo.js',
        'GET /file?name=../../etc/passwd',
        'GET /ping?host=localhost;id',
        'GET /fetch?url=http://169.254.169.254/latest/meta-data/',
        'GET /greet?name=%3Cscript%3Ealert(1)%3C/script%3E',
        'GET /redirect?next=https://evil.example/phish',
        'GET /hash?secret=topsecretpassword',
        'GET /cookie',
      ]
    );

    assert.equal(resReport.status, 1, `expected --fail-on high exit 1, stderr:\n${resReport.stderr}`);
    const sarifDoc = JSON.parse(fs.readFileSync(sarifReport, 'utf8'));
    assert.equal(sarifDoc.version, '2.1.0');
    assert.equal(sarifDoc.runs[0].tool.driver.name, 'kova');

    const rulesFound = new Set(sarifDoc.runs[0].results.map((r) => r.ruleId));
    for (const expectedRule of [
      'path-traversal',
      'command-injection',
      'ssrf',
      'reflected-xss',
      'open-redirect',
      'weak-hash',
      'insecure-cookie',
    ]) {
      assert.ok(rulesFound.has(expectedRule), `missing rule ${expectedRule}, got: ${[...rulesFound].join(', ')}`);
    }

    // Collector received routes, hits, and findings with language=nodejs
    assert.ok(collector.data.routes.length >= 1);
    assert.equal(collector.data.routes[0].language, 'nodejs');
    assert.equal(collector.data.routes[0].framework, 'express');
    assert.ok(collector.data.findings.length >= 7);
    assert.ok(collector.data.findings.every((f) => f.language === 'nodejs'));
    assert.ok(collector.data.hits.length >= 1);

    // 2. Block mode: attacks return HTTP 403 while harmless /file returns 200
    const resBlock = await runCmd(
      process.execPath,
      [
        KOVA_NODE,
        '--mode',
        'block',
        '--service',
        'express-demo',
        '--output',
        outBlock,
        '--sarif',
        sarifBlock,
        '--',
        process.execPath,
        EXPRESS_DEMO,
        'GET /file?name=express-demo.js',
        'GET /file?name=../../etc/passwd',
        'GET /ping?host=localhost;id',
        'GET /greet?name=%3Cscript%3Ealert(1)%3C/script%3E',
        'GET /redirect?next=https://evil.example/phish',
      ]
    );

    assert.equal(resBlock.status, 0, `expected exit 0, stderr:\n${resBlock.stderr}`);
    assert.ok(resBlock.stdout.includes('200 GET /file?name=express-demo.js'), resBlock.stdout);
    assert.ok(resBlock.stdout.includes('403 GET /file?name=../../etc/passwd'), resBlock.stdout);
    assert.ok(resBlock.stdout.includes('403 GET /ping?host=localhost;id'), resBlock.stdout);
    assert.ok(resBlock.stdout.includes('403 GET /greet?name=%3Cscript%3Ealert(1)%3C/script%3E'), resBlock.stdout);
    assert.ok(resBlock.stdout.includes('403 GET /redirect?next=https://evil.example/phish'), resBlock.stdout);

    const blockLines = fs
      .readFileSync(outBlock, 'utf8')
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l));
    assert.ok(blockLines.filter((f) => f.blocked === true).length >= 4);
  } finally {
    await collector.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('E2E: kova-node runs unmodified Fastify demo in block mode and uploads routes/hits', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'kova-e2e-fastify-'));
  const out = path.join(dir, 'fastify.jsonl');
  const sarifOut = path.join(dir, 'fastify.sarif');
  const collector = await startCollector();

  try {
    const res = await runCmd(
      process.execPath,
      [
        KOVA_NODE,
        '--mode',
        'block',
        '--collector',
        collector.url,
        '--service',
        'fastify-demo',
        '--output',
        out,
        '--sarif',
        sarifOut,
        '--',
        process.execPath,
        FASTIFY_DEMO,
        'GET /users/42',
        'GET /file?name=../../etc/passwd',
        'GET /exec?msg=hello;id',
        'GET /greet?name=%3Csvg%20onload=alert(1)%3E',
        'GET /redirect?to=https://evil.example/',
      ]
    );

    assert.equal(res.status, 0, res.stderr);
    assert.ok(res.stdout.includes('200 GET /users/42'), res.stdout);
    assert.ok(res.stdout.includes('403 GET /file?name=../../etc/passwd'), res.stdout);
    assert.ok(res.stdout.includes('403 GET /exec?msg=hello;id'), res.stdout);
    assert.ok(res.stdout.includes('403 GET /greet?name=%3Csvg%20onload=alert(1)%3E'), res.stdout);
    assert.ok(res.stdout.includes('403 GET /redirect?to=https://evil.example/'), res.stdout);

    assert.ok(collector.data.routes.length >= 1);
    assert.equal(collector.data.routes[0].framework, 'fastify');
    assert.equal(collector.data.routes[0].language, 'nodejs');
    const allHits = collector.data.hits.flatMap((h) => h.hits);
    assert.ok(allHits.some((h) => h.path === '/users/:id' && h.count === 1));
  } finally {
    await collector.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
