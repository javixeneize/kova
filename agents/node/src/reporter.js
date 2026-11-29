'use strict';

const fs = require('node:fs');
const path = require('node:path');
const frames = require('./frames');
const log = require('./log');
const sender = require('./sender');

const MAX_SEEN = 10_000;
const CTRL_RE = /[\x00-\x1f\x7f-\x9f]+/g;

const seen = new Set();
let total = 0;

function cleanLog(value) {
  return String(value === undefined || value === null ? '' : value).replace(CTRL_RE, ' ');
}

function findingKey(finding) {
  const location = (finding && finding.location) || {};
  const source = (finding && finding.source) || {};
  return JSON.stringify([
    finding && finding.rule,
    finding && finding.kind,
    location.file || '',
    location.function || '',
    finding && finding.sink,
    source.origin || '',
    source.name || '',
  ]);
}

function describe(finding) {
  const location = (finding && finding.location) || {};
  const source = (finding && finding.source) || {};
  const kind = finding && finding.kind === 'exploit' ? 'attack' : finding && finding.kind;
  const sev = cleanLog((finding && finding.severity) || '?').toUpperCase().padEnd(8);
  const locFile = cleanLog(frames.displayPath(location.file || '?'));
  const line = cleanLog(location.line !== undefined ? location.line : '?');
  let text = `${sev} ${cleanLog(finding && finding.rule)} (${cleanLog(kind)}) at ${locFile}:${line}: ${cleanLog(source.origin)} '${cleanLog(source.name)}' reached ${cleanLog(finding && finding.sink)}`;
  if (finding && finding.blocked) {
    text += ' [blocked]';
  }
  return text;
}

function appendJsonl(outputPath, finding) {
  try {
    const dir = path.dirname(outputPath);
    if (dir) fs.mkdirSync(dir, { recursive: true });
    fs.appendFileSync(outputPath, `${JSON.stringify(finding)}\n`, 'utf8');
  } catch (err) {
    log.debug(`could not write finding to ${outputPath}`, err);
  }
}

function record(finding, outputPath, { quiet = false, location = null, repeat = true } = {}) {
  if (location) {
    finding.location = {
      file: location.file || '?',
      relative: location.relative || frames.displayPath(location.file || '?'),
      line: location.line || 0,
      function: location.function || '?',
    };
    finding.stack = [];
  } else {
    const captured = frames.appLocation();
    finding.location = captured.location;
    finding.stack = captured.stack;
  }
  finding.time = new Date().toISOString();
  finding.pid = process.pid;

  const k = findingKey(finding);
  const isNew = !seen.has(k);
  if (isNew) {
    if (seen.size >= MAX_SEEN) {
      const oldest = seen.values().next().value;
      seen.delete(oldest);
    }
    seen.add(k);
    total += 1;
  }

  if (isNew || repeat) {
    sender.send(finding);
  }
  if (isNew) {
    if (outputPath) {
      appendJsonl(outputPath, finding);
    }
    if (!quiet) {
      log.info(describe(finding));
    }
  }
  return isNew;
}

function reset() {
  seen.clear();
  total = 0;
}

function count() {
  return total;
}

module.exports = {
  findingKey,
  describe,
  record,
  reset,
  count,
};
