'use strict';

const path = require('node:path');

const MODES = new Set(['report', 'block']);

function parseFlag(name, fallback, env = process.env) {
  const raw = env[name];
  if (raw === undefined || !String(raw).trim()) {
    return fallback;
  }
  return ['1', 'true', 'yes', 'on'].includes(String(raw).trim().toLowerCase());
}

function parseNumber(name, fallback, env = process.env) {
  const raw = env[name];
  if (raw === undefined || !String(raw).trim()) {
    return fallback;
  }
  const n = Number.parseInt(String(raw).trim(), 10);
  return Number.isNaN(n) ? fallback : n;
}

function parseList(raw) {
  if (raw instanceof Set) {
    return new Set([...raw].map((v) => String(v).trim()).filter(Boolean));
  }
  if (Array.isArray(raw)) {
    return new Set(raw.map((v) => String(v).trim()).filter(Boolean));
  }
  if (typeof raw === 'string') {
    return new Set(raw.split(',').map((v) => v.trim()).filter(Boolean));
  }
  return new Set();
}

const KNOWN_KEYS = new Set([
  'enabled',
  'mode',
  'output',
  'service',
  'minLength',
  'quiet',
  'launched',
  'collector',
  'token',
  'disabled',
  'appPackages',
]);

class Config {
  constructor(opts = {}) {
    this.enabled = opts.enabled !== undefined ? Boolean(opts.enabled) : true;
    const rawMode = String(opts.mode || 'report').trim().toLowerCase();
    this.mode = MODES.has(rawMode) ? rawMode : 'report';
    const rawOut = String(opts.output || '').trim() || 'iast-findings.jsonl';
    this.output = path.resolve(rawOut);
    this.service = String(opts.service || '').trim();
    const minLen = Number.parseInt(opts.minLength !== undefined ? opts.minLength : 3, 10);
    this.minLength = Math.max(1, Number.isNaN(minLen) ? 3 : minLen);
    this.quiet = Boolean(opts.quiet);
    this.launched = Boolean(opts.launched);
    this.collector = String(opts.collector || '').trim();
    this.token = String(opts.token || '').trim();
    this.disabled = parseList(opts.disabled);
    this.appPackages = parseList(opts.appPackages);
  }

  static fromEnv(overrides = {}, env = process.env) {
    for (const k of Object.keys(overrides)) {
      if (!KNOWN_KEYS.has(k)) {
        throw new TypeError(`unknown setting: ${k}`);
      }
    }
    return new Config({
      enabled: parseFlag('IAST_ENABLED', true, env),
      mode: env.IAST_MODE || 'report',
      output: env.IAST_OUTPUT || 'iast-findings.jsonl',
      service: env.IAST_SERVICE || '',
      minLength: parseNumber('IAST_MIN_LENGTH', 3, env),
      quiet: parseFlag('IAST_QUIET', false, env),
      launched: parseFlag('IAST_LAUNCHER', false, env),
      collector: env.IAST_COLLECTOR || '',
      token: env.IAST_TOKEN || '',
      disabled: env.IAST_DISABLE || '',
      appPackages: env.IAST_APP_PACKAGES || '',
      ...overrides,
    });
  }
}

module.exports = { Config, MODES };
