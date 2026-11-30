'use strict';

const os = require('node:os');
const path = require('node:path');

const MODES = new Set(['report', 'block']);
const DEFAULT_FLUSH_TIMEOUT_MS = 1500;
const MIN_FLUSH_TIMEOUT_MS = 50;
const MAX_FLUSH_TIMEOUT_MS = 10000;

function detectServerlessPlatform(env = process.env) {
  const source = env || process.env;
  if (String(source.AWS_LAMBDA_FUNCTION_NAME || '').trim()) {
    return 'aws-lambda';
  }
  if (String(source.FUNCTION_TARGET || '').trim()) {
    return 'gcp-functions';
  }
  if (String(source.K_SERVICE || '').trim()) {
    if (String(source.FUNCTION_SIGNATURE_TYPE || '').trim()) {
      return 'gcp-functions';
    }
    return 'gcp-cloud-run';
  }
  if (String(source.FUNCTIONS_WORKER_RUNTIME || '').trim()) {
    return 'azure-functions';
  }
  return '';
}

function isServerless(env = process.env) {
  return Boolean(detectServerlessPlatform(env));
}

function serverlessServiceName(env = process.env) {
  const source = env || process.env;
  for (const key of ['AWS_LAMBDA_FUNCTION_NAME', 'K_SERVICE', 'FUNCTION_TARGET']) {
    const value = String(source[key] || '').trim();
    if (value) return value;
  }
  if (String(source.FUNCTIONS_WORKER_RUNTIME || '').trim()) {
    const site = String(source.WEBSITE_SITE_NAME || '').trim();
    if (site) return site;
  }
  return '';
}

function clampFlushTimeout(value) {
  const n = Number.parseInt(value, 10);
  const resolved = Number.isNaN(n) ? DEFAULT_FLUSH_TIMEOUT_MS : n;
  return Math.max(MIN_FLUSH_TIMEOUT_MS, Math.min(MAX_FLUSH_TIMEOUT_MS, resolved));
}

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
  'flushOnRequest',
  'flushTimeoutMs',
]);

class Config {
  constructor(opts = {}) {
    this.enabled = opts.enabled !== undefined ? Boolean(opts.enabled) : true;
    const rawMode = String(opts.mode || 'report').trim().toLowerCase();
    this.mode = MODES.has(rawMode) ? rawMode : 'report';
    const rawOut = String(opts.output || '').trim() || 'iast-findings.jsonl';
    this.output = rawOut === '/dev/null' ? rawOut : path.resolve(rawOut);
    this.service = String(opts.service || '').trim();
    const minLen = Number.parseInt(opts.minLength !== undefined ? opts.minLength : 3, 10);
    this.minLength = Math.max(1, Number.isNaN(minLen) ? 3 : minLen);
    this.quiet = Boolean(opts.quiet);
    this.launched = Boolean(opts.launched);
    this.collector = String(opts.collector || '').trim();
    this.token = String(opts.token || '').trim();
    this.disabled = parseList(opts.disabled);
    this.appPackages = parseList(opts.appPackages);
    this.flushOnRequest = Boolean(opts.flushOnRequest);
    this.flushTimeoutMs = clampFlushTimeout(
      opts.flushTimeoutMs !== undefined ? opts.flushTimeoutMs : DEFAULT_FLUSH_TIMEOUT_MS
    );
  }

  static fromEnv(overrides = {}, env = process.env) {
    for (const k of Object.keys(overrides)) {
      if (!KNOWN_KEYS.has(k)) {
        throw new TypeError(`unknown setting: ${k}`);
      }
    }
    const serverless = isServerless(env);
    const defaultOutput = serverless
      ? path.join(os.tmpdir(), 'iast-findings.jsonl')
      : 'iast-findings.jsonl';
    const rawOutput = String(env.IAST_OUTPUT || '').trim() || defaultOutput;
    const rawService = String(env.IAST_SERVICE || '').trim() || serverlessServiceName(env);
    return new Config({
      enabled: parseFlag('IAST_ENABLED', true, env),
      mode: env.IAST_MODE || 'report',
      output: rawOutput,
      service: rawService,
      minLength: parseNumber('IAST_MIN_LENGTH', 3, env),
      quiet: parseFlag('IAST_QUIET', false, env),
      launched: parseFlag('IAST_LAUNCHER', false, env),
      collector: env.IAST_COLLECTOR || '',
      token: env.IAST_TOKEN || '',
      disabled: env.IAST_DISABLE || '',
      appPackages: env.IAST_APP_PACKAGES || '',
      flushOnRequest: parseFlag('IAST_FLUSH_ON_REQUEST', serverless, env),
      flushTimeoutMs: parseNumber('IAST_FLUSH_TIMEOUT_MS', DEFAULT_FLUSH_TIMEOUT_MS, env),
      ...overrides,
    });
  }
}

module.exports = {
  Config,
  MODES,
  DEFAULT_FLUSH_TIMEOUT_MS,
  MIN_FLUSH_TIMEOUT_MS,
  MAX_FLUSH_TIMEOUT_MS,
  detectServerlessPlatform,
  isServerless,
  serverlessServiceName,
};
