'use strict';

const os = require('node:os');
const path = require('node:path');

const MODES = new Set(['report', 'block']);
const DEFAULT_FLUSH_TIMEOUT_MS = 1500;
const MIN_FLUSH_TIMEOUT_MS = 50;
const MAX_FLUSH_TIMEOUT_MS = 10000;
const DEFAULT_POLICY_POLL_SECONDS = 30;
const MAX_POLICY_POLL_SECONDS = 3600;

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

function clampPollSeconds(value) {
  const n = Number.parseInt(value, 10);
  if (Number.isNaN(n) || n <= 0) return 0;
  return Math.min(MAX_POLICY_POLL_SECONDS, n);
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

function parseRuleSet(raw) {
  const items = parseList(raw);
  const out = new Set();
  for (const item of items) {
    const lowered = item.toLowerCase();
    if (lowered) out.add(lowered);
  }
  return out;
}

function parsePathList(raw) {
  let items = [];
  if (raw instanceof Set || Array.isArray(raw)) {
    items = [...raw];
  } else if (typeof raw === 'string') {
    items = raw.split(',');
  }
  const out = [];
  const seen = new Set();
  for (const item of items) {
    let pat = String(item || '').trim();
    if (!pat) continue;
    if (!pat.startsWith('/') && !pat.startsWith('*')) {
      pat = `/${pat}`;
    }
    if (!seen.has(pat)) {
      seen.add(pat);
      out.push(pat);
    }
  }
  return out;
}

function cleanEnvTag(raw) {
  const text = String(raw || '').trim().toLowerCase();
  if (!text) return '';
  return text.replace(/[^a-z0-9._-]/g, '').slice(0, 40);
}

function cleanReleaseTag(raw) {
  const text = String(raw || '').trim();
  if (!text) return '';
  return text.replace(/[\x00-\x1f\x7f]/g, '').slice(0, 80);
}

/**
 * Linear-time wildcard ('*') glob match without regex backtracking (ReDoS-safe).
 */
function globMatch(pattern, text) {
  let p = 0;
  let t = 0;
  let star = -1;
  let match = 0;
  const plen = pattern.length;
  const tlen = text.length;
  while (t < tlen) {
    if (p < plen && pattern.charCodeAt(p) === text.charCodeAt(t)) {
      p += 1;
      t += 1;
    } else if (p < plen && pattern.charCodeAt(p) === 42 /* '*' */) {
      star = p;
      match = t;
      p += 1;
    } else if (star !== -1) {
      p = star + 1;
      match += 1;
      t = match;
    } else {
      return false;
    }
  }
  while (p < plen && pattern.charCodeAt(p) === 42) {
    p += 1;
  }
  return p === plen;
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
  'blockRules',
  'unblockRules',
  'excludePaths',
  'environment',
  'release',
  'policyPollSeconds',
  'appPackages',
  'flushOnRequest',
  'flushTimeoutMs',
  'cbomEnabled',
  'cbomOutput',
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
    this.disabled = parseRuleSet(opts.disabled);
    this.blockRules = parseRuleSet(opts.blockRules);
    this.unblockRules = parseRuleSet(opts.unblockRules);
    this.excludePaths = parsePathList(opts.excludePaths);
    this.environment = cleanEnvTag(opts.environment);
    this.release = cleanReleaseTag(opts.release);
    this.policyPollSeconds = clampPollSeconds(
      opts.policyPollSeconds !== undefined ? opts.policyPollSeconds : DEFAULT_POLICY_POLL_SECONDS
    );
    this.appPackages = parseList(opts.appPackages);
    this.flushOnRequest = Boolean(opts.flushOnRequest);
    this.flushTimeoutMs = clampFlushTimeout(
      opts.flushTimeoutMs !== undefined ? opts.flushTimeoutMs : DEFAULT_FLUSH_TIMEOUT_MS
    );
    this.cbomEnabled = opts.cbomEnabled !== undefined ? Boolean(opts.cbomEnabled) : true;
    const rawCbom = String(opts.cbomOutput || '').trim();
    this.cbomOutput = !rawCbom || rawCbom === '/dev/null' ? rawCbom : path.resolve(rawCbom);
  }

  /**
   * True when a finding must be blocked. In block mode, ALL blockable exploit rules are blocked
   * by default unless listed in `unblockRules` (or narrowed by a non-empty `blockRules` allowlist).
   */
  shouldBlock(ruleName, kind, blockable = true) {
    if (!blockable || kind !== 'exploit') return false;
    if (this.mode !== 'block') return false;
    const name = String(ruleName || '').trim().toLowerCase();
    if (!name || this.disabled.has(name) || this.unblockRules.has(name)) return false;
    if (this.blockRules.size > 0) return this.blockRules.has(name);
    return true;
  }

  isPathExcluded(reqPath) {
    if (!this.excludePaths || this.excludePaths.length === 0) return false;
    const raw = String(reqPath || '/');
    const q = raw.indexOf('?');
    const clean = (q >= 0 ? raw.slice(0, q) : raw) || '/';
    for (const pat of this.excludePaths) {
      if (globMatch(pat, clean)) return true;
    }
    return false;
  }

  shouldInspectPath(reqPath) {
    return this.enabled && !this.isPathExcluded(reqPath);
  }

  /**
   * Overlay non-null live policy fields onto this (baseline) Config.
   */
  withPolicy(policy) {
    if (!policy || typeof policy !== 'object') return this;
    const next = {
      enabled: this.enabled,
      mode: this.mode,
      output: this.output,
      service: this.service,
      minLength: this.minLength,
      quiet: this.quiet,
      launched: this.launched,
      collector: this.collector,
      token: this.token,
      disabled: this.disabled,
      blockRules: this.blockRules,
      unblockRules: this.unblockRules,
      excludePaths: this.excludePaths,
      environment: this.environment,
      release: this.release,
      policyPollSeconds: this.policyPollSeconds,
      appPackages: this.appPackages,
      flushOnRequest: this.flushOnRequest,
      flushTimeoutMs: this.flushTimeoutMs,
      cbomEnabled: this.cbomEnabled,
      cbomOutput: this.cbomOutput,
    };
    if (typeof policy.enabled === 'boolean') {
      next.enabled = policy.enabled;
    }
    if (typeof policy.mode === 'string') {
      const m = policy.mode.trim().toLowerCase();
      if (MODES.has(m)) next.mode = m;
    }
    if (policy.block_rules !== null && policy.block_rules !== undefined) {
      next.blockRules = parseRuleSet(policy.block_rules);
    }
    if (policy.unblock_rules !== null && policy.unblock_rules !== undefined) {
      next.unblockRules = parseRuleSet(policy.unblock_rules);
    }
    if (policy.disabled_rules !== null && policy.disabled_rules !== undefined) {
      next.disabled = parseRuleSet(policy.disabled_rules);
    }
    if (policy.exclude_paths !== null && policy.exclude_paths !== undefined) {
      next.excludePaths = parsePathList(policy.exclude_paths);
    }
    return new Config(next);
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
    const defaultPoll = serverless ? 0 : DEFAULT_POLICY_POLL_SECONDS;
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
      blockRules: env.IAST_BLOCK_RULES || '',
      unblockRules: env.IAST_UNBLOCK_RULES || '',
      excludePaths: env.IAST_EXCLUDE_PATHS || '',
      environment: env.IAST_ENV || '',
      release: env.IAST_RELEASE || '',
      policyPollSeconds: parseNumber('IAST_POLICY_POLL_SECONDS', defaultPoll, env),
      appPackages: env.IAST_APP_PACKAGES || '',
      flushOnRequest: parseFlag('IAST_FLUSH_ON_REQUEST', serverless, env),
      flushTimeoutMs: parseNumber('IAST_FLUSH_TIMEOUT_MS', DEFAULT_FLUSH_TIMEOUT_MS, env),
      cbomEnabled: parseFlag('IAST_CBOM', true, env),
      cbomOutput: env.IAST_CBOM_OUTPUT || '',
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
  DEFAULT_POLICY_POLL_SECONDS,
  MAX_POLICY_POLL_SECONDS,
  detectServerlessPlatform,
  isServerless,
  serverlessServiceName,
  globMatch,
};
