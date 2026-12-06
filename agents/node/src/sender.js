'use strict';

const http = require('node:http');
const https = require('node:https');
const { URL } = require('node:url');
const identity = require('./identity');
const log = require('./log');
const { guard } = require('./context');

const MAX_BATCH = 50;
const MAX_QUEUE = 1000;
const MAX_RESPONSE_BYTES = 65536;
const REQUEST_TIMEOUT_MS = 5000;
const FLUSH_INTERVAL_MS = 150;

let baseUrl = null;
let token = '';
let environment = '';
let release = '';
let requestTimeoutMs = REQUEST_TIMEOUT_MS;
let queue = [];
let flushTimer = null;
let inFlight = new Set();
let routePromises = new Set();
let hitsUnsupported = false;
let cryptoUnsupported = false;
let exitHooked = false;

function effectiveTimeout(timeoutMs) {
  const raw = timeoutMs !== null && timeoutMs !== undefined ? Number(timeoutMs) : requestTimeoutMs;
  if (!Number.isFinite(raw)) return requestTimeoutMs;
  return Math.max(50, Math.min(REQUEST_TIMEOUT_MS, Math.floor(raw)));
}

function validateCollectorUrl(raw) {
  const cleaned = String(raw || '').trim();
  let parsed;
  try {
    parsed = new URL(cleaned);
  } catch (_) {
    throw new Error(`collector URL must be http:// or https:// (got ${JSON.stringify(raw)})`);
  }
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.host) {
    throw new Error(`collector URL must be http:// or https:// (got ${JSON.stringify(raw)})`);
  }
  return cleaned.replace(/\/+$/, '');
}

function findingsEndpoint(collector) {
  return `${validateCollectorUrl(collector)}/api/findings`;
}

function routesEndpoint(collector) {
  return `${validateCollectorUrl(collector)}/api/routes`;
}

function hitsEndpoint(collector) {
  return `${validateCollectorUrl(collector)}/api/hits`;
}

function cryptoEndpoint(collector) {
  return `${validateCollectorUrl(collector)}/api/crypto`;
}

/**
 * Low-level HTTP(S) POST helper.
 * Runs inside `guard()` so agent telemetry never triggers SSRF hooks.
 * Never follows redirects (prevents Bearer token leakage across origins).
 */
function postJson(targetUrl, payload, overrideToken = null, timeoutMs = null) {
  const validated = validateCollectorUrl(targetUrl);
  const parsed = new URL(validated);
  const transport = parsed.protocol === 'https:' ? https : http;
  const secret = String(overrideToken !== null ? overrideToken : token).trim();
  const body = Buffer.from(JSON.stringify(payload), 'utf8');
  const reqTimeout = effectiveTimeout(timeoutMs);

  const headers = {
    'Content-Type': 'application/json',
    'Content-Length': body.length,
  };
  if (secret) {
    headers.Authorization = `Bearer ${secret}`;
  }

  return new Promise((resolve, reject) => {
    guard(() => {
      let settled = false;
      let deadlineTimer = null;
      const done = (fn, arg) => {
        if (settled) return;
        settled = true;
        if (deadlineTimer) {
          clearTimeout(deadlineTimer);
          deadlineTimer = null;
        }
        fn(arg);
      };

      const req = transport.request(
        {
          protocol: parsed.protocol,
          hostname: parsed.hostname,
          port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
          path: parsed.pathname + parsed.search,
          method: 'POST',
          headers,
          timeout: reqTimeout,
        },
        (res) => {
          const code = res.statusCode || 0;
          const chunks = [];
          let totalBytes = 0;
          res.on('data', (chunk) => {
            if (totalBytes < MAX_RESPONSE_BYTES) {
              const take = chunk.subarray(0, MAX_RESPONSE_BYTES - totalBytes);
              chunks.push(take);
              totalBytes += take.length;
            }
          });
          res.on('end', () => {
            const text = Buffer.concat(chunks).toString('utf8');
            if (code >= 300 && code < 400) {
              const err = new Error(`unexpected redirect (${code})`);
              err.statusCode = code;
              done(reject, err);
              return;
            }
            if (code >= 400) {
              const err = new Error(`collector returned HTTP ${code}`);
              err.statusCode = code;
              err.body = text;
              done(reject, err);
              return;
            }
            try {
              done(resolve, text ? JSON.parse(text) : {});
            } catch (_) {
              done(resolve, {});
            }
          });
          res.on('error', (err) => done(reject, err));
        }
      );

      deadlineTimer = setTimeout(() => {
        req.destroy(new Error('collector request timed out'));
      }, reqTimeout);
      if (typeof deadlineTimer.unref === 'function') {
        deadlineTimer.unref();
      }

      req.on('timeout', () => {
        req.destroy(new Error('collector request timed out'));
      });
      req.on('error', (err) => done(reject, err));
      req.end(body);
    });
  });
}

function trackPromise(p, set = inFlight) {
  set.add(p);
  const cleanup = () => set.delete(p);
  p.then(cleanup, cleanup);
  return p;
}

function scheduleDrain() {
  if (flushTimer || !baseUrl) return;
  flushTimer = setTimeout(() => {
    flushTimer = null;
    drainBatch();
  }, FLUSH_INTERVAL_MS);
  if (typeof flushTimer.unref === 'function') {
    flushTimer.unref();
  }
}

function drainBatch(timeoutMs = null) {
  if (!baseUrl || queue.length === 0) return null;
  const batch = queue.splice(0, MAX_BATCH);
  const url = `${baseUrl}/api/findings`;
  const p = postJson(url, batch, null, timeoutMs).catch((err) => {
    log.debug(`could not send ${batch.length} finding(s) to ${url}`, err);
  });
  trackPromise(p);
  if (queue.length > 0 && timeoutMs === null) {
    scheduleDrain();
  }
  return p;
}

function configure(collector, authToken = '', opts = {}) {
  hitsUnsupported = false;
  cryptoUnsupported = false;
  if (collector) {
    try {
      baseUrl = validateCollectorUrl(collector);
    } catch (err) {
      log.debug(`ignoring invalid collector URL ${collector}`, err);
      baseUrl = null;
    }
  } else {
    baseUrl = null;
  }
  token = String(authToken || '').trim();
  environment = String((opts && opts.environment) || '').trim();
  release = String((opts && opts.release) || '').trim();
  const configuredTimeout = opts && opts.requestTimeoutMs !== undefined ? opts.requestTimeoutMs : REQUEST_TIMEOUT_MS;
  requestTimeoutMs = Math.max(50, Math.min(REQUEST_TIMEOUT_MS, Number(configuredTimeout) || REQUEST_TIMEOUT_MS));

  if (baseUrl && !exitHooked) {
    exitHooked = true;
    process.on('beforeExit', () => {
      if (queue.length > 0) {
        drainBatch();
      }
    });
  }
}

function send(finding) {
  if (!baseUrl) return;
  if (queue.length >= MAX_QUEUE) {
    log.debug('too many findings waiting for the collector; one was dropped');
    return;
  }
  queue.push(finding);
  if (queue.length >= MAX_BATCH) {
    drainBatch();
  } else {
    scheduleDrain();
  }
}

function sendRoutes(service, framework, routes, timeoutMs = null) {
  if (!baseUrl || !Array.isArray(routes) || routes.length === 0) return null;
  const url = `${baseUrl}/api/routes`;
  const payload = {
    service,
    framework,
    ...(environment ? { environment } : {}),
    ...(release ? { release } : {}),
    ...identity.fields(),
    routes,
  };
  const p = postJson(url, payload, null, timeoutMs).catch((err) => {
    log.debug(`could not send ${routes.length} route(s) to ${url}`, err);
  });
  trackPromise(p, routePromises);
  return trackPromise(p, inFlight);
}

async function waitForRoutes(timeoutMs = 5000) {
  if (routePromises.size === 0) return;
  const budget = Math.max(0, Number(timeoutMs) || 0);
  if (budget === 0) return;
  let t = null;
  const timer = new Promise((resolve) => {
    t = setTimeout(resolve, budget);
    if (typeof t.unref === 'function') t.unref();
  });
  try {
    await Promise.race([Promise.allSettled([...routePromises]), timer]);
  } finally {
    if (t) clearTimeout(t);
  }
}

async function postHits(service, hits, timeoutMs = null) {
  if (!baseUrl || !Array.isArray(hits) || hits.length === 0 || hitsUnsupported) {
    return null;
  }
  const url = `${baseUrl}/api/hits`;
  const payload = {
    service,
    language: identity.LANGUAGE,
    hits,
  };
  try {
    const p = postJson(url, payload, null, timeoutMs);
    trackPromise(p);
    return await p;
  } catch (err) {
    if (err && err.statusCode === 404) {
      hitsUnsupported = true;
      return null;
    }
    throw err;
  }
}

async function postCrypto(service, assets, timeoutMs = null) {
  if (!baseUrl || !Array.isArray(assets) || assets.length === 0 || cryptoUnsupported) {
    return null;
  }
  const url = `${baseUrl}/api/crypto`;
  const payload = {
    service,
    language: identity.LANGUAGE,
    ...(environment ? { environment } : {}),
    ...(release ? { release } : {}),
    assets,
  };
  try {
    const p = postJson(url, payload, null, timeoutMs);
    trackPromise(p);
    return await p;
  } catch (err) {
    if (err && err.statusCode === 404) {
      cryptoUnsupported = true;
      return null;
    }
    throw err;
  }
}

async function flush(timeoutMs = 3000) {
  if (flushTimer) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  const budget = Math.max(50, Number(timeoutMs) || 3000);
  const deadline = Date.now() + budget;
  while (queue.length > 0 && baseUrl) {
    const rem = deadline - Date.now();
    if (rem <= 0) break;
    drainBatch(rem);
  }
  if (inFlight.size === 0 && routePromises.size === 0) return;
  const rem = Math.max(0, deadline - Date.now());
  if (rem === 0) return;
  let t = null;
  const timer = new Promise((resolve) => {
    t = setTimeout(resolve, rem);
    if (typeof t.unref === 'function') t.unref();
  });
  try {
    await Promise.race([Promise.allSettled([...inFlight, ...routePromises]), timer]);
  } finally {
    if (t) clearTimeout(t);
  }
}

function reset() {
  if (flushTimer) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  baseUrl = null;
  token = '';
  environment = '';
  release = '';
  requestTimeoutMs = REQUEST_TIMEOUT_MS;
  queue = [];
  inFlight.clear();
  routePromises.clear();
  hitsUnsupported = false;
  cryptoUnsupported = false;
}

module.exports = {
  validateCollectorUrl,
  findingsEndpoint,
  routesEndpoint,
  hitsEndpoint,
  cryptoEndpoint,
  configure,
  send,
  sendRoutes,
  waitForRoutes,
  postHits,
  postCrypto,
  postJson,
  flush,
  reset,
};
