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
let queue = [];
let flushTimer = null;
let inFlight = new Set();
let routePromises = new Set();
let hitsUnsupported = false;
let exitHooked = false;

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

/**
 * Low-level HTTP(S) POST helper.
 * Runs inside `guard()` so agent telemetry never triggers SSRF hooks.
 * Never follows redirects (prevents Bearer token leakage across origins).
 */
function postJson(targetUrl, payload, overrideToken = null) {
  const validated = validateCollectorUrl(targetUrl);
  const parsed = new URL(validated);
  const transport = parsed.protocol === 'https:' ? https : http;
  const secret = String(overrideToken !== null ? overrideToken : token).trim();
  const body = Buffer.from(JSON.stringify(payload), 'utf8');

  const headers = {
    'Content-Type': 'application/json',
    'Content-Length': body.length,
  };
  if (secret) {
    headers.Authorization = `Bearer ${secret}`;
  }

  return new Promise((resolve, reject) => {
    guard(() => {
      const req = transport.request(
        {
          protocol: parsed.protocol,
          hostname: parsed.hostname,
          port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
          path: parsed.pathname + parsed.search,
          method: 'POST',
          headers,
          timeout: REQUEST_TIMEOUT_MS,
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
              reject(err);
              return;
            }
            if (code >= 400) {
              const err = new Error(`collector returned HTTP ${code}`);
              err.statusCode = code;
              err.body = text;
              reject(err);
              return;
            }
            try {
              resolve(text ? JSON.parse(text) : {});
            } catch (_) {
              resolve({});
            }
          });
        }
      );

      req.on('timeout', () => {
        req.destroy(new Error('collector request timed out'));
      });
      req.on('error', reject);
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

function drainBatch() {
  if (!baseUrl || queue.length === 0) return null;
  const batch = queue.splice(0, MAX_BATCH);
  const url = `${baseUrl}/api/findings`;
  const p = postJson(url, batch).catch((err) => {
    log.debug(`could not send ${batch.length} finding(s) to ${url}`, err);
  });
  trackPromise(p);
  if (queue.length > 0) {
    scheduleDrain();
  }
  return p;
}

function configure(collector, authToken = '') {
  hitsUnsupported = false;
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

function sendRoutes(service, framework, routes) {
  if (!baseUrl || !Array.isArray(routes) || routes.length === 0) return null;
  const url = `${baseUrl}/api/routes`;
  const payload = {
    service,
    framework,
    ...identity.fields(),
    routes,
  };
  const p = postJson(url, payload).catch((err) => {
    log.debug(`could not send ${routes.length} route(s) to ${url}`, err);
  });
  trackPromise(p, routePromises);
  return trackPromise(p, inFlight);
}

async function waitForRoutes(timeoutMs = 5000) {
  if (routePromises.size === 0) return;
  const timer = new Promise((resolve) => {
    const t = setTimeout(resolve, timeoutMs);
    if (typeof t.unref === 'function') t.unref();
  });
  await Promise.race([Promise.allSettled([...routePromises]), timer]);
}

async function postHits(service, hits) {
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
    const p = postJson(url, payload);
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

async function flush(timeoutMs = 3000) {
  if (flushTimer) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  while (queue.length > 0 && baseUrl) {
    drainBatch();
  }
  if (inFlight.size === 0 && routePromises.size === 0) return;
  const timer = new Promise((resolve) => {
    const t = setTimeout(resolve, timeoutMs);
    if (typeof t.unref === 'function') t.unref();
  });
  await Promise.race([Promise.allSettled([...inFlight, ...routePromises]), timer]);
}

function reset() {
  if (flushTimer) {
    clearTimeout(flushTimer);
    flushTimer = null;
  }
  baseUrl = null;
  token = '';
  queue = [];
  inFlight.clear();
  routePromises.clear();
  hitsUnsupported = false;
}

module.exports = {
  validateCollectorUrl,
  findingsEndpoint,
  routesEndpoint,
  hitsEndpoint,
  configure,
  send,
  sendRoutes,
  waitForRoutes,
  postHits,
  postJson,
  flush,
  reset,
};
