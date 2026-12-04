'use strict';

const http = require('node:http');
const https = require('node:https');
const { URL } = require('node:url');
const { guard } = require('./context');
const log = require('./log');
const { validateCollectorUrl } = require('./sender');

const MAX_POLICY_BYTES = 65536;
const DEFAULT_POLL_TIMEOUT_MS = 3000;

let targetUrl = null;
let token = '';
let etag = '';
let onPolicy = null;
let pollTimer = null;
let inFlight = false;

function policyEndpoint(collector, service) {
  const base = validateCollectorUrl(collector);
  const svc = encodeURIComponent(String(service || '*').trim() || '*');
  return `${base}/api/policy?service=${svc}`;
}

function stop() {
  if (pollTimer) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

function configure(collector, authToken, service, pollSeconds, callback) {
  stop();
  etag = '';
  onPolicy = typeof callback === 'function' ? callback : null;
  token = String(authToken || '').trim();
  const seconds = Math.max(0, Number.parseInt(pollSeconds, 10) || 0);

  if (collector) {
    try {
      targetUrl = policyEndpoint(collector, service);
    } catch (err) {
      log.debug(`ignoring invalid collector URL for policy polling ${collector}`, err);
      targetUrl = null;
    }
  } else {
    targetUrl = null;
  }

  if (targetUrl && seconds > 0 && onPolicy) {
    // Trigger an immediate non-blocking sync on startup, then poll every `seconds`.
    syncOnce().catch(() => {});
    pollTimer = setInterval(() => {
      syncOnce().catch(() => {});
    }, seconds * 1000);
    if (typeof pollTimer.unref === 'function') {
      pollTimer.unref();
    }
  }
}

function fetchPolicyOnce(urlStr, secret, currentEtag, timeoutMs) {
  const parsed = new URL(urlStr);
  const transport = parsed.protocol === 'https:' ? https : http;
  const reqTimeout = Math.max(50, Math.min(5000, Number(timeoutMs) || DEFAULT_POLL_TIMEOUT_MS));
  const headers = { Accept: 'application/json' };
  if (secret) headers.Authorization = `Bearer ${secret}`;
  if (currentEtag) headers['If-None-Match'] = currentEtag;

  return new Promise((resolve) => {
    guard(() => {
      let settled = false;
      let deadlineTimer = null;
      const done = (val) => {
        if (settled) return;
        settled = true;
        if (deadlineTimer) {
          clearTimeout(deadlineTimer);
          deadlineTimer = null;
        }
        resolve(val);
      };

      const req = transport.request(
        {
          protocol: parsed.protocol,
          hostname: parsed.hostname,
          port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
          path: parsed.pathname + parsed.search,
          method: 'GET',
          headers,
          timeout: reqTimeout,
        },
        (res) => {
          const code = res.statusCode || 0;
          if (code === 304) {
            res.resume();
            done({ status: 304 });
            return;
          }
          if (code !== 200) {
            res.resume();
            log.debug(`policy poll HTTP ${code} from ${urlStr}`);
            done({ status: code });
            return;
          }
          const chunks = [];
          let total = 0;
          res.on('data', (chunk) => {
            if (total < MAX_POLICY_BYTES) {
              const take = chunk.subarray(0, MAX_POLICY_BYTES - total);
              chunks.push(take);
              total += take.length;
            }
          });
          res.on('end', () => {
            try {
              const text = Buffer.concat(chunks).toString('utf8');
              const data = JSON.parse(text);
              const nextEtag = String(res.headers.etag || '').trim();
              done({ status: 200, data, etag: nextEtag });
            } catch (err) {
              log.debug(`invalid JSON from policy endpoint ${urlStr}`, err);
              done({ status: 0 });
            }
          });
          res.on('error', () => done({ status: 0 }));
        }
      );

      deadlineTimer = setTimeout(() => {
        req.destroy(new Error('policy poll timed out'));
      }, reqTimeout);
      if (typeof deadlineTimer.unref === 'function') {
        deadlineTimer.unref();
      }
      req.on('timeout', () => req.destroy(new Error('policy poll timed out')));
      req.on('error', () => done({ status: 0 }));
      req.end();
    });
  });
}

async function syncOnce(timeoutMs = DEFAULT_POLL_TIMEOUT_MS) {
  const urlStr = targetUrl;
  const callback = onPolicy;
  if (!urlStr || !callback || inFlight) return false;
  inFlight = true;
  try {
    const res = await fetchPolicyOnce(urlStr, token, etag, timeoutMs);
    if (urlStr !== targetUrl) return false; // reconfigured while in flight
    if (res && res.status === 200 && res.data && typeof res.data === 'object' && !Array.isArray(res.data)) {
      if (res.etag) etag = res.etag;
      callback(res.data);
      return true;
    }
    return false;
  } catch (err) {
    log.debug('policy poll failed', err);
    return false;
  } finally {
    inFlight = false;
  }
}

function reset() {
  stop();
  targetUrl = null;
  token = '';
  etag = '';
  onPolicy = null;
  inFlight = false;
}

module.exports = {
  policyEndpoint,
  configure,
  syncOnce,
  stop,
  reset,
};
