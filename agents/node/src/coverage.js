'use strict';

const log = require('./log');
const sender = require('./sender');

const INTERVAL_MS = 10_000;
const MAX_KEYS = 1000;
const MAX_UNMATCHED = 200;

let counts = new Map();
let unmatchedKeys = new Set();
let timer = null;
let exitHooked = false;
let serviceGetter = () => 'node-app';
let collectorEnabledGetter = () => false;
let flushOnRequestGetter = () => false;

function configure({ getService, hasCollector, isFlushOnRequest }) {
  if (typeof getService === 'function') serviceGetter = getService;
  if (typeof hasCollector === 'function') collectorEnabledGetter = hasCollector;
  if (typeof isFlushOnRequest === 'function') flushOnRequestGetter = isFlushOnRequest;
}

function isMatchedRoute(ctx) {
  if (!ctx || typeof ctx._route !== 'function') return true;
  try {
    const resolved = ctx._route();
    return typeof resolved === 'string' && resolved.length > 0;
  } catch (_) {
    return false;
  }
}

function ensureTimer() {
  if (!timer && !flushOnRequestGetter()) {
    timer = setInterval(() => {
      report().catch(() => {});
    }, INTERVAL_MS);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
  }
  if (!exitHooked) {
    exitHooked = true;
    let exitFlushed = false;
    process.on('beforeExit', () => {
      if (exitFlushed || counts.size === 0) return;
      exitFlushed = true;
      report().catch(() => {});
    });
  }
}

function record(ctx) {
  if (!ctx || !collectorEnabledGetter()) return;
  const matched = isMatchedRoute(ctx);
  const method = String(ctx.method || 'GET').toUpperCase();
  const routePath = String(ctx.path || '/');
  const key = `${method}\0${routePath}`;

  ensureTimer();
  if (counts.has(key)) {
    counts.set(key, counts.get(key) + 1);
  } else if (matched) {
    if (counts.size >= MAX_KEYS && unmatchedKeys.size > 0) {
      const victim = unmatchedKeys.values().next().value;
      unmatchedKeys.delete(victim);
      counts.delete(victim);
    }
    if (counts.size < MAX_KEYS) {
      counts.set(key, 1);
    }
  } else if (unmatchedKeys.size < MAX_UNMATCHED && counts.size < MAX_KEYS) {
    counts.set(key, 1);
    unmatchedKeys.add(key);
  }
}

function take() {
  const prev = counts;
  counts = new Map();
  unmatchedKeys = new Set();
  const out = [];
  for (const [k, count] of prev.entries()) {
    const sep = k.indexOf('\0');
    out.push({ method: k.slice(0, sep), path: k.slice(sep + 1), count });
  }
  return out;
}

function putBack(hits) {
  for (const h of hits) {
    const key = `${h.method}\0${h.path}`;
    if (counts.has(key)) {
      counts.set(key, counts.get(key) + h.count);
    } else if (counts.size < MAX_KEYS) {
      counts.set(key, h.count);
    }
  }
}

async function report(timeoutMs = null) {
  const hits = take();
  if (hits.length === 0) return;
  const budget = timeoutMs !== null && timeoutMs !== undefined ? Math.max(0, Number(timeoutMs) || 0) : 5000;
  const deadline = Date.now() + budget;
  try {
    await sender.waitForRoutes(Math.max(0, deadline - Date.now()));
    const rem = deadline - Date.now();
    if (rem <= 0) {
      putBack(hits);
      return;
    }
    await sender.postHits(serviceGetter(), hits, rem);
  } catch (err) {
    putBack(hits);
    log.debug(`could not send request counts of ${hits.length} route(s)`, err);
  }
}

function reset() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
  counts = new Map();
  unmatchedKeys = new Set();
}

module.exports = {
  MAX_KEYS,
  MAX_UNMATCHED,
  configure,
  record,
  take,
  report,
  reset,
};
