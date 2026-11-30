'use strict';

const { AsyncLocalStorage } = require('node:async_hooks');

const als = new AsyncLocalStorage();
const endListeners = [];

class Source {
  constructor(origin, name, value) {
    this.origin = String(origin || 'query');
    this.name = String(name || '');
    this.value = value === undefined || value === null ? '' : String(value);
  }
}

class RequestContext {
  constructor(framework, method, rawPath, loadSources = null, routeResolver = null) {
    this.framework = String(framework || 'http');
    this.method = String(method || 'GET').toUpperCase();
    this._rawPath = String(rawPath || '/');
    this._loadSources = typeof loadSources === 'function' ? loadSources : null;
    this._route = typeof routeResolver === 'function' ? routeResolver : null;
    this._sources = null;
    this._extraSources = [];
    this._seenSources = new Set();
    this.notes = Object.create(null);
    this._ended = false;
  }

  get path() {
    if (this._route) {
      try {
        const resolved = this._route();
        if (typeof resolved === 'string' && resolved) {
          return resolved;
        }
      } catch (_) {
        // Fallback to raw path
      }
    }
    return this._rawPath;
  }

  setRouteResolver(fn) {
    if (typeof fn === 'function') {
      this._route = fn;
    }
  }

  get sources() {
    if (this._sources === null) {
      this._sources = [];
      if (this._loadSources) {
        try {
          const loaded = this._loadSources() || [];
          for (const item of loaded) {
            this._pushUnique(this._sources, item);
          }
        } catch (_) {
          // Fail open
        }
      }
      for (const extra of this._extraSources) {
        this._pushUnique(this._sources, extra);
      }
    }
    return this._sources;
  }

  addSource(origin, name, value) {
    if (value === undefined || value === null) return;
    const str = String(value);
    if (!str) return;
    const src = new Source(origin, name, str);
    if (this._sources !== null) {
      this._pushUnique(this._sources, src);
    } else {
      this._extraSources.push(src);
    }
  }

  addSources(list) {
    if (!Array.isArray(list)) return;
    for (const s of list) {
      if (s instanceof Source) {
        this.addSource(s.origin, s.name, s.value);
      } else if (s && typeof s === 'object') {
        this.addSource(s.origin, s.name, s.value);
      }
    }
  }

  _pushUnique(target, src) {
    if (!src || !src.value) return;
    const key = `${src.origin}\0${src.name}\0${src.value}`;
    if (!this._seenSources.has(key)) {
      this._seenSources.add(key);
      target.push(src instanceof Source ? src : new Source(src.origin, src.name, src.value));
    }
  }
}

function current() {
  const store = als.getStore();
  return store ? store.ctx : null;
}

function busy() {
  const store = als.getStore();
  return Boolean(store && store.busy);
}

function onRequestEnd(callback) {
  if (typeof callback === 'function' && !endListeners.includes(callback)) {
    endListeners.push(callback);
  }
}

function finishContext(ctx, notify = true) {
  if (!ctx || ctx._ended) return null;
  ctx._ended = true;
  if (!notify) return null;
  let pending = null;
  for (const listener of endListeners) {
    try {
      const res = listener(ctx);
      if (res && typeof res.then === 'function') {
        if (!pending) pending = [];
        pending.push(res.catch(() => {}));
      }
    } catch (_) {
      // Fail open
    }
  }
  return pending ? Promise.allSettled(pending) : null;
}

/**
 * Run `fn` synchronously or asynchronously inside a RequestContext.
 * If `fn` returns a Promise, request-end listeners run when it settles; any async flush returned
 * by a listener is awaited before the outer Promise resolves so FaaS runtimes do not freeze early.
 */
function runWithContext(ctx, fn, { notify = true } = {}) {
  const parent = als.getStore();
  const isOuter = !parent || !parent.ctx;
  const store = { ctx, busy: false };
  return als.run(store, () => {
    let result;
    try {
      result = fn(ctx);
    } catch (err) {
      if (isOuter && notify) finishContext(ctx, true);
      throw err;
    }
    if (result && typeof result.then === 'function') {
      return result.then(
        (value) => {
          const done = isOuter && notify ? finishContext(ctx, true) : null;
          return done ? done.then(() => value) : value;
        },
        (err) => {
          const done = isOuter && notify ? finishContext(ctx, true) : null;
          if (done) {
            return done.then(() => {
              throw err;
            });
          }
          throw err;
        }
      );
    }
    if (isOuter && notify) finishContext(ctx, true);
    return result;
  });
}

/**
 * Bind `ctx` into the current async execution context (useful for Node http Server request events).
 */
function enterContext(ctx) {
  als.enterWith({ ctx, busy: false });
  return ctx;
}

/**
 * Re-entrancy guard: runs `fn` with `busy() === true` so agent I/O (HTTP telemetry, file writes,
 * JSON/URL parsing) never triggers Kova sink hooks.
 */
function guard(fn) {
  const store = als.getStore();
  if (store && store.busy) {
    return fn();
  }
  const next = { ctx: store ? store.ctx : null, busy: true };
  return als.run(next, fn);
}

module.exports = {
  Source,
  RequestContext,
  als,
  current,
  busy,
  guard,
  runWithContext,
  enterContext,
  finishContext,
  onRequestEnd,
};
