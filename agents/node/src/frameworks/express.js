'use strict';

const agent = require('../agent');
const { current } = require('../context');
const { KovaBlocked } = require('../errors');
const hook = require('../hook');
const log = require('../log');
const sender = require('../sender');
const responses = require('../sinks/responses');
const sources = require('../sources');

function joinPaths(prefix, suffix) {
  const a = String(prefix || '').replace(/\/+$/, '');
  const b = String(suffix || '');
  if (!b || b === '/') return a || '/';
  return `${a}${b.startsWith('/') ? b : `/${b}`}` || '/';
}

function extractRegexPrefix(layer) {
  if (!layer) return '';
  if (typeof layer.path === 'string' && layer.path && layer.path !== '/') {
    return layer.path;
  }
  const re = layer.regexp;
  if (!re || re.fast_slash) return '';
  let src = re.source || '';
  src = src
    .replace(/^\^/, '')
    .replace(/\\\/\?\(\?=\\\/\|\$\)$/, '')
    .replace(/\(\?=\\\/\|\$\)$/, '')
    .replace(/\$$/, '')
    .replace(/\\\//g, '/');
  if (src && !/[(*+?[\]|]/.test(src)) {
    return src.startsWith('/') ? src : `/${src}`;
  }
  return '';
}

function collectStackRoutes(stack, prefix = '', out = [], seen = new WeakSet()) {
  if (!Array.isArray(stack) || seen.has(stack)) return out;
  seen.add(stack);

  for (const layer of stack) {
    if (!layer) continue;
    if (layer.route && layer.route.path !== undefined) {
      const routePaths = Array.isArray(layer.route.path) ? layer.route.path : [layer.route.path];
      const methodsObj = layer.route.methods || {};
      const methods = Object.keys(methodsObj)
        .filter((m) => methodsObj[m])
        .map((m) => (m === '_all' ? 'ANY' : m.toUpperCase()));
      const finalMethods = methods.length > 0 ? methods : ['ANY'];
      const handlerName =
        (layer.route.stack &&
          layer.route.stack[layer.route.stack.length - 1] &&
          layer.route.stack[layer.route.stack.length - 1].name) ||
        layer.name ||
        '';

      for (const rp of routePaths) {
        if (typeof rp !== 'string') continue;
        const fullPath = joinPaths(prefix, rp);
        for (const method of finalMethods) {
          out.push({
            method,
            path: fullPath,
            ...(handlerName && handlerName !== '<anonymous>' ? { handler: handlerName } : {}),
          });
        }
      }
    } else if (layer.handle && Array.isArray(layer.handle.stack)) {
      const subPrefix = joinPaths(prefix, extractRegexPrefix(layer));
      collectStackRoutes(layer.handle.stack, subPrefix, out, seen);
    } else if (layer.handle && layer.handle._router && Array.isArray(layer.handle._router.stack)) {
      const subPrefix = joinPaths(prefix, extractRegexPrefix(layer));
      collectStackRoutes(layer.handle._router.stack, subPrefix, out, seen);
    } else if (layer.handle && layer.handle.router && Array.isArray(layer.handle.router.stack)) {
      const subPrefix = joinPaths(prefix, extractRegexPrefix(layer));
      collectStackRoutes(layer.handle.router.stack, subPrefix, out, seen);
    }
  }
  return out;
}

function discoverExpressRoutes(app) {
  const stack =
    (app && app._router && app._router.stack) ||
    (app && app.router && app.router.stack) ||
    null;
  if (!Array.isArray(stack)) return [];
  const raw = collectStackRoutes(stack);
  const dedup = new Map();
  for (const r of raw) {
    dedup.set(`${r.method}\0${r.path}`, r);
  }
  return [...dedup.values()];
}

function sendAppRoutesOnce(app) {
  if (!app || app._kovaRoutesSent) return;
  const routes = discoverExpressRoutes(app);
  if (routes.length === 0) return;
  app._kovaRoutesSent = true;
  const fw = app._kovaFramework || 'express';
  sender.sendRoutes(agent.serviceName(), fw, routes);
}

function enrichContextFromExpressReq(ctx, req, fw = 'express') {
  if (!ctx || !req) return;
  if (ctx.framework === 'http' || fw === 'nestjs') {
    ctx.framework = fw;
  }
  ctx.setRouteResolver(() => {
    if (req.route && typeof req.route.path === 'string') {
      return joinPaths(req.baseUrl || '', req.route.path);
    }
    return null;
  });
  if (req.params && typeof req.params === 'object') {
    ctx.addSources(sources.fromParams(req.params));
  }
  if (req.body !== undefined && req.body !== null) {
    const ct = (req.headers && req.headers['content-type']) || '';
    ctx.addSources(sources.fromBody(req.body, ct));
  }
  ctx.addSources(sources.fromUploadedFiles(req));
}

function isBlockedError(err) {
  return Boolean(err && (err instanceof KovaBlocked || err.isKovaBlocked));
}

function wrapHandler(fn, fw = 'express') {
  if (typeof fn !== 'function' || fn._kovaWrapped) return fn;

  // Error-handling middleware: `(err, req, res, next)` (length === 4)
  if (fn.length === 4) {
    const wrappedErr = function kovaExpressErrorMiddleware(err, req, res, next) {
      if (isBlockedError(err)) {
        const ctx = current() || (req && req._kovaContext);
        if (ctx) ctx.notes.blocked = err.finding || true;
        responses.writeBlockedResponse(res, req);
        return;
      }
      return fn.apply(this, arguments);
    };
    wrappedErr._kovaWrapped = true;
    return wrappedErr;
  }

  // Regular route handler / middleware: `(req, res, next)`
  const wrapped = function kovaExpressMiddleware(req, res, next) {
    const ctx = current() || (req && req._kovaContext);
    if (ctx) {
      enrichContextFromExpressReq(ctx, req, fw);
    }
    const wrappedNext =
      typeof next === 'function'
        ? function kovaNext(err) {
            if (isBlockedError(err)) {
              if (ctx) ctx.notes.blocked = err.finding || true;
              responses.writeBlockedResponse(res, req);
              return;
            }
            return next.apply(this, arguments);
          }
        : next;

    try {
      const result = fn.call(this, req, res, wrappedNext);
      if (result && typeof result.then === 'function') {
        return result.catch((err) => {
          if (isBlockedError(err)) {
            if (ctx) ctx.notes.blocked = err.finding || true;
            responses.writeBlockedResponse(res, req);
            return;
          }
          if (typeof next === 'function') {
            return next(err);
          }
          throw err;
        });
      }
      return result;
    } catch (err) {
      if (isBlockedError(err)) {
        if (ctx) ctx.notes.blocked = err.finding || true;
        responses.writeBlockedResponse(res, req);
        return;
      }
      throw err;
    }
  };
  wrapped._kovaWrapped = true;
  return wrapped;
}

function wrapMiddlewareArgs(args, fw = 'express') {
  return args.map((arg) => {
    if (typeof arg === 'function') {
      // Sub-apps / Routers have `.handle` or `.stack` — don't confuse them with plain middleware!
      if (Array.isArray(arg.stack) || typeof arg.handle === 'function' || arg._kovaPatchedApp) {
        patchRouterLike(arg, fw);
        return arg;
      }
      return wrapHandler(arg, fw);
    }
    if (Array.isArray(arg)) {
      return wrapMiddlewareArgs(arg, fw);
    }
    return arg;
  });
}

const HTTP_METHODS = [
  'all',
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'head',
  'options',
  'use',
];

function patchRouterLike(target, fw = 'express') {
  if (!target || target._kovaPatchedRouter) return target;
  target._kovaPatchedRouter = true;

  for (const method of HTTP_METHODS) {
    if (typeof target[method] !== 'function') continue;
    const orig = target[method];
    target[method] = function kovaRouteMethod(...args) {
      // `app.get('env')` is a settings getter in Express, not a route registration!
      if (method === 'get' && args.length === 1 && typeof args[0] === 'string') {
        return orig.apply(this, args);
      }
      return orig.apply(this, wrapMiddlewareArgs(args, fw));
    };
  }

  if (typeof target.route === 'function') {
    const origRoute = target.route;
    target.route = function kovaRouteChain(...args) {
      const routeObj = origRoute.apply(this, args);
      if (routeObj && !routeObj._kovaPatchedRouteObj) {
        routeObj._kovaPatchedRouteObj = true;
        for (const method of HTTP_METHODS) {
          if (typeof routeObj[method] !== 'function') continue;
          const origM = routeObj[method];
          routeObj[method] = function kovaRouteObjMethod(...mArgs) {
            return origM.apply(this, wrapMiddlewareArgs(mArgs, fw));
          };
        }
      }
      return routeObj;
    };
  }

  return target;
}

function patchExpressApp(app) {
  if (!app || app._kovaPatchedApp) return app;
  app._kovaPatchedApp = true;
  patchRouterLike(app, 'express');

  if (typeof app.listen === 'function') {
    const origListen = app.listen;
    app.listen = function kovaExpressListen() {
      try {
        sendAppRoutesOnce(this);
      } catch (err) {
        log.debug('express route discovery failed on listen', err);
      }
      return origListen.apply(this, arguments);
    };
  }

  if (typeof app.handle === 'function') {
    const origHandle = app.handle;
    app.handle = function kovaExpressHandle(req, res, callback) {
      try {
        sendAppRoutesOnce(this);
      } catch (_) {
        // Fail open
      }
      const ctx = current() || (req && req._kovaContext);
      if (ctx) {
        enrichContextFromExpressReq(ctx, req, this._kovaFramework || 'express');
      }
      return origHandle.call(this, req, res, callback);
    };
  }

  return app;
}

function wrapExpressModule(expressMod) {
  if (typeof expressMod !== 'function' || expressMod._kovaWrapped) return expressMod;

  function kovaExpress() {
    const app = expressMod.apply(this, arguments);
    return patchExpressApp(app);
  }

  Object.setPrototypeOf(kovaExpress, Object.getPrototypeOf(expressMod));
  for (const key of Object.keys(expressMod)) {
    kovaExpress[key] = expressMod[key];
  }

  if (typeof expressMod.Router === 'function') {
    const origRouter = expressMod.Router;
    kovaExpress.Router = function kovaExpressRouter() {
      const router = origRouter.apply(this, arguments);
      return patchRouterLike(router, 'express');
    };
  }

  kovaExpress._kovaWrapped = true;
  return kovaExpress;
}

function install() {
  hook.registerModuleHook('express', wrapExpressModule);
}

module.exports = {
  install,
  discoverExpressRoutes,
  patchExpressApp,
};
