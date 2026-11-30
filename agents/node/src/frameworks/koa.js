'use strict';

const agent = require('../agent');
const { current } = require('../context');
const { KovaBlocked } = require('../errors');
const hook = require('../hook');
const log = require('../log');
const sender = require('../sender');
const sources = require('../sources');

function isBlockedError(err) {
  return Boolean(err && (err instanceof KovaBlocked || err.isKovaBlocked));
}

function discoverKoaRouterRoutes(router) {
  if (!router || !Array.isArray(router.stack)) return [];
  const out = [];
  const seen = new Set();
  for (const layer of router.stack) {
    if (!layer || typeof layer.path !== 'string') continue;
    const methods = Array.isArray(layer.methods) && layer.methods.length > 0 ? layer.methods : ['ANY'];
    for (const m of methods) {
      const method = String(m).toUpperCase();
      if (method === 'HEAD' && methods.includes('GET')) continue;
      const key = `${method}\0${layer.path}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ method, path: layer.path });
    }
  }
  return out;
}

function patchKoaClass(KoaCtor) {
  if (typeof KoaCtor !== 'function' || !KoaCtor.prototype || KoaCtor.prototype._kovaPatched) {
    return KoaCtor;
  }
  KoaCtor.prototype._kovaPatched = true;

  const origCallback = KoaCtor.prototype.callback;
  KoaCtor.prototype.callback = function kovaKoaCallback() {
    if (!this._kovaMiddlewareAdded && Array.isArray(this.middleware)) {
      this._kovaMiddlewareAdded = true;
      const kovaMw = async function kovaKoaMiddleware(koaCtx, next) {
        const ctx = current() || (koaCtx.req && koaCtx.req._kovaContext);
        if (ctx) {
          if (ctx.framework === 'http') ctx.framework = 'koa';
          ctx.setRouteResolver(() => koaCtx._matchedRoute || null);
        }
        try {
          await next();
        } catch (err) {
          if (isBlockedError(err)) {
            if (ctx) ctx.notes.blocked = err.finding || true;
            koaCtx.status = 403;
            koaCtx.type = 'text/plain; charset=utf-8';
            koaCtx.body = koaCtx.method === 'HEAD' ? '' : 'Forbidden by Kova RASP\n';
            return;
          }
          throw err;
        } finally {
          if (ctx) {
            if (koaCtx.params) ctx.addSources(sources.fromParams(koaCtx.params));
            if (koaCtx.request && koaCtx.request.body !== undefined) {
              const ct = (koaCtx.headers && koaCtx.headers['content-type']) || '';
              ctx.addSources(sources.fromBody(koaCtx.request.body, ct));
            }
          }
        }
        if (ctx && ctx.notes.blocked) {
          koaCtx.status = 403;
          koaCtx.type = 'text/plain; charset=utf-8';
          koaCtx.body = koaCtx.method === 'HEAD' ? '' : 'Forbidden by Kova RASP\n';
        }
      };
      this.middleware.unshift(kovaMw);
    }
    return origCallback.apply(this, arguments);
  };

  return KoaCtor;
}

function patchKoaRouterClass(RouterCtor) {
  if (
    typeof RouterCtor !== 'function' ||
    !RouterCtor.prototype ||
    RouterCtor.prototype._kovaPatched
  ) {
    return RouterCtor;
  }
  RouterCtor.prototype._kovaPatched = true;

  const origRoutes = RouterCtor.prototype.routes;
  if (typeof origRoutes === 'function') {
    RouterCtor.prototype.routes = function kovaKoaRouterRoutes() {
      try {
        const discovered = discoverKoaRouterRoutes(this);
        if (discovered.length > 0) {
          sender.sendRoutes(agent.serviceName(), 'koa', discovered);
        }
      } catch (err) {
        log.debug('koa-router route discovery failed', err);
      }
      const mw = origRoutes.apply(this, arguments);
      if (typeof mw !== 'function') return mw;
      return async function kovaKoaRouterDispatch(koaCtx, next) {
        const ctx = current() || (koaCtx.req && koaCtx.req._kovaContext);
        return mw(koaCtx, async () => {
          if (ctx) {
            if (koaCtx._matchedRoute) ctx.setRouteResolver(() => koaCtx._matchedRoute);
            if (koaCtx.params) ctx.addSources(sources.fromParams(koaCtx.params));
          }
          return next();
        });
      };
    };
  }
  return RouterCtor;
}

function install() {
  hook.registerModuleHook('koa', patchKoaClass);
  hook.registerModuleHook('@koa/router', patchKoaRouterClass);
  hook.registerModuleHook('koa-router', patchKoaRouterClass);
}

module.exports = {
  install,
  discoverKoaRouterRoutes,
};
