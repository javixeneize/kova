'use strict';

const agent = require('../agent');
const { current } = require('../context');
const { KovaBlocked } = require('../errors');
const hook = require('../hook');
const log = require('../log');
const sender = require('../sender');
const responses = require('../sinks/responses');
const sources = require('../sources');
const { getOwnHost, isSecureRequest } = require('./http');

function isBlockedError(err) {
  return Boolean(err && (err instanceof KovaBlocked || err.isKovaBlocked));
}

function patchFastifyInstance(instance) {
  if (!instance || instance._kovaPatched) return instance;
  instance._kovaPatched = true;

  const discovered = new Map();
  let routesSent = false;

  function flushRoutes() {
    if (routesSent || discovered.size === 0) return;
    routesSent = true;
    const fw = instance._kovaFramework || 'fastify';
    sender.sendRoutes(agent.serviceName(), fw, [...discovered.values()]);
  }

  instance.addHook('onRoute', (routeOptions) => {
    try {
      const url = routeOptions.url || routeOptions.path;
      if (!url) return;
      const methods = Array.isArray(routeOptions.method)
        ? routeOptions.method
        : [routeOptions.method || 'GET'];
      const handlerName =
        typeof routeOptions.handler === 'function' && routeOptions.handler.name
          ? routeOptions.handler.name
          : '';
      for (const m of methods) {
        const method = String(m || 'GET').toUpperCase();
        discovered.set(`${method}\0${url}`, {
          method,
          path: url,
          ...(handlerName && handlerName !== 'anonymous' ? { handler: handlerName } : {}),
        });
      }
    } catch (_) {
      // Fail open
    }
  });

  instance.addHook('onReady', (done) => {
    try {
      flushRoutes();
    } catch (err) {
      log.debug('fastify route discovery failed', err);
    }
    done();
  });

  instance.addHook('onRequest', (request, reply, done) => {
    try {
      flushRoutes();
      const ctx = current() || (request.raw && request.raw._kovaContext);
      if (ctx) {
        const fw = instance._kovaFramework || 'fastify';
        if (ctx.framework === 'http' || fw === 'nestjs') {
          ctx.framework = fw;
        }
        ctx.setRouteResolver(() => {
          return (
            (request.routeOptions && request.routeOptions.url) ||
            request.routerPath ||
            null
          );
        });
        if (request.params) ctx.addSources(sources.fromParams(request.params));
        if (request.query && typeof request.query === 'object') {
          for (const [k, v] of Object.entries(request.query)) {
            if (Array.isArray(v)) {
              for (const item of v) ctx.addSource('query', k, item);
            } else if (v !== undefined && v !== null) {
              ctx.addSource('query', k, v);
            }
          }
        }
      }
    } catch (_) {
      // Fail open
    }
    done();
  });

  instance.addHook('preHandler', (request, reply, done) => {
    try {
      const ctx = current() || (request.raw && request.raw._kovaContext);
      if (ctx) {
        if (request.params) ctx.addSources(sources.fromParams(request.params));
        if (request.body !== undefined && request.body !== null) {
          const ct = (request.headers && request.headers['content-type']) || '';
          ctx.addSources(sources.fromBody(request.body, ct));
        }
      }
    } catch (_) {
      // Fail open
    }
    done();
  });

  instance.addHook('onSend', (request, reply, payload, done) => {
    try {
      const ctx = current() || (request.raw && request.raw._kovaContext);
      if (!ctx) return done(null, payload);

      if (ctx.notes.blocked) {
        reply.code(403);
        reply.header('content-type', 'text/plain; charset=utf-8');
        if (reply.raw) reply.raw._kovaInspected = true;
        const body = request.method === 'HEAD' ? '' : 'Forbidden by Kova RASP\n';
        return done(null, body);
      }

      const headers = typeof reply.getHeaders === 'function' ? reply.getHeaders() : {};
      const status = reply.statusCode || 200;
      const bodyToInspect =
        typeof payload === 'string' || Buffer.isBuffer(payload) ? payload : null;

      const blocked = responses.inspect({
        status,
        headers,
        body: bodyToInspect,
        ownHost: getOwnHost(request.raw),
        secure: isSecureRequest(request.raw),
        blockable: true,
      });
      if (reply.raw) reply.raw._kovaInspected = true;

      if (blocked) {
        ctx.notes.blocked = true;
        reply.code(403);
        reply.removeHeader('location');
        reply.header('content-type', 'text/plain; charset=utf-8');
        const body = request.method === 'HEAD' ? '' : 'Forbidden by Kova RASP\n';
        return done(null, body);
      }
    } catch (err) {
      log.debug('fastify onSend inspection failed', err);
    }
    return done(null, payload);
  });

  // Ensure KovaBlocked is always 403 and cannot be swallowed by user setErrorHandler().
  const origSetErrorHandler = instance.setErrorHandler.bind(instance);
  let customErrorHandlerSet = false;

  function replyBlocked(request, reply) {
    if (reply.raw) reply.raw._kovaInspected = true;
    reply.code(403).type('text/plain; charset=utf-8');
    return reply.send(request.method === 'HEAD' ? '' : 'Forbidden by Kova RASP\n');
  }

  instance.addHook('onError', (request, reply, error, done) => {
    if (isBlockedError(error)) {
      const ctx = current() || (request.raw && request.raw._kovaContext);
      if (ctx) ctx.notes.blocked = error.finding || true;
    }
    done();
  });

  instance.setErrorHandler = function kovaWrappedSetErrorHandler(userHandler) {
    customErrorHandlerSet = true;
    return origSetErrorHandler(function kovaGuardedErrorHandler(error, request, reply) {
      if (isBlockedError(error)) {
        const ctx = current() || (request.raw && request.raw._kovaContext);
        if (ctx) ctx.notes.blocked = error.finding || true;
        return replyBlocked(request, reply);
      }
      return userHandler.call(this, error, request, reply);
    });
  };

  instance.addHook('onReady', (done) => {
    if (!customErrorHandlerSet) {
      try {
        origSetErrorHandler(function kovaDefaultErrorHandler(error, request, reply) {
          if (isBlockedError(error)) {
            const ctx = current() || (request.raw && request.raw._kovaContext);
            if (ctx) ctx.notes.blocked = error.finding || true;
            return replyBlocked(request, reply);
          }
          return reply.send(error);
        });
      } catch (_) {
        // Fastify already booted or disallows override; onSend/onError still enforce 403.
      }
    }
    done();
  });

  return instance;
}

function wrapFastifyModule(fastifyMod) {
  if (typeof fastifyMod !== 'function' || fastifyMod._kovaWrapped) return fastifyMod;

  function kovaFastify() {
    const instance = fastifyMod.apply(this, arguments);
    return patchFastifyInstance(instance);
  }

  Object.setPrototypeOf(kovaFastify, Object.getPrototypeOf(fastifyMod));
  for (const key of Object.keys(fastifyMod)) {
    kovaFastify[key] = fastifyMod[key];
  }
  if (typeof fastifyMod.fastify === 'function') {
    kovaFastify.fastify = kovaFastify;
  }
  if (typeof fastifyMod.default === 'function') {
    kovaFastify.default = kovaFastify;
  }
  kovaFastify._kovaWrapped = true;
  return kovaFastify;
}

function install() {
  hook.registerModuleHook('fastify', wrapFastifyModule);
}

module.exports = {
  install,
  patchFastifyInstance,
};
