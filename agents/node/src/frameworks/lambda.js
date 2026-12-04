'use strict';

/**
 * AWS Lambda HTTP event adapter: API Gateway REST (v1), HTTP API (v2), ALB, and Function URLs.
 *
 * Attaches automatically with zero code changes via:
 * - CommonJS `_HANDLER` module path hook when `AWS_LAMBDA_FUNCTION_NAME` is present,
 * - `aws-lambda-ric` `UserFunction.load` hook, or
 * - explicit `kova.wrapLambda(handler)` wrapper (CJS, ESM, async/Promise, or callback handlers).
 *
 * Non-HTTP Lambda events (SQS, S3, EventBridge, etc.) pass through untouched.
 */

const fs = require('node:fs');
const path = require('node:path');
const agent = require('../agent');
const { RequestContext, Source, finishContext, runWithContext } = require('../context');
const { KovaBlocked } = require('../errors');
const hook = require('../hook');
const log = require('../log');
const responses = require('../sinks/responses');
const sender = require('../sender');
const sources = require('../sources');

const FRAMEWORK = 'aws-lambda';
const MAX_BODY_BYTES = 256 * 1024;
const reportedRoutes = new Set();

function safeHostname(rawHost) {
  if (!rawHost || typeof rawHost !== 'string') return '';
  const first = rawHost.split(',')[0].trim();
  if (!first) return '';
  try {
    const u = new URL(first.includes('://') ? first : `http://${first}`);
    return u.hostname || '';
  } catch (_) {
    return '';
  }
}

function safeDecodePlus(val) {
  if (typeof val !== 'string') return '';
  try {
    return decodeURIComponent(val.replace(/\+/g, ' '));
  } catch (_) {
    return val;
  }
}

function extractRouteFromRouteKey(routeKey) {
  if (typeof routeKey !== 'string') return null;
  const cleaned = routeKey.trim();
  if (!cleaned || cleaned === '$default') return null;
  const space = cleaned.indexOf(' ');
  if (space > 0) {
    const p = cleaned.slice(space + 1).trim();
    return p.startsWith('/') ? p : null;
  }
  return cleaned.startsWith('/') ? cleaned : null;
}

function lowerHeaders(event) {
  const out = Object.create(null);
  if (event.multiValueHeaders && typeof event.multiValueHeaders === 'object') {
    for (const [k, vals] of Object.entries(event.multiValueHeaders)) {
      const lk = String(k || '').toLowerCase();
      if (!lk) continue;
      if (Array.isArray(vals)) {
        for (const v of vals) {
          if (v !== undefined && v !== null) {
            if (!out[lk]) out[lk] = [];
            out[lk].push(String(v));
          }
        }
      } else if (vals !== undefined && vals !== null) {
        if (!out[lk]) out[lk] = [];
        out[lk].push(String(vals));
      }
    }
  }
  if (event.headers && typeof event.headers === 'object') {
    for (const [k, v] of Object.entries(event.headers)) {
      const lk = String(k || '').toLowerCase();
      if (!lk || v === undefined || v === null) continue;
      if (!out[lk]) {
        out[lk] = [String(v)];
      }
    }
  }
  return out;
}

/**
 * Identify and normalize an AWS Lambda HTTP trigger event, or return null for non-HTTP triggers.
 */
function parseEvent(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    return null;
  }
  const reqCtx = event.requestContext && typeof event.requestContext === 'object' ? event.requestContext : {};
  const headers = lowerHeaders(event);
  const hostRaw =
    (headers['x-forwarded-host'] && headers['x-forwarded-host'][0]) ||
    (headers.host && headers.host[0]) ||
    (typeof reqCtx.domainName === 'string' ? reqCtx.domainName : '');
  const ownHost = safeHostname(hostRaw);
  const protoRaw = String((headers['x-forwarded-proto'] && headers['x-forwarded-proto'][0]) || '')
    .split(',')[0]
    .trim()
    .toLowerCase();

  // 1. API Gateway HTTP API v2 and Lambda Function URLs
  if (event.version === '2.0' || (reqCtx.http && typeof reqCtx.http === 'object')) {
    const httpInfo = reqCtx.http && typeof reqCtx.http === 'object' ? reqCtx.http : {};
    const method = String(httpInfo.method || 'GET').trim().toUpperCase() || 'GET';
    let rawPath = String(event.rawPath || httpInfo.path || '/');
    if (!rawPath.startsWith('/')) rawPath = `/${rawPath}`;
    const routeTemplate = extractRouteFromRouteKey(event.routeKey);
    const secure = protoRaw !== 'http';
    return { schema: 'apigw-v2', method, rawPath, routeTemplate, ownHost, secure };
  }

  // 2. Application Load Balancer (ALB)
  if (typeof event.httpMethod === 'string' && reqCtx.elb && typeof reqCtx.elb === 'object') {
    const method = event.httpMethod.trim().toUpperCase() || 'GET';
    let rawPath = String(event.path || '/');
    if (!rawPath.startsWith('/')) rawPath = `/${rawPath}`;
    const secure = protoRaw === 'https';
    return { schema: 'alb', method, rawPath, routeTemplate: null, ownHost, secure };
  }

  // 3. API Gateway REST API v1
  if (
    typeof event.httpMethod === 'string' &&
    ('path' in event || 'resource' in event || 'requestContext' in event)
  ) {
    const method = event.httpMethod.trim().toUpperCase() || 'GET';
    let rawPath = String(event.path || '/');
    if (!rawPath.startsWith('/')) rawPath = `/${rawPath}`;
    const resource = typeof event.resource === 'string' ? event.resource.trim() : '';
    const routeTemplate = resource.startsWith('/') ? resource : null;
    const secure = protoRaw !== 'http';
    return { schema: 'apigw-v1', method, rawPath, routeTemplate, ownHost, secure };
  }

  return null;
}

function decodeEventBody(event) {
  if (!event.body) return null;
  if (event.isBase64Encoded) {
    try {
      const rawStr = String(event.body).slice(0, Math.ceil((MAX_BODY_BYTES * 4) / 3) + 16);
      const buf = Buffer.from(rawStr, 'base64');
      return buf.subarray(0, MAX_BODY_BYTES);
    } catch (_) {
      return null;
    }
  }
  if (Buffer.isBuffer(event.body)) {
    return event.body.subarray(0, MAX_BODY_BYTES);
  }
  return Buffer.from(String(event.body), 'utf8').subarray(0, MAX_BODY_BYTES);
}

function extractSources(event, parsed) {
  const out = [];
  const seen = new Set();
  const isAlb = parsed.schema === 'alb';

  function add(origin, name, value) {
    if (value === undefined || value === null) return;
    const str = String(value);
    if (!str) return;
    const key = `${origin}\0${name}\0${str}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push(new Source(origin, name, str));
    }
  }

  // Query parameters
  if (typeof event.rawQueryString === 'string' && event.rawQueryString) {
    for (const s of sources.fromQuery(event.rawQueryString)) {
      add(s.origin, s.name, s.value);
    }
  }
  if (event.multiValueQueryStringParameters && typeof event.multiValueQueryStringParameters === 'object') {
    for (const [k, vals] of Object.entries(event.multiValueQueryStringParameters)) {
      const keyName = isAlb ? safeDecodePlus(k) : k;
      if (Array.isArray(vals)) {
        for (const v of vals) {
          if (v !== undefined && v !== null) {
            add('query', keyName, isAlb ? safeDecodePlus(String(v)) : String(v));
          }
        }
      } else if (vals !== undefined && vals !== null) {
        add('query', keyName, isAlb ? safeDecodePlus(String(vals)) : String(vals));
      }
    }
  }
  if (event.queryStringParameters && typeof event.queryStringParameters === 'object') {
    for (const [k, v] of Object.entries(event.queryStringParameters)) {
      if (v === undefined || v === null) continue;
      add('query', isAlb ? safeDecodePlus(k) : k, isAlb ? safeDecodePlus(String(v)) : String(v));
    }
  }

  // Path parameters
  for (const s of sources.fromParams(event.pathParameters)) {
    add(s.origin, s.name, s.value);
  }

  // Headers + Cookie header
  const headers = lowerHeaders(event);
  const rawHeaderPairs = [];
  for (const [lk, vals] of Object.entries(headers)) {
    for (const v of vals) {
      rawHeaderPairs.push(lk, v);
    }
  }
  for (const s of sources.fromHeaders({}, rawHeaderPairs)) {
    add(s.origin, s.name, s.value);
  }

  // API Gateway v2 / Function URLs top-level `cookies` array
  if (Array.isArray(event.cookies)) {
    for (const item of event.cookies) {
      if (typeof item === 'string') {
        for (const s of sources.fromCookieHeader(item)) {
          add(s.origin, s.name, s.value);
        }
      }
    }
  }

  // Body (form, multipart, JSON, XML)
  const bodyBuf = decodeEventBody(event);
  if (bodyBuf && bodyBuf.length > 0) {
    const ct = (headers['content-type'] && headers['content-type'][0]) || '';
    for (const s of sources.fromBody(bodyBuf, ct)) {
      add(s.origin, s.name, s.value);
    }
  }

  return out;
}

function blockedResponse(schema, method = 'GET') {
  const isHead = String(method || 'GET').toUpperCase() === 'HEAD';
  const resp = {
    statusCode: 403,
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    body: isHead ? '' : 'Request blocked by Kova RASP.\n',
    isBase64Encoded: false,
  };
  if (schema === 'alb') {
    resp.statusDescription = '403 Forbidden';
  }
  return resp;
}

function collectLambdaResponseHeaders(response) {
  const pairs = [];
  if (response.headers && typeof response.headers === 'object') {
    for (const [k, v] of Object.entries(response.headers)) {
      if (v !== undefined && v !== null) {
        pairs.push([String(k), String(v)]);
      }
    }
  }
  if (response.multiValueHeaders && typeof response.multiValueHeaders === 'object') {
    for (const [k, vals] of Object.entries(response.multiValueHeaders)) {
      if (Array.isArray(vals)) {
        for (const v of vals) {
          if (v !== undefined && v !== null) pairs.push([String(k), String(v)]);
        }
      } else if (vals !== undefined && vals !== null) {
        pairs.push([String(k), String(vals)]);
      }
    }
  }
  // API Gateway v2 / Function URLs top-level `cookies` array carries Set-Cookie strings
  if (Array.isArray(response.cookies)) {
    for (const item of response.cookies) {
      if (typeof item === 'string' && item.trim()) {
        pairs.push(['Set-Cookie', item]);
      }
    }
  }
  return pairs;
}

function inspectLambdaResponse(response, parsed) {
  if (!response || typeof response !== 'object' || response.statusCode === undefined) {
    return false;
  }
  const status = Number.parseInt(String(response.statusCode), 10);
  if (Number.isNaN(status)) return false;

  const headers = collectLambdaResponseHeaders(response);
  let body = null;
  if (response.body !== undefined && response.body !== null && response.body !== '') {
    if (response.isBase64Encoded) {
      try {
        body = Buffer.from(String(response.body), 'base64');
      } catch (_) {
        body = null;
      }
    } else if (Buffer.isBuffer(response.body)) {
      body = response.body;
    } else {
      body = String(response.body);
    }
  }

  return responses.inspect({
    status,
    headers,
    body,
    ownHost: parsed.ownHost,
    secure: parsed.secure,
    blockable: true,
  });
}

function reportRouteOnce(parsed, handlerName) {
  if (!parsed.routeTemplate || !agent.config().collector) return;
  const service = agent.serviceName();
  const key = `${service}\0${parsed.method}\0${parsed.routeTemplate}`;
  if (reportedRoutes.has(key)) return;
  reportedRoutes.add(key);
  sender.sendRoutes(service, FRAMEWORK, [
    {
      method: parsed.method,
      path: parsed.routeTemplate,
      ...(handlerName ? { handler: handlerName } : {}),
    },
  ]);
}

function isKovaBlocked(err) {
  return Boolean(err && (err instanceof KovaBlocked || err.isKovaBlocked));
}

/**
 * Wrap an AWS Lambda handler (async/Promise, callback-style, or sync) with Kova IAST + RASP.
 */
function wrapHandler(handler) {
  if (typeof handler !== 'function' || handler._kovaLambdaWrapped) {
    return handler;
  }

  const handlerName = handler.name || 'handler';

  function kovaLambdaHandler(event, lambdaContext, callback) {
    if (!agent.config().enabled) {
      return handler.apply(this, arguments);
    }
    const parsed = parseEvent(event);
    if (!parsed || !agent.config().shouldInspectPath(parsed.rawPath)) {
      return handler.apply(this, arguments);
    }

    reportRouteOnce(parsed, handlerName);
    const ctx = new RequestContext(
      FRAMEWORK,
      parsed.method,
      parsed.rawPath,
      () => extractSources(event, parsed),
      parsed.routeTemplate ? () => parsed.routeTemplate : null
    );

    const hasCallback = typeof callback === 'function';
    let callbackSettled = false;
    const wrappedCallback = hasCallback
      ? (err, resp) => {
          if (callbackSettled) return;
          callbackSettled = true;
          let finalErr = err;
          let finalResp = resp;
          if (isKovaBlocked(err) || ctx.notes.blocked) {
            finalErr = null;
            finalResp = blockedResponse(parsed.schema, parsed.method);
          } else if (!err && inspectLambdaResponse(finalResp, parsed)) {
            finalResp = blockedResponse(parsed.schema, parsed.method);
          }
          const done = finishContext(ctx, true);
          if (done && typeof done.then === 'function') {
            done.then(
              () => callback(finalErr, finalResp),
              () => callback(finalErr, finalResp)
            );
          } else {
            callback(finalErr, finalResp);
          }
        }
      : undefined;

    const callArgs = hasCallback
      ? [event, lambdaContext, wrappedCallback, ...Array.prototype.slice.call(arguments, 3)]
      : arguments;

    // For callback-style handlers, defer finishContext until the callback or returned Promise settles.
    const invoke = () => {
      let result;
      try {
        result = handler.apply(this, callArgs);
      } catch (err) {
        if (isKovaBlocked(err) || ctx.notes.blocked) {
          const blocked = blockedResponse(parsed.schema, parsed.method);
          if (hasCallback && !callbackSettled) {
            wrappedCallback(null, blocked);
            return undefined;
          }
          return blocked;
        }
        throw err;
      }

      if (result && typeof result.then === 'function') {
        return result.then(
          (resp) => {
            if (ctx.notes.blocked) {
              return blockedResponse(parsed.schema, parsed.method);
            }
            if (inspectLambdaResponse(resp, parsed)) {
              return blockedResponse(parsed.schema, parsed.method);
            }
            return resp;
          },
          (err) => {
            if (isKovaBlocked(err) || ctx.notes.blocked) {
              return blockedResponse(parsed.schema, parsed.method);
            }
            throw err;
          }
        );
      }

      // If a callback was provided and nothing was returned, wait for wrappedCallback.
      if (hasCallback && result === undefined) {
        return undefined;
      }

      if (ctx.notes.blocked) {
        return blockedResponse(parsed.schema, parsed.method);
      }
      if (inspectLambdaResponse(result, parsed)) {
        return blockedResponse(parsed.schema, parsed.method);
      }
      return result;
    };

    if (hasCallback) {
      const out = runWithContext(ctx, invoke, { notify: false });
      if (out && typeof out.then === 'function') {
        return out.then(
          (val) => {
            const done = finishContext(ctx, true);
            return done ? done.then(() => val) : val;
          },
          (err) => {
            const done = finishContext(ctx, true);
            if (done) {
              return done.then(() => {
                throw err;
              });
            }
            throw err;
          }
        );
      }
      if (out !== undefined && !callbackSettled) {
        finishContext(ctx, true);
      }
      return out;
    }

    return runWithContext(ctx, invoke, { notify: true });
  }

  kovaLambdaHandler._kovaLambdaWrapped = true;
  try {
    Object.defineProperty(kovaLambdaHandler, 'name', { value: handlerName, configurable: true });
  } catch (_) {
    // Ignore
  }
  return kovaLambdaHandler;
}

function parseHandlerSpec(spec) {
  const cleaned = String(spec || '').trim();
  const lastSlash = cleaned.lastIndexOf('/');
  const dirPart = lastSlash >= 0 ? cleaned.slice(0, lastSlash + 1) : '';
  const tail = lastSlash >= 0 ? cleaned.slice(lastSlash + 1) : cleaned;
  const dot = tail.indexOf('.');
  if (dot <= 0 || dot === tail.length - 1) return null;
  const modulePart = dirPart + tail.slice(0, dot);
  const attrChain = tail
    .slice(dot + 1)
    .split('.')
    .map((p) => p.trim())
    .filter(Boolean);
  if (!modulePart || attrChain.length === 0) return null;
  return { modulePart, attrChain };
}

function wrapExportAtPath(exportsObj, attrChain) {
  if (!exportsObj || (typeof exportsObj !== 'object' && typeof exportsObj !== 'function')) {
    return exportsObj;
  }
  let target = exportsObj;
  for (let i = 0; i < attrChain.length - 1; i += 1) {
    target = target[attrChain[i]];
    if (!target || (typeof target !== 'object' && typeof target !== 'function')) {
      return exportsObj;
    }
  }
  const leaf = attrChain[attrChain.length - 1];
  if (typeof target[leaf] === 'function' && !target[leaf]._kovaLambdaWrapped) {
    target[leaf] = wrapHandler(target[leaf]);
  }
  return exportsObj;
}

function installHandlerEnvHook(env = process.env) {
  if (!String(env.AWS_LAMBDA_FUNCTION_NAME || '').trim()) return;
  const parsed = parseHandlerSpec(env._HANDLER);
  if (!parsed) return;

  const rawRoot = String(env.LAMBDA_TASK_ROOT || process.cwd()).trim() || process.cwd();
  const roots = [path.resolve(rawRoot)];
  try {
    const real = fs.realpathSync(rawRoot);
    if (!roots.includes(real)) roots.push(real);
  } catch (_) {
    // Directory may not exist yet
  }
  const candidates = new Set();
  for (const root of roots) {
    const basePath = path.resolve(root, parsed.modulePart);
    candidates.add(basePath);
    candidates.add(`${basePath}.js`);
    candidates.add(`${basePath}.cjs`);
    candidates.add(`${basePath}.mjs`);
    candidates.add(path.join(basePath, 'index.js'));
    candidates.add(path.join(basePath, 'index.cjs'));
  }

  hook.registerResolvedHook(
    (resolvedFilename) => {
      const abs = path.resolve(resolvedFilename);
      if (candidates.has(abs)) return true;
      try {
        return candidates.has(fs.realpathSync(abs));
      } catch (_) {
        return false;
      }
    },
    (modExports) => wrapExportAtPath(modExports, parsed.attrChain)
  );
}

function install() {
  // Hook AWS Lambda Node.js Runtime Interface Client when loaded via CJS
  const wrapRic = (mod) => {
    if (mod && typeof mod.load === 'function' && !mod.load._kovaWrapped) {
      const origLoad = mod.load;
      mod.load = function kovaRicLoad() {
        const res = origLoad.apply(this, arguments);
        if (typeof res === 'function') {
          return wrapHandler(res);
        }
        if (res && typeof res.then === 'function') {
          return res.then((fn) => (typeof fn === 'function' ? wrapHandler(fn) : fn));
        }
        return res;
      };
      mod.load._kovaWrapped = true;
    }
    return mod;
  };
  hook.registerModuleHook('aws-lambda-ric/lib/UserFunction', wrapRic);
  hook.registerResolvedHook(
    (filename) => filename.endsWith('/UserFunction.js') || filename.endsWith('\\UserFunction.js'),
    wrapRic
  );

  try {
    installHandlerEnvHook();
  } catch (err) {
    log.debug('failed to install Lambda _HANDLER hook', err);
  }
}

function resetReportedRoutes() {
  reportedRoutes.clear();
}

module.exports = {
  FRAMEWORK,
  parseEvent,
  extractSources,
  blockedResponse,
  wrapHandler,
  parseHandlerSpec,
  installHandlerEnvHook,
  install,
  resetReportedRoutes,
};
