'use strict';

const http = require('node:http');
const https = require('node:https');
const agent = require('../agent');
const { RequestContext, finishContext, runWithContext } = require('../context');
const { KovaBlocked } = require('../errors');
const log = require('../log');
const responses = require('../sinks/responses');
const sources = require('../sources');

const MAX_SNIFF_REQ_BYTES = 256 * 1024;
const MAX_BUFFER_RES_BYTES = 512 * 1024;

let installed = false;

function extractPathname(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '/';
  const q = rawUrl.indexOf('?');
  const p = q >= 0 ? rawUrl.slice(0, q) : rawUrl;
  return p || '/';
}

function sniffRequestBody(req, ctx) {
  if (!req || typeof req.emit !== 'function' || req._kovaSniffing) return;
  req._kovaSniffing = true;
  const chunks = [];
  let total = 0;
  let parsed = false;
  const origEmit = req.emit;

  function flushBody() {
    if (parsed) return;
    parsed = true;
    if (chunks.length === 0) return;
    try {
      const ct = (req.headers && req.headers['content-type']) || '';
      const raw = Buffer.concat(chunks);
      ctx.addSources(sources.fromBody(raw, ct));
    } catch (_) {
      // Fail open
    }
  }

  req.emit = function kovaReqEmit(event, arg) {
    if (event === 'data' && arg && total < MAX_SNIFF_REQ_BYTES) {
      const buf = Buffer.isBuffer(arg) ? arg : Buffer.from(String(arg));
      const room = MAX_SNIFF_REQ_BYTES - total;
      chunks.push(buf.length > room ? buf.subarray(0, room) : buf);
      total += Math.min(buf.length, room);
    } else if (event === 'end') {
      flushBody();
    }
    return origEmit.apply(this, arguments);
  };
}

function getOwnHost(req) {
  const host = (req && req.headers && (req.headers['x-forwarded-host'] || req.headers.host)) || '';
  return String(host).split(',')[0].trim();
}

function isSecureRequest(req) {
  if (req && req.socket && req.socket.encrypted) return true;
  const proto = (req && req.headers && req.headers['x-forwarded-proto']) || '';
  return String(proto).split(',')[0].trim().toLowerCase() === 'https';
}

function collectResponseHeaders(res, explicitHeaders) {
  const map = Object.create(null);
  if (typeof res.getHeaders === 'function') {
    for (const [k, v] of Object.entries(res.getHeaders())) {
      map[k.toLowerCase()] = v;
    }
  }
  if (explicitHeaders) {
    if (Array.isArray(explicitHeaders)) {
      for (let i = 0; i + 1 < explicitHeaders.length; i += 2) {
        const k = String(explicitHeaders[i]).toLowerCase();
        const v = explicitHeaders[i + 1];
        if (k === 'set-cookie' && map[k]) {
          map[k] = Array.isArray(map[k]) ? [...map[k], v] : [map[k], v];
        } else {
          map[k] = v;
        }
      }
    } else if (typeof explicitHeaders === 'object') {
      for (const [k, v] of Object.entries(explicitHeaders)) {
        map[k.toLowerCase()] = v;
      }
    }
  }
  return map;
}

function wrapResponse(req, res, ctx) {
  if (!res || res._kovaWrapped) return;
  res._kovaWrapped = true;

  const origWriteHead = res.writeHead.bind(res);
  const origWrite = res.write.bind(res);
  const origEnd = res.end.bind(res);

  let pendingHead = null;
  let bufferedChunks = [];
  let bufferedBytes = 0;
  let buffering = true;
  let flushed = false;

  function isHtmlOrUnknown(headersObj) {
    const ct = headersObj['content-type'];
    if (!ct) return true;
    const lower = String(Array.isArray(ct) ? ct[0] : ct).toLowerCase();
    return lower.includes('text/html') || lower.includes('application/xhtml+xml');
  }

  function flushBufferedToWire() {
    if (flushed) return;
    flushed = true;
    buffering = false;
    if (pendingHead) {
      origWriteHead(...pendingHead.args);
      pendingHead = null;
    }
    for (const item of bufferedChunks) {
      origWrite(item.chunk, item.encoding);
    }
    bufferedChunks = [];
  }

  res.writeHead = function kovaWriteHead(statusCode, statusMessage, headers) {
    if (ctx.notes.blocked) {
      return res;
    }
    if (flushed || !buffering) {
      return origWriteHead.apply(this, arguments);
    }
    let hdrArg = headers;
    if (statusMessage && typeof statusMessage === 'object') {
      hdrArg = statusMessage;
    }
    const merged = collectResponseHeaders(res, hdrArg);
    const code = Number(statusCode) || res.statusCode || 200;

    if (!isHtmlOrUnknown(merged) && !(code >= 300 && code < 400)) {
      // Non-HTML, non-redirect response: inspect cookies now and stream straight through.
      if (!res._kovaInspected) {
        responses.inspect({
          status: code,
          headers: merged,
          body: null,
          ownHost: getOwnHost(req),
          secure: isSecureRequest(req),
          blockable: false,
        });
        res._kovaInspected = true;
      }
      buffering = false;
      flushed = true;
      return origWriteHead.apply(this, arguments);
    }

    // Hold writeHead until end() so we can replace with 403 if XSS or open redirect is blocked.
    res.statusCode = code;
    pendingHead = { args: [...arguments], headers: hdrArg };
    return res;
  };

  res.write = function kovaWrite(chunk, encoding, cb) {
    if (ctx.notes.blocked) {
      if (typeof encoding === 'function') encoding();
      else if (typeof cb === 'function') cb();
      return true;
    }
    if (!buffering || flushed) {
      return origWrite.apply(this, arguments);
    }
    const headersNow = collectResponseHeaders(res, pendingHead && pendingHead.headers);
    if (!isHtmlOrUnknown(headersNow)) {
      flushBufferedToWire();
      return origWrite.apply(this, arguments);
    }
    if (chunk !== undefined && chunk !== null) {
      const enc = typeof encoding === 'string' ? encoding : undefined;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), enc || 'utf8');
      if (bufferedBytes + buf.length > MAX_BUFFER_RES_BYTES) {
        flushBufferedToWire();
        return origWrite.apply(this, arguments);
      }
      bufferedChunks.push({ chunk: buf, encoding: undefined });
      bufferedBytes += buf.length;
    }
    if (typeof encoding === 'function') encoding();
    else if (typeof cb === 'function') cb();
    return true;
  };

  res.end = function kovaEnd(chunk, encoding, cb) {
    const callback =
      typeof chunk === 'function' ? chunk : typeof encoding === 'function' ? encoding : cb;

    if (ctx.notes.blocked) {
      responses.writeBlockedResponse(res, req, origWriteHead, origEnd);
      if (typeof callback === 'function') callback();
      return res;
    }

    if (buffering && !flushed) {
      if (chunk !== undefined && chunk !== null && typeof chunk !== 'function') {
        const enc = typeof encoding === 'string' ? encoding : undefined;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), enc || 'utf8');
        bufferedChunks.push({ chunk: buf, encoding: undefined });
        bufferedBytes += buf.length;
      }

      const headersNow = collectResponseHeaders(res, pendingHead && pendingHead.headers);
      const status = res.statusCode || (pendingHead && Number(pendingHead.args[0])) || 200;
      const bodyBuf = bufferedChunks.length > 0 ? Buffer.concat(bufferedChunks.map((c) => c.chunk)) : null;

      let blocked = false;
      if (!res._kovaInspected) {
        blocked = responses.inspect({
          status,
          headers: headersNow,
          body: bodyBuf,
          ownHost: getOwnHost(req),
          secure: isSecureRequest(req),
          blockable: !res.headersSent,
        });
        res._kovaInspected = true;
      }

      if (blocked && !res.headersSent) {
        ctx.notes.blocked = true;
        pendingHead = null;
        bufferedChunks = [];
        responses.writeBlockedResponse(res, req, origWriteHead, origEnd);
        if (typeof callback === 'function') callback();
        return res;
      }

      // Not blocked: flush held headers and body cleanly.
      flushed = true;
      buffering = false;
      if (pendingHead) {
        origWriteHead(...pendingHead.args);
        pendingHead = null;
      }
      const chunksToSend = bufferedChunks;
      bufferedChunks = [];
      if (chunksToSend.length === 0) {
        return origEnd(callback);
      }
      for (let i = 0; i < chunksToSend.length - 1; i += 1) {
        origWrite(chunksToSend[i].chunk);
      }
      return origEnd(chunksToSend[chunksToSend.length - 1].chunk, callback);
    }

    return origEnd.apply(this, arguments);
  };
}

function patchServerClass(ServerCtor) {
  if (!ServerCtor || !ServerCtor.prototype || ServerCtor.prototype.emit._kovaWrapped) return;
  const origEmit = ServerCtor.prototype.emit;

  function kovaServerEmit(event, req, res) {
    if (event !== 'request' || !req || !res || this._kovaIgnore) {
      return origEmit.apply(this, arguments);
    }
    if (req._kovaContext) {
      return origEmit.apply(this, arguments);
    }

    const rawUrl = req.url || '/';
    const pathname = extractPathname(rawUrl);
    if (!agent.config().shouldInspectPath(pathname)) {
      return origEmit.apply(this, arguments);
    }
    const method = String(req.method || 'GET').toUpperCase();
    const ctx = new RequestContext(
      'http',
      method,
      pathname,
      () => [...sources.fromQuery(rawUrl), ...sources.fromHeaders(req.headers, req.rawHeaders)],
      null
    );
    req._kovaContext = ctx;

    sniffRequestBody(req, ctx);
    wrapResponse(req, res, ctx);

    const done = () => finishContext(ctx, true);
    res.once('finish', done);
    res.once('close', done);

    return runWithContext(
      ctx,
      () => {
        try {
          return origEmit.apply(this, arguments);
        } catch (err) {
          if (err && (err instanceof KovaBlocked || err.isKovaBlocked)) {
            ctx.notes.blocked = err.finding || true;
            responses.writeBlockedResponse(res, req);
            return true;
          }
          throw err;
        }
      },
      { notify: false }
    );
  }

  kovaServerEmit._kovaWrapped = true;
  ServerCtor.prototype.emit = kovaServerEmit;
}

function install() {
  if (installed) return;
  try {
    patchServerClass(http.Server);
    if (https.Server && https.Server.prototype.emit !== http.Server.prototype.emit) {
      patchServerClass(https.Server);
    }
    installed = true;
  } catch (err) {
    log.debug('failed to instrument node:http server', err);
  }
}

module.exports = {
  install,
  getOwnHost,
  isSecureRequest,
};
