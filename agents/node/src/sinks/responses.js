'use strict';

const zlib = require('node:zlib');
const agent = require('../agent');
const cbom = require('../cbom');
const { Source, busy, current, guard } = require('../context');
const apiSecurity = require('../detection/api_security');
const urlRule = require('../detection/url');
const log = require('../log');

const REDIRECT_RULES = {
  [urlRule.OFFSITE]: {
    rule: 'open-redirect',
    cwe: 601,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input redirected the browser to another site',
  },
  [urlRule.TARGET]: {
    rule: 'open-redirect',
    cwe: 601,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input chose where the browser is redirected',
  },
};

const XSS_RULE = {
  rule: 'reflected-xss',
  cwe: 79,
  kind: 'exploit',
  confidence: 'high',
  message: 'Request input with markup came back unescaped in an HTML page',
};

// Matches iast_agent/sinks/responses.py linear-time markup detection regex.
const TAG = '<\\s*[a-z][a-z0-9-]*(?![a-z0-9-])';
const MARKUP_RE = new RegExp(
  '<\\s*script\\b[^>]*?(?:\\bsrc\\s*=|>\\s*[^<\\s])' +
    '|<\\s*(?:svg|iframe|object|embed|math|applet|marquee)\\b[^<>]*(?:[=/]|>\\s*[^<\\s])' +
    `|${TAG}[^<>]*?[\\s/]on[a-z]+\\s*=` +
    `|${TAG}[^<>]*?\\b(?:href|src|action|formaction|xlink:href|data)\\s*=\\s*(?:['"]\\s*)?` +
    '(?:javascript|vbscript|data)\\s*:' +
    '|[\\"\'`][^\\"\'`<>]*?\\bon[a-z]+\\s*=' +
    '|[\\"\'`]\\s*>\\s*<\\s*[a-z!/]' +
    '|<\\/\\s*(?:script|style|title|textarea|noscript|xmp)\\s*>\\s*<',
  'is'
);

const MAX_MARKUP_SCAN = 32 * 1024;
const MAX_DECOMPRESS_BYTES = 1024 * 1024;

function normalizeHeaders(rawHeaders) {
  const list = [];
  if (!rawHeaders) return list;
  if (Array.isArray(rawHeaders)) {
    for (const pair of rawHeaders) {
      if (Array.isArray(pair) && pair.length >= 2) {
        const k = String(pair[0]);
        const v = pair[1];
        if (Array.isArray(v)) {
          for (const item of v) list.push([k, String(item)]);
        } else if (v !== undefined && v !== null) {
          list.push([k, String(v)]);
        }
      }
    }
    return list;
  }
  if (typeof rawHeaders === 'object') {
    for (const [k, v] of Object.entries(rawHeaders)) {
      if (v === undefined || v === null) continue;
      if (Array.isArray(v)) {
        for (const item of v) list.push([k, String(item)]);
      } else {
        list.push([k, String(v)]);
      }
    }
  }
  return list;
}

function getHeader(headers, name) {
  const lower = name.toLowerCase();
  for (const [k, v] of headers) {
    if (k.toLowerCase() === lower) return v;
  }
  return null;
}

function parseSetCookies(headers) {
  const cookies = [];
  for (const [k, v] of headers) {
    if (k.toLowerCase() !== 'set-cookie') continue;
    const parts = String(v)
      .split(';')
      .map((p) => p.trim());
    if (!parts[0]) continue;
    const eq = parts[0].indexOf('=');
    const cookieName = (eq >= 0 ? parts[0].slice(0, eq) : parts[0]).trim();
    const attrs = Object.create(null);
    for (let i = 1; i < parts.length; i += 1) {
      const part = parts[i];
      if (!part) continue;
      const idx = part.indexOf('=');
      if (idx >= 0) {
        attrs[part.slice(0, idx).trim().toLowerCase()] = part.slice(idx + 1).trim() || true;
      } else {
        attrs[part.toLowerCase()] = true;
      }
    }
    cookies.push([cookieName, attrs]);
  }
  return cookies;
}

function decompressBody(buffer, contentEncoding) {
  if (!buffer) return '';
  if (typeof buffer === 'string') return buffer;
  if (!Buffer.isBuffer(buffer)) return String(buffer);

  const enc = String(contentEncoding || '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  try {
    if (enc === 'gzip' || enc === 'x-gzip') {
      return zlib.gunzipSync(buffer, { maxOutputLength: MAX_DECOMPRESS_BYTES }).toString('utf8');
    }
    if (enc === 'deflate') {
      try {
        return zlib.inflateSync(buffer, { maxOutputLength: MAX_DECOMPRESS_BYTES }).toString('utf8');
      } catch (_) {
        return zlib.inflateRawSync(buffer, { maxOutputLength: MAX_DECOMPRESS_BYTES }).toString('utf8');
      }
    }
    if (enc === 'br' && typeof zlib.brotliDecompressSync === 'function') {
      return zlib
        .brotliDecompressSync(buffer, { maxOutputLength: MAX_DECOMPRESS_BYTES })
        .toString('utf8');
    }
  } catch (_) {
    return '';
  }
  return buffer.toString('utf8');
}

function analyzeRedirect(ctx, target, ownHost, location = null, blockable = true) {
  let worst = null;
  for (const source of ctx.sources) {
    const val = source.value;
    if (val.length < 3 && !urlRule.hasMeta(val)) continue;
    const verdict = urlRule.classifyRedirect(target, val, ownHost);
    if (verdict && (!worst || urlRule.rank(verdict) > urlRule.rank(worst[0]))) {
      worst = [verdict, source];
    }
  }
  if (!worst) return null;
  return agent.emit(
    ctx,
    REDIRECT_RULES[worst[0]],
    'redirect (Location header)',
    target,
    worst[1],
    { location, blockable }
  );
}

function analyzeCookie(ctx, name, attributes, secure = false, location = null) {
  if (attributes['max-age'] !== undefined && attributes['max-age'] !== true) {
    const parsed = Number.parseInt(String(attributes['max-age']), 10);
    if (!Number.isNaN(parsed) && parsed <= 0) {
      return null; // cookie deletion
    }
  }
  if (attributes.expires && String(attributes.expires).includes('1970')) {
    return null; // cookie deletion
  }
  const missing = [];
  if (!('httponly' in attributes)) missing.push('HttpOnly');
  if (!('samesite' in attributes)) missing.push('SameSite');
  if (secure && !('secure' in attributes)) missing.push('Secure');
  if (missing.length === 0) return null;

  const flags =
    missing.length === 1
      ? missing[0]
      : `${missing.slice(0, -1).join(', ')} and ${missing[missing.length - 1]}`;
  const ruleSpec = {
    rule: 'insecure-cookie',
    cwe: 1004,
    kind: 'vulnerable',
    confidence: 'high',
    message: `A cookie is set without ${flags}`,
  };
  const attrStr = Object.entries(attributes)
    .map(([k, v]) => (v === true ? `; ${k}` : `; ${k}=${v}`))
    .join('');
  const shown = `${name}=<redacted>${attrStr}`;
  return agent.emit(ctx, ruleSpec, 'Set-Cookie header', shown, new Source('response', name, ''), {
    location,
    repeat: false,
  });
}

function analyzeReflection(ctx, body, location = null, blockable = true) {
  if (!body || typeof body !== 'string') return null;
  let best = null;
  for (const source of ctx.sources) {
    const val = source.value;
    if (val.length >= 3 && body.includes(val) && MARKUP_RE.test(val.slice(0, MAX_MARKUP_SCAN))) {
      if (!best || val.length > best.value.length) {
        best = source;
      }
    }
  }
  if (!best) return null;
  const idx = body.indexOf(best.value);
  const snippet = body.slice(Math.max(0, idx - 80), idx + best.value.length + 80);
  return agent.emit(ctx, XSS_RULE, 'HTML response', snippet, best, { location, blockable });
}

function analyzeCors(ctx, allowOrigin, allowCredentials, ownHost = '', location = null, blockable = true, reqOrigin = null) {
  let originSrc = null;
  let originVal = reqOrigin;
  if (originVal === null || originVal === undefined) {
    for (const src of ctx.sources) {
      if (src.origin === 'header' && src.name.toLowerCase() === 'origin') {
        originSrc = src;
        originVal = src.value;
        break;
      }
    }
  } else {
    originSrc = new Source('header', 'Origin', originVal);
  }
  const verdict = apiSecurity.classifyCors(originVal || '', ownHost, allowOrigin, Boolean(allowCredentials));
  if (!verdict) return null;
  const ruleSpec = {
    rule: 'cors-misconfiguration',
    cwe: 942,
    kind: verdict.kind,
    confidence: 'high',
    message: verdict.message,
  };
  const shown = `Access-Control-Allow-Origin: ${allowOrigin}; Access-Control-Allow-Credentials: true`;
  const source = originSrc || new Source('header', 'Origin', originVal || '');
  return agent.emit(ctx, ruleSpec, 'CORS response headers', shown, source, {
    location,
    blockable: blockable && verdict.kind === 'exploit',
    repeat: verdict.kind === 'exploit',
  });
}

function analyzeJwt(ctx, status, location = null, blockable = true, explicitToken = null) {
  if (status < 200 || status >= 400) return null;
  const candidates = [];
  if (explicitToken !== null && explicitToken !== undefined) {
    candidates.push([new Source('header', 'Authorization', explicitToken), explicitToken]);
  } else {
    for (const src of ctx.sources) {
      if ((src.origin === 'header' && src.name.toLowerCase() === 'authorization') || src.origin === 'cookie') {
        if (src.value && src.value.includes('eyJ') && src.value.split('.').length >= 3) {
          candidates.push([src, src.value]);
        }
      }
    }
  }
  for (const [src, raw] of candidates) {
    const alg = apiSecurity.extractJwtAlgorithm(raw);
    if (alg) {
      cbom.recordJwt(alg, location);
    }
    const verdict = apiSecurity.classifyJwt(raw, status);
    if (!verdict) continue;
    const ruleSpec = {
      rule: 'insecure-jwt',
      cwe: 347,
      kind: verdict.kind,
      confidence: 'high',
      message: verdict.message,
    };
    // Redact raw JWT bearer token so credentials/claims never leave the process.
    const redactedSrc = new Source(src.origin, src.name, `<${verdict.summary}>`);
    return agent.emit(ctx, ruleSpec, 'JWT authentication', verdict.summary, redactedSrc, {
      location,
      blockable: blockable && verdict.kind === 'exploit',
      repeat: verdict.kind === 'exploit',
    });
  }
  return null;
}

function inspect({
  status = 200,
  headers = [],
  body = null,
  ownHost = '',
  secure = false,
  location = null,
  blockable = true,
  cookies = null,
} = {}) {
  if (!agent.config().enabled || busy()) return false;
  const ctx = current();
  if (!ctx) return false;

  const pairs = normalizeHeaders(headers);
  const findings = [];
  try {
    guard(() => {
      if (status >= 300 && status < 400) {
        const target = getHeader(pairs, 'location');
        if (target) {
          findings.push(analyzeRedirect(ctx, target, ownHost, location, blockable));
        }
      }
      const cookieList = cookies !== null ? cookies : parseSetCookies(pairs);
      for (const [name, attrs] of cookieList) {
        findings.push(analyzeCookie(ctx, name, attrs, secure, location));
      }
      const acao = getHeader(pairs, 'access-control-allow-origin');
      if (acao) {
        const acac = String(getHeader(pairs, 'access-control-allow-credentials') || '').trim().toLowerCase() === 'true';
        if (acac) {
          findings.push(analyzeCors(ctx, acao, true, ownHost, location, blockable));
        }
      }
      if (status >= 200 && status < 400) {
        findings.push(analyzeJwt(ctx, status, location, blockable));
      }
      if (body) {
        const ct = (getHeader(pairs, 'content-type') || '').toLowerCase();
        const isHtml = !ct || ct.includes('text/html') || ct.includes('application/xhtml+xml');
        if (isHtml) {
          const enc = getHeader(pairs, 'content-encoding') || '';
          const decoded = Buffer.isBuffer(body) ? decompressBody(body, enc) : String(body);
          if (decoded) {
            findings.push(analyzeReflection(ctx, decoded, location, blockable));
          }
        }
      }
    });
  } catch (err) {
    log.debug('response analysis failed', err);
    return false;
  }
  return findings.some((f) => Boolean(f && f.blocked));
}

function writeBlockedResponse(res, req, origWriteHead = null, origEnd = null) {
  if (!res || res.writableEnded || res.destroyed) return;
  const method = String((req && req.method) || 'GET').toUpperCase();
  const payload = method === 'HEAD' ? Buffer.alloc(0) : Buffer.from('Forbidden by Kova RASP\n', 'utf8');
  const writeHead = origWriteHead || res.writeHead.bind(res);
  const end = origEnd || res.end.bind(res);
  try {
    if (!res.headersSent) {
      writeHead(403, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Content-Length': method === 'HEAD' ? 0 : payload.length,
      });
    }
    end(payload);
  } catch (_) {
    // Socket may already be closed
  }
}

module.exports = {
  normalizeHeaders,
  getHeader,
  parseSetCookies,
  decompressBody,
  analyzeRedirect,
  analyzeCookie,
  analyzeReflection,
  analyzeCors,
  analyzeJwt,
  inspect,
  writeBlockedResponse,
};
