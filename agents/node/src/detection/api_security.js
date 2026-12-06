'use strict';

/**
 * Modern API security detectors: dangerous CORS reflection and insecure JWT acceptance.
 * Zero third-party dependencies: uses only Node.js built-ins (node:crypto, node:net, URL).
 */
const crypto = require('node:crypto');
const net = require('node:net');

const TWO_LABEL_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
  'com.au', 'net.au', 'org.au', 'edu.au',
  'com.br', 'net.br', 'org.br',
  'co.jp', 'ne.jp', 'or.jp',
  'co.nz', 'co.in', 'com.mx', 'com.es', 'com.ar',
]);

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '::1']);

const WEAK_JWT_SECRETS = [
  'secret',
  'secret123',
  'password',
  '123456',
  'changeme',
  'jwt_secret',
  'jwt-secret',
  'supersecret',
  'mysecret',
  'default',
  'test',
  'admin',
  'dev',
  'your-256-bit-secret',
  'shhhhh',
];

const HMAC_ALGS = {
  HS256: 'sha256',
  HS384: 'sha384',
  HS512: 'sha512',
};

const MAX_JWT_LEN = 16 * 1024;
const MAX_CACHE_ENTRIES = 2048;
const weakCache = new Map();

function stripHostPort(raw) {
  let host = String(raw || '').trim().toLowerCase();
  if (!host) return '';
  if (host.includes('://')) {
    try {
      return new URL(host).hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    } catch (_) {
      return '';
    }
  }
  if (host.startsWith('[')) {
    const end = host.indexOf(']');
    return end > 0 ? host.slice(1, end).toLowerCase() : host;
  }
  const colonIdx = host.indexOf(':');
  if (colonIdx >= 0 && host.indexOf(':', colonIdx + 1) === -1) {
    host = host.slice(0, colonIdx);
  }
  return host.replace(/\.$/, '');
}

function originHostname(origin) {
  const raw = String(origin || '').trim();
  if (!raw || raw.toLowerCase() === 'null') return '';
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    return parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  } catch (_) {
    return '';
  }
}

function registrableSite(host) {
  const parts = host.split('.').filter(Boolean);
  if (parts.length < 2) return '';
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (TWO_LABEL_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

function isSameSite(origin, ownHost) {
  const origHost = originHostname(origin);
  const own = stripHostPort(ownHost);
  if (!origHost || !own) return false;
  if (origHost === own) return true;
  if (LOOPBACK_HOSTS.has(origHost) && LOOPBACK_HOSTS.has(own)) return true;
  if (net.isIP(origHost) !== 0 || net.isIP(own) !== 0) return false;
  const siteOrig = registrableSite(origHost);
  const siteOwn = registrableSite(own);
  return Boolean(siteOrig && siteOwn && siteOrig === siteOwn);
}

function classifyCors(origin, ownHost, allowOrigin, allowCredentials) {
  if (!allowCredentials) return null;
  const acao = String(allowOrigin || '').trim();
  if (!acao) return null;
  if (acao === '*') {
    return {
      kind: 'vulnerable',
      message: "CORS sets wildcard '*' alongside Access-Control-Allow-Credentials: true",
    };
  }
  if (acao.toLowerCase() === 'null') {
    return {
      kind: 'exploit',
      message: "CORS allows the 'null' origin with Access-Control-Allow-Credentials: true",
    };
  }
  const reqOrig = String(origin || '').trim();
  if (reqOrig && acao.toLowerCase() === reqOrig.toLowerCase()) {
    if (!isSameSite(reqOrig, ownHost)) {
      return {
        kind: 'exploit',
        message: 'CORS reflected an untrusted cross-site Origin header with Access-Control-Allow-Credentials: true',
      };
    }
  }
  return null;
}

function extractJwtCandidate(raw) {
  if (!raw || typeof raw !== 'string') return null;
  let val = raw.trim();
  if (val.length > MAX_JWT_LEN) return null;
  if (val.length >= 7 && val.slice(0, 7).toLowerCase() === 'bearer ') {
    val = val.slice(7).trim();
  }
  if (!val.startsWith('eyJ')) return null;
  const parts = val.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1]) return null;
  return val;
}

function b64urlDecode(segment) {
  if (!segment || segment.length > 8192) return null;
  if (!/^[A-Za-z0-9_-]+=*$/.test(segment)) return null;
  try {
    return Buffer.from(segment, 'base64url');
  } catch (_) {
    return null;
  }
}

function isDangerousKid(kid) {
  if (!kid || typeof kid !== 'string') return false;
  const low = kid.toLowerCase();
  if (kid.includes('..') || kid.startsWith('/') || kid.startsWith('\\')) return true;
  for (const tok of ["'", '"', ';', '--', 'union ', '/dev/null', '/etc/']) {
    if (low.includes(tok)) return true;
  }
  return false;
}

function matchesWeakSecret(alg, signingInput, sigB64) {
  const hashAlg = HMAC_ALGS[alg];
  if (!hashAlg) return false;
  const sigBytes = b64urlDecode(sigB64);
  if (!sigBytes || sigBytes.length === 0) return false;
  const inputHash = crypto.createHash('sha256').update(signingInput, 'ascii').digest('hex').slice(0, 16);
  const cacheKey = `${alg}:${sigB64}:${inputHash}`;
  if (weakCache.has(cacheKey)) return weakCache.get(cacheKey);

  let matched = false;
  for (const secret of WEAK_JWT_SECRETS) {
    const expected = crypto.createHmac(hashAlg, secret).update(signingInput, 'ascii').digest();
    if (expected.length === sigBytes.length && crypto.timingSafeEqual(expected, sigBytes)) {
      matched = true;
      break;
    }
  }
  if (weakCache.size >= MAX_CACHE_ENTRIES) weakCache.clear();
  weakCache.set(cacheKey, matched);
  return matched;
}

function extractJwtAlgorithm(rawToken) {
  const token = extractJwtCandidate(rawToken);
  if (!token) return null;
  const hB64 = token.split('.', 1)[0];
  const headerBuf = b64urlDecode(hB64);
  if (!headerBuf) return null;
  try {
    const header = JSON.parse(headerBuf.toString('utf8'));
    if (!header || typeof header !== 'object' || Array.isArray(header)) return null;
    if (header.alg === undefined || header.alg === null) return null;
    const alg = String(header.alg).trim();
    return alg || null;
  } catch (_) {
    return null;
  }
}

function classifyJwt(rawToken, status) {
  if (status < 200 || status >= 400) return null;
  const token = extractJwtCandidate(rawToken);
  if (!token) return null;
  const [hB64, pB64, sB64] = token.split('.');
  const headerBuf = b64urlDecode(hB64);
  if (!headerBuf) return null;
  let header;
  try {
    header = JSON.parse(headerBuf.toString('utf8'));
  } catch (_) {
    return null;
  }
  if (!header || typeof header !== 'object' || Array.isArray(header)) return null;
  if (header.alg === undefined || header.alg === null) return null;

  const alg = String(header.alg).trim();
  const algLower = alg.toLowerCase();
  const algUpper = alg.toUpperCase();

  if (algLower === 'none') {
    return {
      kind: 'exploit',
      message: "Application accepted an unsigned JWT with alg='none'",
      summary: `JWT alg=${alg} (unsigned)`,
    };
  }
  if (!sB64) {
    return {
      kind: 'exploit',
      message: `Application accepted an unsigned JWT with empty signature (alg=${alg})`,
      summary: `JWT alg=${alg} (empty signature)`,
    };
  }
  if (header.jwk && typeof header.jwk === 'object' && !Array.isArray(header.jwk)) {
    return {
      kind: 'exploit',
      message: "Application accepted a JWT carrying an attacker-controlled 'jwk' header",
      summary: `JWT alg=${alg} (embedded jwk)`,
    };
  }
  for (const keyHdr of ['jku', 'x5u']) {
    if (typeof header[keyHdr] === 'string' && header[keyHdr].trim()) {
      return {
        kind: 'exploit',
        message: `Application accepted a JWT specifying a remote '${keyHdr}' key URL`,
        summary: `JWT alg=${alg} (${keyHdr} header)`,
      };
    }
  }
  if (typeof header.kid === 'string' && isDangerousKid(header.kid)) {
    return {
      kind: 'exploit',
      message: "Application accepted a JWT with an injection payload in the 'kid' header",
      summary: `JWT alg=${alg} (unsafe kid)`,
    };
  }
  if (HMAC_ALGS[algUpper] && matchesWeakSecret(algUpper, `${hB64}.${pB64}`, sB64)) {
    return {
      kind: 'vulnerable',
      message: `Application accepted a ${algUpper} JWT signed with a well-known weak secret`,
      summary: `JWT alg=${algUpper} (weak HMAC secret)`,
    };
  }
  return null;
}

module.exports = {
  isSameSite,
  classifyCors,
  extractJwtCandidate,
  extractJwtAlgorithm,
  classifyJwt,
};
