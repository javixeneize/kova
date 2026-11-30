'use strict';

const net = require('node:net');

const INTERNAL = 'internal';
const DESTINATION = 'destination';
const OFFSITE = 'offsite';
const TARGET = 'target';

const RANK = Object.freeze({
  [TARGET]: 1,
  [DESTINATION]: 2,
  [OFFSITE]: 3,
  [INTERNAL]: 4,
});

const INTERNAL_NAMES = new Set([
  'localhost',
  'metadata',
  'metadata.google.internal',
  'instance-data',
]);
const WEB_SCHEMES = new Set(['http', 'https']);
const SCRIPT_SCHEMES = new Set(['javascript', 'data', 'vbscript']);

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function hasMeta(value) {
  if (!value) return false;
  return (
    value.includes('://') ||
    value.startsWith('//') ||
    value.startsWith('/\\') ||
    value.startsWith('\\\\')
  );
}

/**
 * Lightweight RFC 3986 URL splitter matching Python's `urllib.parse.urlsplit` behavior
 * (handles non-standard schemes, unescaped chars, and scheme-relative `//host/path`).
 */
function safeUrlsplit(target) {
  if (typeof target !== 'string') return null;
  // Reject ASCII control characters inside URLs if malformed
  const m = /^(?:([a-zA-Z][a-zA-Z0-9+.-]*):)?(?:\/\/([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/.exec(
    target
  );
  if (!m) return null;
  const scheme = (m[1] || '').toLowerCase();
  const netloc = m[2] !== undefined ? m[2] : '';
  const pathname = m[3] || '';
  const query = m[4] || '';
  const fragment = m[5] || '';

  let hostname = '';
  if (netloc) {
    const atIdx = netloc.lastIndexOf('@');
    const hostport = atIdx >= 0 ? netloc.slice(atIdx + 1) : netloc;
    if (hostport.startsWith('[')) {
      const close = hostport.indexOf(']');
      if (close < 0) return null;
      hostname = hostport.slice(1, close).toLowerCase();
    } else {
      const colon = hostport.indexOf(':');
      hostname = (colon >= 0 ? hostport.slice(0, colon) : hostport).toLowerCase();
    }
  }

  return { scheme, netloc, hostname, pathname, query, fragment };
}

function ipv4ToUint32(a, b, c, d) {
  return (((a & 0xff) << 24) | ((b & 0xff) << 16) | ((c & 0xff) << 8) | (d & 0xff)) >>> 0;
}

function isInternalIpv4Int(ipInt) {
  const a = (ipInt >>> 24) & 0xff;
  const b = (ipInt >>> 16) & 0xff;
  const c = (ipInt >>> 8) & 0xff;
  // 0.0.0.0/8 (unspecified / "this network")
  if (a === 0) return true;
  // 10.0.0.0/8 (RFC 1918 private)
  if (a === 10) return true;
  // 100.64.0.0/10 (RFC 6598 CGNAT / Alibaba cloud metadata 100.100.100.200)
  if (a === 100 && b >= 64 && b <= 127) return true;
  // 127.0.0.0/8 (loopback)
  if (a === 127) return true;
  // 169.254.0.0/16 (link-local / AWS/GCP/Azure metadata 169.254.169.254)
  if (a === 169 && b === 254) return true;
  // 172.16.0.0/12 (RFC 1918 private)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.0.0.0/24 (IETF protocol assignments)
  if (a === 192 && b === 0 && c === 0) return true;
  // 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (TEST-NET)
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  // 192.168.0.0/16 (RFC 1918 private)
  if (a === 192 && b === 168) return true;
  // 198.18.0.0/15 (benchmarking)
  if (a === 198 && (b === 18 || b === 19)) return true;
  // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved / broadcast)
  if (a >= 224) return true;
  return false;
}

function parseLegacyIpv4(host) {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4 || parts.some((p) => !p)) {
    return null;
  }
  const nums = [];
  for (const part of parts) {
    let val;
    if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
      val = Number.parseInt(part, 16);
    } else if (part.length > 1 && /^0[0-7]+$/.test(part)) {
      val = Number.parseInt(part, 8);
    } else if (/^\d+$/.test(part)) {
      val = Number.parseInt(part, 10);
    } else {
      return null;
    }
    if (!Number.isSafeInteger(val) || val < 0) return null;
    nums.push(val);
  }
  for (let i = 0; i < nums.length - 1; i += 1) {
    if (nums[i] > 0xff) return null;
  }
  const shift = 8 * (4 - nums.length);
  const maxLast = 2 ** (8 + shift);
  if (nums[nums.length - 1] >= maxLast) return null;

  let value = nums[nums.length - 1];
  for (let i = 0; i < nums.length - 1; i += 1) {
    value += nums[i] * 2 ** (8 * (3 - i));
  }
  if (value > 0xffffffff) return null;
  return value >>> 0;
}

function parseIpv6Hextets(addr) {
  // Strip optional zone id (%eth0)
  const zone = addr.indexOf('%');
  const raw = zone >= 0 ? addr.slice(0, zone) : addr;
  if (!raw || !raw.includes(':')) return null;

  // Handle dotted-quad IPv4 suffix (e.g. ::ffff:127.0.0.1 or 64:ff9b::169.254.169.254)
  let expanded = raw;
  const lastColon = raw.lastIndexOf(':');
  const tail = raw.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseLegacyIpv4(tail);
    if (v4 === null || !net.isIPv4(tail)) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    expanded = `${raw.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const dbl = expanded.indexOf('::');
  if (dbl !== expanded.lastIndexOf('::')) return null;

  let left = [];
  let right = [];
  if (dbl >= 0) {
    const lStr = expanded.slice(0, dbl);
    const rStr = expanded.slice(dbl + 2);
    left = lStr ? lStr.split(':') : [];
    right = rStr ? rStr.split(':') : [];
    if (left.length + right.length > 7) return null;
  } else {
    left = expanded.split(':');
    if (left.length !== 8) return null;
  }

  const zeros = new Array(8 - left.length - right.length).fill('0');
  const full = [...left, ...zeros, ...right];
  if (full.length !== 8) return null;

  const out = [];
  for (const h of full) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return null;
    out.push(Number.parseInt(h, 16));
  }
  return out;
}

function isInternalIpv6(h) {
  // Unspecified :: (all zeros)
  if (h.every((x) => x === 0)) return true;
  // Loopback ::1
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1) {
    return true;
  }
  // IPv4-mapped ::ffff:0:0/96
  if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff) {
    const v4 = (((h[6] << 16) | h[7]) >>> 0);
    return isInternalIpv4Int(v4);
  }
  // NAT64 64:ff9b::/96 (RFC 6052)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    const v4 = (((h[6] << 16) | h[7]) >>> 0);
    return isInternalIpv4Int(v4);
  }
  // 6to4 2002::/16 (RFC 3056) — embedded IPv4 in bits 16..47 (h[1], h[2])
  if (h[0] === 0x2002) {
    const v4 = (((h[1] << 16) | h[2]) >>> 0);
    if (isInternalIpv4Int(v4)) return true;
  }
  // Teredo 2001:0000::/32 (RFC 4380) — server IPv4 in h[2..3], obfuscated client IPv4 in ~h[6..7]
  if (h[0] === 0x2001 && h[1] === 0x0000) {
    const serverV4 = (((h[2] << 16) | h[3]) >>> 0);
    const clientV4 = (((~h[6] & 0xffff) << 16) | (~h[7] & 0xffff)) >>> 0;
    if (isInternalIpv4Int(serverV4) || isInternalIpv4Int(clientV4)) return true;
  }
  // Unique Local fc00::/7 (fc00..fdff)
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  // Link-Local fe80::/10
  if ((h[0] & 0xffc0) === 0xfe80) return true;
  // Site-Local fec0::/10 (deprecated private)
  if ((h[0] & 0xffc0) === 0xfec0) return true;
  // Multicast ff00::/8
  if ((h[0] & 0xff00) === 0xff00) return true;
  // Documentation 2001:db8::/32
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
  return false;
}

function isInternal(rawHost) {
  const host = String(rawHost || '')
    .replace(/^\[+|\]+$/g, '')
    .replace(/\.+$/, '')
    .toLowerCase();
  if (!host) return false;
  if (
    INTERNAL_NAMES.has(host) ||
    host.endsWith('.localhost') ||
    host.endsWith('.internal') ||
    host.endsWith('.local')
  ) {
    return true;
  }

  if (net.isIPv4(host)) {
    const p = host.split('.').map(Number);
    return isInternalIpv4Int(ipv4ToUint32(p[0], p[1], p[2], p[3]));
  }

  if (host.includes(':')) {
    const h = parseIpv6Hextets(host);
    if (h) return isInternalIpv6(h);
  }

  const legacy = parseLegacyIpv4(host);
  if (legacy !== null) {
    return isInternalIpv4Int(legacy);
  }
  return false;
}

function hostSpan(target, parts) {
  if (!parts.netloc) return null;
  const schemeSep = target.indexOf('://');
  const searchFrom = schemeSep !== -1 ? schemeSep + 3 : target.startsWith('//') ? 2 : 0;
  const netlocStart = target.indexOf(parts.netloc, searchFrom);
  if (netlocStart === -1) return null;
  const netloc = parts.netloc;
  const at = netloc.lastIndexOf('@');
  const hostOffset = at !== -1 ? at + 1 : 0;
  const hostport = netloc.slice(hostOffset);
  let hostLen;
  if (hostport.startsWith('[')) {
    const close = hostport.indexOf(']');
    hostLen = close !== -1 ? close + 1 : hostport.length;
  } else {
    const colon = hostport.indexOf(':');
    hostLen = colon !== -1 ? colon : hostport.length;
  }
  const start = netlocStart + hostOffset;
  return [start, start + hostLen];
}

function classifyFetch(target, value) {
  if (!value || !target || !target.includes(value)) return null;
  const parts = safeUrlsplit(target);
  if (!parts) return null;
  const scheme = parts.scheme || '';
  const unsafe = !WEB_SCHEMES.has(scheme) || isInternal(parts.hostname || '');

  if (
    target.startsWith(value) &&
    (value.includes('://') || (scheme && !WEB_SCHEMES.has(scheme) && value.includes(':')))
  ) {
    return unsafe ? INTERNAL : DESTINATION;
  }

  const span = hostSpan(target, parts);
  if (!span) return null;
  const [hostStart, hostEnd] = span;
  let start = target.indexOf(value);
  while (start !== -1) {
    const end = start + value.length;
    if (start < hostEnd && end > hostStart) {
      const before = start > 0 ? target[start - 1] : '';
      const after = end < target.length ? target[end] : '';
      if (
        ['', '/', '@', '.', '['].includes(before) &&
        ['', '/', ':', '.', '?', '#', ']'].includes(after)
      ) {
        return unsafe ? INTERNAL : DESTINATION;
      }
    }
    start = target.indexOf(value, start + 1);
  }
  return null;
}

function classifyRedirect(location, value, ownHost) {
  if (!value || !location) return null;
  const loc = location.replace(/^[ \t\r\n]+/, '');
  const val = value.replace(/^[ \t\r\n]+/, '') || value;
  const atStart = loc.startsWith(val) || location.startsWith(value);
  const afterSlash =
    !atStart && loc.startsWith(`/${val}`) && (loc.startsWith('//') || loc.startsWith('/\\'));
  let afterScheme = false;
  if (!atStart && !afterSlash) {
    const lowerLoc = loc.toLowerCase();
    for (const prefix of ['http://', 'https://', '//']) {
      if (lowerLoc.startsWith(prefix) && loc.slice(prefix.length).startsWith(val)) {
        afterScheme = true;
        break;
      }
    }
  }
  if (!(atStart || afterSlash || afterScheme)) return null;

  const lowered = loc.toLowerCase();
  const normalized =
    lowered.startsWith('http://') ||
    lowered.startsWith('https://') ||
    lowered.startsWith('//') ||
    lowered.startsWith('/\\') ||
    lowered.startsWith('\\\\')
      ? loc.replace(/\\/g, '/')
      : loc;

  const parts = safeUrlsplit(normalized);
  if (!parts) return null;
  if (SCRIPT_SCHEMES.has(parts.scheme)) {
    return OFFSITE;
  }
  const host = (parts.hostname || '').toLowerCase();
  const own = String(ownHost || '')
    .split(':')[0]
    .toLowerCase();
  if (normalized.startsWith('//') || parts.netloc) {
    if (!host || host !== own) {
      return OFFSITE;
    }
    return TARGET;
  }
  return atStart ? TARGET : null;
}

module.exports = {
  INTERNAL,
  DESTINATION,
  OFFSITE,
  TARGET,
  WEB_SCHEMES,
  rank,
  hasMeta,
  safeUrlsplit,
  isInternal,
  classifyFetch,
  classifyRedirect,
};
