'use strict';

const TRAVERSAL = 'traversal';
const ABSOLUTE = 'absolute';
const COMPONENT = 'component';

const RANK = Object.freeze({
  [COMPONENT]: 1,
  [ABSOLUTE]: 2,
  [TRAVERSAL]: 3,
});

const DOTDOT_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)/;
const DRIVE_RE = /^[A-Za-z]:[\\/]/;
const SENSITIVE_RE =
  /^(?:\/(?:private\/)?(?:etc|proc|sys|dev|root|boot)(?:\/|$)|\/var\/(?:log|run)(?:\/|$)|[A-Za-z]:[\\/](?:windows|winnt|inetpub|boot\.ini)(?:[\\/]|$)|[\\/]{2})|[\\/]\.(?:ssh|aws|gnupg|git|kube|docker)(?:[\\/]|$)|[\\/](?:\.env|\.htpasswd|\.netrc|\.pgpass|\.bash_history|id_rsa|id_ed25519|shadow|passwd)$/i;

function isSep(ch) {
  return ch === '/' || ch === '\\';
}

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function hasMeta(value) {
  if (!value) return false;
  return value.includes('..') || value.includes('\x00') || (value.length > 1 && isSep(value[0]));
}

function hasDotdotSegment(filePath, value) {
  let start = filePath.indexOf(value);
  while (start !== -1) {
    const end = start + value.length;
    let idx = filePath.indexOf('..', start);
    while (idx !== -1 && idx + 2 <= end) {
      const before = idx > 0 ? filePath[idx - 1] : '/';
      const after = idx + 2 < filePath.length ? filePath[idx + 2] : '/';
      if (isSep(before) && isSep(after)) return true;
      idx = filePath.indexOf('..', idx + 1);
    }
    start = filePath.indexOf(value, start + 1);
  }
  return false;
}

function hasDotdot(value) {
  return Boolean(value && DOTDOT_RE.test(value));
}

function normalizedTraversalMatches(filePath, value) {
  if (!DOTDOT_RE.test(value)) return false;
  // Extract the non-traversal tail after the last '..' segment (e.g. "../../etc/passwd" -> "etc/passwd")
  const normVal = value.replace(/\\/g, '/');
  const normPath = filePath.replace(/\\/g, '/');
  const parts = normVal.split('/').filter(Boolean);
  let lastDotDot = -1;
  for (let i = 0; i < parts.length; i += 1) {
    if (parts[i] === '..') lastDotDot = i;
  }
  if (lastDotDot === -1) return false;
  const tail = parts.slice(lastDotDot + 1).join('/');
  if (tail.length < 3) return false;
  return normPath === tail || normPath === `/${tail}` || normPath.endsWith(`/${tail}`);
}

function classify(filePath, value) {
  if (!value || !filePath) return null;
  if (!filePath.includes(value)) {
    return normalizedTraversalMatches(filePath, value) ? TRAVERSAL : null;
  }
  if (value.includes('\x00') || (DOTDOT_RE.test(value) && hasDotdotSegment(filePath, value))) {
    return TRAVERSAL;
  }
  if (value.length > 1 && (isSep(value[0]) || DRIVE_RE.test(value)) && filePath.startsWith(value)) {
    return SENSITIVE_RE.test(value) ? TRAVERSAL : ABSOLUTE;
  }
  let start = filePath.indexOf(value);
  while (start !== -1) {
    const end = start + value.length;
    const before = start > 0 ? filePath[start - 1] : '/';
    const after = end < filePath.length ? filePath[end] : '/';
    if (isSep(before) && (isSep(after) || after === '.')) {
      return COMPONENT;
    }
    start = filePath.indexOf(value, start + 1);
  }
  return null;
}

module.exports = {
  TRAVERSAL,
  ABSOLUTE,
  COMPONENT,
  rank,
  hasMeta,
  hasDotdot,
  classify,
};
