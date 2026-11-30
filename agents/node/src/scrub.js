'use strict';

const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'api-key',
  'x-secret-key',
  'x-amz-security-token',
]);

const SENSITIVE_PARAM_WORDS = [
  'password',
  'passwd',
  'secret',
  'token',
  'api_key',
  'apikey',
  'private_key',
];

const INLINE_AUTH_RE = /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi;

function isSensitiveSource(source) {
  if (!source) return false;
  const name = String(source.name || '').toLowerCase();
  if (source.origin === 'cookie') return true;
  if (source.origin === 'header' && SENSITIVE_HEADERS.has(name)) return true;
  return SENSITIVE_PARAM_WORDS.some((word) => name.includes(word));
}

function scrubSecrets(ctx, sinkValue) {
  if (!sinkValue || typeof sinkValue !== 'string') return sinkValue || '';
  let out = sinkValue;
  const sources = (ctx && ctx.sources) || [];
  for (const s of sources) {
    if (!s || !s.value || s.value.length < 4 || !isSensitiveSource(s)) continue;
    if (out.includes(s.value)) {
      out = out.split(s.value).join('<redacted>');
    }
    if (s.origin === 'header' && s.value.includes(' ')) {
      const idx = s.value.indexOf(' ');
      const cred = s.value.slice(idx + 1).trim();
      if (cred.length >= 4 && out.includes(cred)) {
        out = out.split(cred).join('<redacted>');
      }
    }
  }
  return out.replace(INLINE_AUTH_RE, '$1 <redacted>');
}

module.exports = {
  SENSITIVE_HEADERS,
  SENSITIVE_PARAM_WORDS,
  isSensitiveSource,
  scrubSecrets,
};
