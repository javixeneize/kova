'use strict';

const EXTERNAL_RE =
  /<!ENTITY\s+(?:%\s*)?[^\s>]+\s+(?:SYSTEM|PUBLIC)\b|<!DOCTYPE\s+[^\s>[]+\s+(?:SYSTEM|PUBLIC)\b/i;
const DECL_RE = /^\s*<\?xml\b[^?]*\?>\s*/i;

function externalEntities(text) {
  return Boolean(text && EXTERNAL_RE.test(text));
}

function stripProlog(text) {
  if (!text) return '';
  return String(text)
    .replace(/^[\ufeff \t\r\n]+/, '')
    .replace(DECL_RE, '')
    .trimStart();
}

function decodeBytes(buf) {
  if (!Buffer.isBuffer(buf)) return String(buf || '');
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    return buf.subarray(3).toString('utf8');
  }
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    return buf.subarray(2).toString('utf16le');
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const swapped = Buffer.from(buf.subarray(2));
    swapped.swap16();
    return swapped.toString('utf16le');
  }
  return buf.toString('utf8');
}

function textOf(doc) {
  if (typeof doc === 'string') return doc;
  if (Buffer.isBuffer(doc)) return decodeBytes(doc.subarray(0, 1024 * 1024));
  return '';
}

module.exports = {
  externalEntities,
  stripProlog,
  decodeBytes,
  textOf,
};
