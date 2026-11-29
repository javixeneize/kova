'use strict';

const { URLSearchParams } = require('node:url');
const { Source } = require('./context');

const SKIP_HEADERS = new Set([
  'host',
  'content-length',
  'content-type',
  'connection',
  'accept-encoding',
  'transfer-encoding',
  'cookie',
]);

const MAX_JSON_DEPTH = 16;
const MAX_JSON_NODES = 500;
const MAX_BODY_BYTES = 256 * 1024;

function safeDecode(val) {
  try {
    return decodeURIComponent(val);
  } catch (_) {
    return val;
  }
}

function fromQuery(rawUrlOrSearch) {
  const out = [];
  if (!rawUrlOrSearch) return out;
  const qIndex = rawUrlOrSearch.indexOf('?');
  const search = qIndex >= 0 ? rawUrlOrSearch.slice(qIndex + 1) : rawUrlOrSearch;
  if (!search) return out;
  try {
    const params = new URLSearchParams(search);
    for (const [k, v] of params.entries()) {
      if (v) out.push(new Source('query', k, v));
    }
  } catch (_) {
    // Malformed query string: fail open
  }
  return out;
}

function fromParams(paramsObj) {
  const out = [];
  if (!paramsObj || typeof paramsObj !== 'object') return out;
  for (const [k, v] of Object.entries(paramsObj)) {
    if (v !== undefined && v !== null && String(v)) {
      out.push(new Source('path', k, String(v)));
    }
  }
  return out;
}

/**
 * Extract headers using first-wins semantics (matching Python agent) plus cookies.
 */
function fromHeaders(headersObj, rawHeaders = null) {
  const out = [];
  const seen = new Set();

  if (Array.isArray(rawHeaders) && rawHeaders.length >= 2) {
    for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
      const name = String(rawHeaders[i] || '').toLowerCase();
      const val = String(rawHeaders[i + 1] || '');
      if (!name || !val) continue;
      if (name === 'cookie') {
        out.push(...fromCookieHeader(val));
        continue;
      }
      if (SKIP_HEADERS.has(name) || seen.has(name)) continue;
      seen.add(name);
      out.push(new Source('header', name, val));
    }
    return out;
  }

  if (!headersObj || typeof headersObj !== 'object') return out;
  for (const [rawKey, rawVal] of Object.entries(headersObj)) {
    const name = String(rawKey || '').toLowerCase();
    if (!name || rawVal === undefined || rawVal === null) continue;
    const val = Array.isArray(rawVal) ? String(rawVal[0] || '') : String(rawVal);
    if (!val) continue;
    if (name === 'cookie') {
      out.push(...fromCookieHeader(val));
      continue;
    }
    if (SKIP_HEADERS.has(name) || seen.has(name)) continue;
    seen.add(name);
    out.push(new Source('header', name, val));
  }
  return out;
}

function fromCookieHeader(cookieHeader) {
  const out = [];
  if (!cookieHeader || typeof cookieHeader !== 'string') return out;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    const val = safeDecode(part.slice(idx + 1).trim());
    if (name && val) {
      out.push(new Source('cookie', name, val));
    }
  }
  return out;
}

/**
 * Bounded BFS traversal over parsed JSON values (safe against deep nesting and circular references).
 */
function fromJsonObject(data, origin = 'json') {
  const out = [];
  if (data === undefined || data === null) return out;
  if (typeof data === 'string') {
    if (data) out.push(new Source(origin, 'body', data));
    return out;
  }
  if (typeof data !== 'object') {
    out.push(new Source(origin, 'body', String(data)));
    return out;
  }

  const visited = new WeakSet();
  const queue = [{ node: data, path: '', depth: 0 }];
  let nodes = 0;

  while (queue.length > 0 && nodes < MAX_JSON_NODES) {
    const { node, path, depth } = queue.shift();
    nodes += 1;
    if (node === null || node === undefined) continue;
    if (typeof node === 'string') {
      if (node) out.push(new Source(origin, path || 'body', node));
      continue;
    }
    if (typeof node === 'number' || typeof node === 'boolean') {
      out.push(new Source(origin, path || 'body', String(node)));
      continue;
    }
    if (typeof node !== 'object') continue;
    if (visited.has(node) || depth >= MAX_JSON_DEPTH) continue;
    visited.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length && nodes + queue.length < MAX_JSON_NODES * 2; i += 1) {
        queue.push({ node: node[i], path: path ? `${path}[${i}]` : `[${i}]`, depth: depth + 1 });
      }
    } else {
      for (const [k, v] of Object.entries(node)) {
        const nextPath = path ? `${path}.${k}` : k;
        // Record dangerous prototype-pollution / Mongo operator keys themselves as sources too.
        if (k.startsWith('$') || k === '__proto__' || k === 'constructor' || k === 'prototype') {
          out.push(new Source(origin, nextPath, k));
        }
        queue.push({ node: v, path: nextPath, depth: depth + 1 });
      }
    }
  }
  return out;
}

function fromFormUrlEncoded(rawText) {
  const out = [];
  if (!rawText || typeof rawText !== 'string') return out;
  try {
    const params = new URLSearchParams(rawText);
    for (const [k, v] of params.entries()) {
      if (v) out.push(new Source('form', k, v));
    }
  } catch (_) {
    // Fail open
  }
  return out;
}

function fromMultipart(rawText, contentType) {
  const out = [];
  if (!rawText || !contentType) return out;
  const match = /boundary=(?:"([^"]+)"|([^\s;]+))/i.exec(contentType);
  if (!match) return out;
  const boundary = match[1] || match[2];
  if (!boundary) return out;

  const parts = rawText.split(`--${boundary}`);
  for (let i = 1; i < parts.length; i += 1) {
    const part = parts[i];
    if (!part || part.startsWith('--')) continue;
    const sep = part.indexOf('\r\n\r\n');
    const sepLf = sep >= 0 ? sep : part.indexOf('\n\n');
    const sepLen = sep >= 0 ? 4 : 2;
    if (sepLf < 0) continue;
    const headerBlock = part.slice(0, sepLf);
    const bodyRaw = part.slice(sepLf + sepLen).replace(/\r?\n$/, '');

    const nameMatch = /name="([^"]+)"/i.exec(headerBlock);
    const fileMatch = /filename="([^"]*)"/i.exec(headerBlock);
    const fieldName = nameMatch ? nameMatch[1] : `part${i}`;
    if (fileMatch && fileMatch[1]) {
      out.push(new Source('filename', fieldName, fileMatch[1]));
    } else if (bodyRaw) {
      out.push(new Source('form', fieldName, bodyRaw));
    }
  }
  return out;
}

function fromXml(rawText) {
  const out = [];
  if (!rawText || typeof rawText !== 'string') return out;
  out.push(new Source('xml', 'body', rawText));
  // Also extract text nodes and quoted attribute values cleanly without running an XML parser.
  const textRe = />([^<]+)</g;
  let m;
  let idx = 0;
  while ((m = textRe.exec(rawText)) !== null && idx < 200) {
    const text = m[1].trim();
    if (text) {
      out.push(new Source('xml', `text[${idx}]`, text));
      idx += 1;
    }
  }
  return out;
}

function fromBody(body, contentType = '') {
  if (body === undefined || body === null) return [];
  const ct = String(contentType || '').toLowerCase();

  if (Buffer.isBuffer(body)) {
    const sliced = body.length > MAX_BODY_BYTES ? body.subarray(0, MAX_BODY_BYTES) : body;
    return fromBody(sliced.toString('utf8'), ct);
  }

  if (typeof body === 'object') {
    return fromJsonObject(body, ct.includes('urlencoded') ? 'form' : 'json');
  }

  const text = String(body);
  if (!text) return [];
  const clipped = text.length > MAX_BODY_BYTES ? text.slice(0, MAX_BODY_BYTES) : text;

  if (ct.includes('application/json') || ct.includes('+json')) {
    try {
      const parsed = JSON.parse(clipped);
      const sources = fromJsonObject(parsed, 'json');
      sources.push(new Source('body', 'raw', clipped));
      return sources;
    } catch (_) {
      return [new Source('body', 'raw', clipped)];
    }
  }
  if (ct.includes('application/x-www-form-urlencoded')) {
    return fromFormUrlEncoded(clipped);
  }
  if (ct.includes('multipart/form-data')) {
    return fromMultipart(clipped, contentType);
  }
  if (ct.includes('xml')) {
    return fromXml(clipped);
  }
  return [new Source('body', 'raw', clipped)];
}

/**
 * Extract uploaded filenames from Express multer (`req.file` / `req.files`) or similar structures.
 */
function fromUploadedFiles(req) {
  const out = [];
  if (!req || typeof req !== 'object') return out;
  const addFile = (f, key) => {
    if (!f || typeof f !== 'object') return;
    const name = f.originalname || f.filename || f.name;
    if (name) out.push(new Source('filename', f.fieldname || key || 'file', String(name)));
  };
  if (req.file) addFile(req.file, 'file');
  if (Array.isArray(req.files)) {
    for (const f of req.files) addFile(f, 'files');
  } else if (req.files && typeof req.files === 'object') {
    for (const [k, v] of Object.entries(req.files)) {
      if (Array.isArray(v)) {
        for (const f of v) addFile(f, k);
      } else {
        addFile(v, k);
      }
    }
  }
  return out;
}

module.exports = {
  fromQuery,
  fromParams,
  fromHeaders,
  fromCookieHeader,
  fromJsonObject,
  fromFormUrlEncoded,
  fromMultipart,
  fromXml,
  fromBody,
  fromUploadedFiles,
};
