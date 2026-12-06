'use strict';

const fs = require('node:fs');
const moduleApi = require('node:module');
const path = require('node:path');
const { fileURLToPath } = require('node:url');

const AGENT_SRC_DIR = fs.realpathSync(__dirname);
const AGENT_PKG_DIR = fs.realpathSync(path.resolve(__dirname, '..'));
const AGENT_FILES = new Set([
  path.join(AGENT_PKG_DIR, 'register.cjs').replace(/\\/g, '/'),
  path.join(AGENT_PKG_DIR, 'register.mjs').replace(/\\/g, '/'),
]);
const AGENT = 'agent';
const STDLIB = 'stdlib';
const LIBRARY = 'library';
const APP = 'app';

const kindCache = new Map();

function appPackageMarkers() {
  const raw = process.env.IAST_APP_PACKAGES || '';
  if (!raw.trim()) return [];
  const markers = [];
  for (const pkg of raw.split(',')) {
    const clean = pkg.trim().replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (clean) {
      markers.push(`/node_modules/${clean}/`);
      markers.push(`/${clean}/`);
    }
  }
  return markers;
}

function normalizeFile(filename) {
  if (!filename) return '';
  if (filename.startsWith('file://')) {
    try {
      return fileURLToPath(filename);
    } catch (_) {
      return filename;
    }
  }
  return filename;
}

function classifyFile(rawFilename) {
  if (!rawFilename) return STDLIB;
  const cached = kindCache.get(rawFilename);
  if (cached && !process.env.IAST_APP_PACKAGES) {
    return cached;
  }

  let result;
  if (
    rawFilename.startsWith('node:') ||
    rawFilename.startsWith('internal/') ||
    rawFilename.startsWith('eval') ||
    rawFilename.startsWith('<')
  ) {
    result = STDLIB;
  } else {
    const normalized = normalizeFile(rawFilename);
    let real = normalized;
    try {
      real = fs.realpathSync(normalized);
    } catch (_) {
      real = path.resolve(normalized);
    }
    const posix = real.replace(/\\/g, '/');
    const agentSrcPosix = AGENT_SRC_DIR.replace(/\\/g, '/');
    const markers = appPackageMarkers();

    if (posix === agentSrcPosix || posix.startsWith(`${agentSrcPosix}/`) || AGENT_FILES.has(posix)) {
      result = AGENT;
    } else if (markers.length > 0 && markers.some((m) => posix.includes(m))) {
      result = APP;
    } else if (posix.includes('/node_modules/')) {
      result = LIBRARY;
    } else {
      result = APP;
    }
  }

  if (!process.env.IAST_APP_PACKAGES) {
    if (kindCache.size > 4096) kindCache.clear();
    kindCache.set(rawFilename, result);
  }
  return result;
}

function displayPath(filePath) {
  if (!filePath || filePath === '?') return filePath || '?';
  const normalized = normalizeFile(filePath);
  try {
    const rel = path.relative(process.cwd(), normalized);
    if (rel && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel)) {
      return rel.replace(/\\/g, '/');
    }
  } catch (_) {
    // Fallback to raw path
  }
  return normalized;
}

function resolveSourceMap(file, line, column) {
  if (!file || typeof moduleApi.findSourceMap !== 'function') {
    return { file, line };
  }
  try {
    const map = moduleApi.findSourceMap(file);
    if (!map) return { file, line };
    const entry = map.findEntry(Math.max(0, (line || 1) - 1), Math.max(0, (column || 1) - 1));
    if (entry && entry.originalSource) {
      const origFile = normalizeFile(entry.originalSource);
      const origLine = (entry.originalLine || 0) + 1;
      return { file: origFile, line: origLine };
    }
  } catch (_) {
    // Fail open
  }
  return { file, line };
}

function captureCallSites() {
  const origPrepare = Error.prepareStackTrace;
  const origLimit = Error.stackTraceLimit;
  try {
    Error.stackTraceLimit = 40;
    Error.prepareStackTrace = (_, stack) => stack;
    const holder = {};
    Error.captureStackTrace(holder, captureCallSites);
    const sites = holder.stack;
    return Array.isArray(sites) ? sites : [];
  } catch (_) {
    return [];
  } finally {
    Error.prepareStackTrace = origPrepare;
    Error.stackTraceLimit = origLimit;
  }
}

function formatFunctionName(site) {
  const fn = site.getFunctionName();
  const type = site.getTypeName();
  const method = site.getMethodName();
  if (type && method && type !== 'Object' && type !== 'Module') {
    return `${type}.${method}`;
  }
  if (fn) return fn;
  if (method) return method;
  return '<anonymous>';
}

function readFrames() {
  const sites = captureCallSites();
  const frames = [];
  for (const site of sites) {
    const rawFile = site.getFileName() || '';
    const line = site.getLineNumber() || 0;
    const column = site.getColumnNumber() || 0;
    const fn = formatFunctionName(site);
    const mapped = resolveSourceMap(normalizeFile(rawFile), line, column);
    frames.push({
      file: mapped.file || rawFile || '?',
      line: mapped.line || line || 0,
      function: fn,
      kind: classifyFile(mapped.file || rawFile),
    });
  }
  return frames;
}

function callerIsApp() {
  for (const frame of readFrames()) {
    if (frame.kind === AGENT || frame.kind === STDLIB) continue;
    return frame.kind === APP;
  }
  return false;
}

function directCallerIsApp() {
  for (const frame of readFrames()) {
    if (frame.kind === AGENT) continue;
    return frame.kind === APP;
  }
  return false;
}

function appLocation(limit = 10) {
  const frames = readFrames();
  const appFrames = frames.filter((f) => f.kind === APP);
  const outsideAgent = frames.filter((f) => f.kind !== AGENT);
  const chosen = appFrames[0] || outsideAgent[0] || frames[0] || { file: '?', line: 0, function: '?' };
  const stackFrames = (appFrames.length > 0 ? appFrames : outsideAgent).slice(0, limit);
  return {
    location: {
      file: chosen.file,
      relative: displayPath(chosen.file),
      line: chosen.line,
      function: chosen.function,
    },
    stack: stackFrames.map((f) => `${displayPath(f.file)}:${f.line} in ${f.function}`),
  };
}

module.exports = {
  AGENT,
  STDLIB,
  LIBRARY,
  APP,
  AGENT_SRC_DIR,
  classifyFile,
  displayPath,
  readFrames,
  callerIsApp,
  directCallerIsApp,
  appLocation,
};
