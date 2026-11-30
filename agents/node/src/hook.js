'use strict';

const Module = require('node:module');
const log = require('./log');

const hooks = new Map();
const resolvedHooks = [];
const hookedExports = new WeakMap();
let origLoad = null;
let installed = false;

function normalizeRequest(request) {
  if (typeof request !== 'string') return '';
  return request.startsWith('node:') ? request.slice(5) : request;
}

/**
 * Register a module instrumentation hook invoked when a CommonJS module (or built-in) is loaded.
 * Hooks receive `(exports, requestName)` and may mutate or return a wrapped exports object.
 */
function registerModuleHook(moduleName, wrapper) {
  const normalized = normalizeRequest(moduleName);
  if (!hooks.has(normalized)) {
    hooks.set(normalized, []);
  }
  const list = hooks.get(normalized);
  if (!list.includes(wrapper)) {
    list.push(wrapper);
  }
}

/**
 * Register a hook matched against the resolved absolute filename of a loaded CommonJS module.
 * Used for zero-code AWS Lambda `_HANDLER` wrapping regardless of relative/absolute require path.
 */
function registerResolvedHook(matcher, wrapper) {
  if (typeof matcher !== 'function' || typeof wrapper !== 'function') return;
  if (!resolvedHooks.some((entry) => entry.matcher === matcher && entry.wrapper === wrapper)) {
    resolvedHooks.push({ matcher, wrapper });
  }
}

function applyOneHook(fn, current, label) {
  try {
    if (current && (typeof current === 'object' || typeof current === 'function')) {
      let applied = hookedExports.get(current);
      if (!applied) {
        applied = new Set();
        hookedExports.set(current, applied);
      }
      if (applied.has(fn)) return current;
      applied.add(fn);
    }
    const next = fn(current, label);
    return next !== undefined ? next : current;
  } catch (err) {
    log.debug(`hook failed for module ${label}`, err);
    return current;
  }
}

function applyHooks(name, modExports) {
  const list = hooks.get(name);
  if (!list || list.length === 0) return modExports;
  let current = modExports;
  for (const fn of list) {
    current = applyOneHook(fn, current, name);
  }
  return current;
}

function installHookLoader() {
  if (installed) return;
  origLoad = Module._load;
  Module._load = function kovaLoad(request, parent, isMain) {
    let loaded = origLoad.apply(this, arguments);
    if (typeof request !== 'string') return loaded;
    const normalized = normalizeRequest(request);
    if (hooks.has(normalized)) {
      loaded = applyHooks(normalized, loaded);
    }
    if (resolvedHooks.length > 0 && !request.startsWith('node:')) {
      let filename = '';
      try {
        filename = Module._resolveFilename(request, parent, isMain);
      } catch (_) {
        filename = '';
      }
      if (filename) {
        for (const entry of resolvedHooks) {
          let matched = false;
          try {
            matched = Boolean(entry.matcher(filename, request));
          } catch (_) {
            matched = false;
          }
          if (matched) {
            loaded = applyOneHook(entry.wrapper, loaded, filename);
          }
        }
      }
    }
    return loaded;
  };
  installed = true;
}

function uninstallHookLoader() {
  if (!installed || !origLoad) return;
  Module._load = origLoad;
  origLoad = null;
  installed = false;
}

function clearHooks() {
  hooks.clear();
  resolvedHooks.length = 0;
}

module.exports = {
  registerModuleHook,
  registerResolvedHook,
  applyHooks,
  installHookLoader,
  uninstallHookLoader,
  clearHooks,
};
