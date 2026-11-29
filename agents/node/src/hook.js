'use strict';

const Module = require('node:module');
const log = require('./log');

const hooks = new Map();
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

function applyHooks(name, modExports) {
  const list = hooks.get(name);
  if (!list || list.length === 0) return modExports;
  let current = modExports;
  for (const fn of list) {
    try {
      if (current && (typeof current === 'object' || typeof current === 'function')) {
        let applied = hookedExports.get(current);
        if (!applied) {
          applied = new Set();
          hookedExports.set(current, applied);
        }
        if (applied.has(fn)) continue;
        applied.add(fn);
      }
      const next = fn(current, name);
      if (next !== undefined) {
        current = next;
      }
    } catch (err) {
      log.debug(`hook failed for module ${name}`, err);
    }
  }
  return current;
}

function installHookLoader() {
  if (installed) return;
  origLoad = Module._load;
  Module._load = function kovaLoad(request, parent, isMain) {
    const loaded = origLoad.apply(this, arguments);
    if (typeof request !== 'string') return loaded;
    const normalized = normalizeRequest(request);
    if (!hooks.has(normalized)) return loaded;
    return applyHooks(normalized, loaded);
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
}

module.exports = {
  registerModuleHook,
  applyHooks,
  installHookLoader,
  uninstallHookLoader,
  clearHooks,
};
