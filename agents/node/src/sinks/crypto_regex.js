'use strict';

const crypto = require('node:crypto');
const agent = require('../agent');
const hook = require('../hook');
const { WEAK_HASHES, analyzeHash, analyzePrototypePollution, analyzeRegex } = require('./core');

let installed = false;

function wrapCryptoHash() {
  const origCreateHash = crypto.createHash;
  if (typeof origCreateHash !== 'function' || origCreateHash._kovaWrapped) return;

  crypto.createHash = function kovaCreateHash(algorithm) {
    const hash = origCreateHash.apply(this, arguments);
    const norm = String(algorithm || '')
      .toLowerCase()
      .replace(/[-_]/g, '');
    if (WEAK_HASHES[norm] && hash && typeof hash.update === 'function') {
      const origUpdate = hash.update.bind(hash);
      hash.update = function kovaHashUpdate(data, encoding) {
        if (data !== undefined && data !== null) {
          const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data), encoding || 'utf8');
          agent.guarded((ctx) => analyzeHash(ctx, buf, algorithm, `crypto.createHash(${norm})`));
        }
        return origUpdate.apply(this, arguments);
      };
    }
    return hash;
  };
  crypto.createHash._kovaWrapped = true;
}

function patchLodash(lodash) {
  if (!lodash || lodash._kovaWrapped) return lodash;
  for (const method of ['merge', 'mergeWith', 'defaultsDeep']) {
    const orig = lodash[method];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    lodash[method] = function kovaLodashMerge(target, ...sources) {
      for (const src of sources) {
        if (src && typeof src === 'object') {
          agent.guarded((ctx) => analyzePrototypePollution(ctx, src, `lodash.${method}`));
        }
      }
      return orig.apply(this, arguments);
    };
    lodash[method]._kovaWrapped = true;
  }
  for (const method of ['set', 'setWith']) {
    const orig = lodash[method];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    lodash[method] = function kovaLodashSet(obj, propPath) {
      if (propPath !== undefined) {
        agent.guarded((ctx) => analyzePrototypePollution(ctx, propPath, `lodash.${method}`));
      }
      return orig.apply(this, arguments);
    };
    lodash[method]._kovaWrapped = true;
  }
  lodash._kovaWrapped = true;
  return lodash;
}

function checkRegex(pattern, sink = 'RegExp') {
  const src = pattern instanceof RegExp ? pattern.source : String(pattern || '');
  if (src) {
    agent.guarded((ctx) => analyzeRegex(ctx, src, sink));
  }
}

function checkMerge(sourceObj, sink = 'merge') {
  if (sourceObj !== undefined && sourceObj !== null) {
    agent.guarded((ctx) => analyzePrototypePollution(ctx, sourceObj, sink));
  }
}

function install() {
  if (installed) return;
  installed = true;
  wrapCryptoHash();
  hook.registerModuleHook('lodash', patchLodash);
  hook.registerModuleHook('lodash.merge', (fn) => {
    if (typeof fn !== 'function' || fn._kovaWrapped) return fn;
    const wrapped = function kovaLodashMergeStandalone(target, ...sources) {
      for (const src of sources) {
        if (src && typeof src === 'object') {
          agent.guarded((ctx) => analyzePrototypePollution(ctx, src, 'lodash.merge'));
        }
      }
      return fn.apply(this, arguments);
    };
    wrapped._kovaWrapped = true;
    return wrapped;
  });
}

module.exports = {
  install,
  patchLodash,
  checkRegex,
  checkMerge,
};
