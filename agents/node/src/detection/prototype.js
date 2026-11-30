'use strict';

const POLLUTION = 'pollution';

const RANK = Object.freeze({
  [POLLUTION]: 1,
});

const DANGEROUS_KEYS = new Set(['__proto__', 'prototype']);
const MAX_NODES = 1000;

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

/**
 * Inspect an object or property path being merged/assigned into a target.
 * Returns the dangerous key path (e.g. "__proto__.isAdmin" or "constructor.prototype.polluted")
 * if the input carries prototype-pollution keys, else null.
 */
function findDangerousPath(input) {
  if (typeof input === 'string') {
    const cleaned = input.trim();
    if (
      /(?:^|[.[\]])(?:__proto__|prototype)(?:$|[.[\]])/.test(cleaned) ||
      /\bconstructor\s*(?:\.|\[['"]?)prototype\b/.test(cleaned)
    ) {
      return cleaned;
    }
    return null;
  }

  if (Array.isArray(input)) {
    const joined = input.map(String).join('.');
    return findDangerousPath(joined);
  }

  if (!input || typeof input !== 'object') return null;

  const visited = new WeakSet();
  const stack = [{ obj: input, path: '' }];
  let nodes = 0;

  while (stack.length > 0 && nodes < MAX_NODES) {
    const { obj, path } = stack.pop();
    if (!obj || typeof obj !== 'object' || visited.has(obj)) continue;
    visited.add(obj);
    nodes += 1;

    // Use Object.getOwnPropertyNames so `__proto__` own-property from JSON.parse is always seen!
    for (const key of Object.getOwnPropertyNames(obj)) {
      const nextPath = path ? `${path}.${key}` : key;
      if (DANGEROUS_KEYS.has(key)) {
        return nextPath;
      }
      if (key === 'constructor') {
        const val = obj[key];
        if (val && typeof val === 'object' && Object.prototype.hasOwnProperty.call(val, 'prototype')) {
          return `${nextPath}.prototype`;
        }
      }
      const val = obj[key];
      if (val && typeof val === 'object') {
        stack.push({ obj: val, path: nextPath });
      }
    }
  }
  return null;
}

module.exports = {
  POLLUTION,
  rank,
  findDangerousPath,
};
