'use strict';

const MAX_NODES = 2000;

function canonical(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return 'null';
  if (typeof value !== 'object') return JSON.stringify(value);
  if (seen.has(value)) return '"[Circular]"';
  seen.add(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonical(v, seen)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(value[k], seen)}`).join(',')}}`;
}

function* nodes(value, limit = MAX_NODES) {
  const stack = [[[], value]];
  const visited = new WeakSet();
  let count = 0;
  while (stack.length > 0 && count < limit) {
    const [path, node] = stack.pop();
    if (!node || typeof node !== 'object' || visited.has(node)) continue;
    visited.add(node);
    count += 1;
    yield [path, node];
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        stack.push([[...path, i], node[i]]);
      }
    } else {
      for (const [k, v] of Object.entries(node)) {
        stack.push([[...path, k], v]);
      }
    }
  }
}

function* operatorKeys(value) {
  for (const [, node] of nodes(value)) {
    if (node && typeof node === 'object' && !Array.isArray(node)) {
      for (const key of Object.keys(node)) {
        if (key.startsWith('$')) yield key;
      }
    }
  }
}

function hasOperator(value) {
  for (const _ of operatorKeys(value)) return true;
  return false;
}

function* javascript(value) {
  for (const [, node] of nodes(value)) {
    if (node && typeof node === 'object' && !Array.isArray(node)) {
      if (typeof node.$where === 'string') yield node.$where;
      if (node.$function && typeof node.$function === 'object' && typeof node.$function.body === 'string') {
        yield node.$function.body;
      }
    }
  }
}

function parseOperators(text) {
  if (typeof text !== 'string') return null;
  const stripped = text.trim();
  if ((!stripped.startsWith('{') && !stripped.startsWith('[')) || !stripped.includes('$')) {
    return null;
  }
  try {
    const doc = JSON.parse(stripped);
    return hasOperator(doc) ? doc : null;
  } catch (_) {
    return null;
  }
}

module.exports = {
  canonical,
  nodes,
  operatorKeys,
  hasOperator,
  javascript,
  parseOperators,
};
