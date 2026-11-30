'use strict';

const NESTED = 'nested';
const PATTERN = 'pattern';

const RANK = Object.freeze({
  [PATTERN]: 1,
  [NESTED]: 2,
});

const ALL_CATS = new Set(['alpha', 'digit', 'under', 'space', 'other']);
const ESCAPE_CATS = {
  w: new Set(['alpha', 'digit', 'under']),
  W: new Set(['space', 'other']),
  d: new Set(['digit']),
  D: new Set(['alpha', 'under', 'space', 'other']),
  s: new Set(['space']),
  S: new Set(['alpha', 'digit', 'under', 'other']),
};

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function isDigitStr(str) {
  return /^\d+$/.test(str);
}

function readBraceQuantifier(text, pos) {
  const end = text.indexOf('}', pos + 1);
  if (end === -1) return [false, pos + 1];
  const body = text.slice(pos + 1, end);
  const comma = body.indexOf(',');
  if (comma === -1) {
    if (isDigitStr(body)) return [Number.parseInt(body, 10) > 1, end + 1];
    return [false, pos + 1];
  }
  const low = body.slice(0, comma);
  const high = body.slice(comma + 1);
  if ((low && !isDigitStr(low)) || (high && !isDigitStr(high))) return [false, pos + 1];
  if (!low && !high) return [false, pos + 1];
  const repeating = high === '' || Number.parseInt(high, 10) > 1;
  return [repeating, end + 1];
}

function charCat(ch) {
  if (/\d/.test(ch)) return 'digit';
  if (/\p{L}/u.test(ch)) return 'alpha';
  if (ch === '_') return 'under';
  if (/\s/.test(ch)) return 'space';
  return 'other';
}

function branchHead(branch) {
  if (branch.startsWith('.')) return [new Set(), ALL_CATS];
  if (branch.startsWith('\\') && branch.length >= 2) {
    const code = branch[1];
    if (ESCAPE_CATS[code]) return [new Set(), ESCAPE_CATS[code]];
    return [new Set([code]), new Set()];
  }
  if (branch.startsWith('[')) {
    const end = branch.indexOf(']', 1);
    if (end !== -1) {
      let inner = branch.slice(1, end);
      const negated = inner.startsWith('^');
      if (negated) inner = inner.slice(1);
      let cats = new Set();
      let i = 0;
      while (i < inner.length) {
        if (inner[i] === '\\' && i + 1 < inner.length) {
          const code = inner[i + 1];
          const ec = ESCAPE_CATS[code];
          if (ec) {
            for (const c of ec) cats.add(c);
          } else {
            cats.add(charCat(code));
          }
          i += 2;
        } else if (i + 2 < inner.length && inner[i + 1] === '-') {
          const lo = inner[i];
          const hi = inner[i + 2];
          if (/\d/.test(lo) || /\d/.test(hi)) cats.add('digit');
          if (/\p{L}/u.test(lo) || /\p{L}/u.test(hi)) cats.add('alpha');
          if (lo === '_' || hi === '_' || (lo.charCodeAt(0) <= 95 && hi.charCodeAt(0) >= 95)) {
            cats.add('under');
          }
          if (!(/[\p{L}\p{N}]/u.test(lo) && /[\p{L}\p{N}]/u.test(hi))) {
            cats.add('other');
          }
          i += 3;
        } else {
          cats.add(charCat(inner[i]));
          i += 1;
        }
      }
      if (negated) {
        if (cats.size > 0) {
          const comp = new Set();
          for (const c of ALL_CATS) {
            if (!cats.has(c)) comp.add(c);
          }
          cats = comp;
        } else {
          cats = new Set(ALL_CATS);
        }
      }
      return [new Set(), cats.size > 0 ? cats : ALL_CATS];
    }
  }
  return [new Set([branch[0]]), new Set()];
}

function setsOverlap(a, b) {
  for (const x of a) {
    if (b.has(x)) return true;
  }
  return false;
}

function alternationOverlaps(groupBody) {
  let body = groupBody;
  if (body.startsWith('?:') || body.startsWith('?>')) {
    body = body.slice(2);
  } else if (body.startsWith('?P<') && body.includes('>')) {
    body = body.slice(body.indexOf('>') + 1);
  } else if (body.startsWith('?<') && !body.startsWith('?<=') && !body.startsWith('?<!') && body.includes('>')) {
    body = body.slice(body.indexOf('>') + 1);
  }
  const branches = [];
  let depth = 0;
  let inClass = false;
  let start = 0;
  let i = 0;
  const n = body.length;
  while (i < n) {
    const c = body[i];
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (inClass) {
      if (c === ']') inClass = false;
    } else if (c === '[') {
      inClass = true;
    } else if (c === '(') {
      depth += 1;
    } else if (c === ')') {
      depth = Math.max(0, depth - 1);
    } else if (c === '|' && depth === 0) {
      branches.push(body.slice(start, i));
      start = i + 1;
    }
    i += 1;
  }
  if (branches.length === 0) return false;
  branches.push(body.slice(start));

  const seenExact = new Set();
  const seenExactCats = new Set();
  const seenBroad = new Set();
  for (const b of branches) {
    if (!b) return true;
    const [exact, broad] = branchHead(b);
    if (broad.size > 0) {
      if (setsOverlap(broad, seenBroad) || setsOverlap(broad, seenExactCats)) return true;
      for (const c of broad) seenBroad.add(c);
    } else {
      const cats = new Set([...exact].map((ch) => charCat(ch)));
      if (setsOverlap(exact, seenExact) || setsOverlap(cats, seenBroad)) return true;
      for (const ch of exact) seenExact.add(ch);
      for (const c of cats) seenExactCats.add(c);
    }
  }
  return false;
}

function hasNestedQuantifier(pattern) {
  const stack = [];
  let i = 0;
  const n = pattern.length;
  let inClass = false;
  while (i < n) {
    const c = pattern[i];
    if (c === '\\') {
      i += 2;
      continue;
    }
    if (inClass) {
      if (c === ']') inClass = false;
      i += 1;
      continue;
    }
    if (c === '[') {
      inClass = true;
      i += 1;
      if (i < n && pattern[i] === '^') i += 1;
      if (i < n && pattern[i] === ']') i += 1;
      continue;
    }
    if (c === '(') {
      if (i + 2 < n && pattern.slice(i + 1, i + 3) === '?#') {
        const close = pattern.indexOf(')', i + 3);
        i = close === -1 ? n : close + 1;
        continue;
      }
      stack.push([false, i + 1]);
      i += 1;
      continue;
    }
    if (c === ')') {
      const frame = stack.length > 0 ? stack.pop() : [false, i];
      const [inner, bodyStart] = frame;
      const bodyEnd = i;
      i += 1;
      let j = i;
      while (j < n && /\s/.test(pattern[j])) j += 1;
      let repeating = false;
      if (j < n) {
        if (pattern[j] === '+' || pattern[j] === '*') {
          repeating = true;
          i = j + 1;
        } else if (pattern[j] === '{') {
          const [rep, nextI] = readBraceQuantifier(pattern, j);
          if (rep) {
            repeating = true;
            i = nextI;
          }
        }
      }
      if (repeating) {
        if (inner || alternationOverlaps(pattern.slice(bodyStart, bodyEnd))) return true;
        if (stack.length > 0) stack[stack.length - 1][0] = true;
      } else if (inner && stack.length > 0) {
        stack[stack.length - 1][0] = true;
      }
      continue;
    }
    if (c === '+' || c === '*') {
      if (stack.length > 0) stack[stack.length - 1][0] = true;
      i += 1;
      continue;
    }
    if (c === '{') {
      const [rep, nextI] = readBraceQuantifier(pattern, i);
      if (rep && stack.length > 0) stack[stack.length - 1][0] = true;
      i = nextI;
      continue;
    }
    i += 1;
  }
  return false;
}

function classify(pattern, value) {
  if (!value || !pattern || !pattern.includes(value)) return null;
  return hasNestedQuantifier(value) ? NESTED : PATTERN;
}

module.exports = {
  NESTED,
  PATTERN,
  rank,
  hasNestedQuantifier,
  classify,
};
