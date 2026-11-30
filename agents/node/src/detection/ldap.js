'use strict';

const STRUCTURE = 'structure';
const WILDCARD = 'wildcard';
const VALUE = 'value';
const ATTRIBUTE = 'attribute';

const RANK = Object.freeze({
  [ATTRIBUTE]: 1,
  [VALUE]: 2,
  [WILDCARD]: 3,
  [STRUCTURE]: 4,
});

const COMPARISON_RE = /~=|>=|<=|:=|=/;
const DN_SPECIAL = new Set(',+;"<>\x00');
const META_CHARS = new Set('()*\\&|!=,+;"<>\x00');

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function hasMeta(value) {
  if (!value) return false;
  for (const ch of value) {
    if (META_CHARS.has(ch)) return true;
  }
  return false;
}

function isEscaped(text, i) {
  let backslashes = 0;
  while (i - 1 - backslashes >= 0 && text[i - 1 - backslashes] === '\\') {
    backslashes += 1;
  }
  return backslashes % 2 === 1;
}

function isBrokenFilter(text) {
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const c = text[i];
    if ((c === '(' || c === ')') && !isEscaped(text, i)) {
      depth += c === '(' ? 1 : -1;
      if (depth < 0) return true;
    }
  }
  return depth !== 0;
}

function tokenizeFilter(text) {
  const tokens = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const c = text[i];
    if (c === '(') {
      tokens.push({ kind: 'open', start: i, end: i + 1 });
      i += 1;
    } else if (c === ')') {
      tokens.push({ kind: 'close', start: i, end: i + 1 });
      i += 1;
    } else if ('&|!'.includes(c) && tokens.length > 0 && tokens[tokens.length - 1].kind === 'open') {
      tokens.push({ kind: 'op', start: i, end: i + 1 });
      i += 1;
    } else if (/\s/.test(c)) {
      i += 1;
    } else {
      let j = i;
      while (j < n && text[j] !== '(' && text[j] !== ')') j += 1;
      const slice = text.slice(i, j);
      const m = COMPARISON_RE.exec(slice);
      if (!m) {
        tokens.push({ kind: 'other', start: i, end: j });
      } else {
        const cmpStart = i + m.index;
        const cmpEnd = cmpStart + m[0].length;
        tokens.push({ kind: 'attr', start: i, end: cmpStart });
        tokens.push({ kind: 'cmp', start: cmpStart, end: cmpEnd });
        if (cmpEnd < j) {
          tokens.push({ kind: 'value', start: cmpEnd, end: j });
        }
      }
      i = j;
    }
  }
  return tokens;
}

function tokenizeDn(dn) {
  const tokens = [];
  let start = 0;
  const n = dn.length;
  for (let i = 0; i <= n; i += 1) {
    if (i === n || (',+;'.includes(dn[i]) && !isEscaped(dn, i))) {
      const slice = dn.slice(start, i);
      const eq = slice.indexOf('=');
      if (eq === -1) {
        tokens.push({ kind: 'value', start, end: i });
      } else {
        tokens.push({ kind: 'type', start, end: start + eq });
        tokens.push({ kind: 'value', start: start + eq + 1, end: i });
      }
      start = i + 1;
    }
  }
  return tokens;
}

function wordGoesOn(text, tok, i) {
  return i >= tok.start && i < tok.end && /[\p{L}\p{N}]/u.test(text[i]);
}

function filterSpan(text, tokens, s, e) {
  const hit = tokens.filter((t) => t.start < e && t.end > s);
  if (hit.length === 0) return null;
  if (hit.length === 1) {
    const tok = hit[0];
    if (tok.kind === 'value') {
      if (wordGoesOn(text, tok, s - 1) || wordGoesOn(text, tok, e)) return null;
      return text.slice(s, e).includes('*') ? WILDCARD : VALUE;
    }
    if (tok.kind === 'attr') {
      return text.slice(tok.start, tok.end).trim() === text.slice(s, e).trim() ? ATTRIBUTE : null;
    }
  }
  return STRUCTURE;
}

function dnSpan(dn, tokens, s, e) {
  for (let i = s; i < e; i += 1) {
    if (DN_SPECIAL.has(dn[i]) && !isEscaped(dn, i)) return STRUCTURE;
  }
  const value = dn.slice(s, e);
  let trailing = 0;
  for (let i = value.length - 1; i >= 0 && value[i] === '\\'; i -= 1) trailing += 1;
  if (trailing % 2 === 1 && e < dn.length && ',+;'.includes(dn[e])) {
    return STRUCTURE;
  }
  const hit = tokens.filter((t) => t.start < e && t.end > s);
  if (hit.length !== 1) return STRUCTURE;
  const tok = hit[0];
  if (tok.kind === 'type') {
    return s === tok.start && e === tok.end ? ATTRIBUTE : null;
  }
  if (wordGoesOn(dn, tok, s - 1) || wordGoesOn(dn, tok, e)) return null;
  return VALUE;
}

function classifyWith(text, value, tokens, spanFn) {
  if (!value || !text || !text.includes(value)) return null;
  let worst = null;
  let start = text.indexOf(value);
  while (start !== -1) {
    const verdict = spanFn(text, tokens, start, start + value.length);
    if (rank(verdict) > rank(worst)) {
      worst = verdict;
      if (worst === STRUCTURE) break;
    }
    start = text.indexOf(value, start + 1);
  }
  return worst;
}

function classifyFilter(text, value, tokens = null) {
  return classifyWith(text, value, tokens || tokenizeFilter(text), filterSpan);
}

function classifyDn(dn, value, tokens = null) {
  return classifyWith(dn, value, tokens || tokenizeDn(dn), dnSpan);
}

module.exports = {
  STRUCTURE,
  WILDCARD,
  VALUE,
  ATTRIBUTE,
  rank,
  hasMeta,
  isBrokenFilter,
  tokenizeFilter,
  tokenizeDn,
  classifyFilter,
  classifyDn,
};
