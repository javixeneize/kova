'use strict';

const STRUCTURE = 'structure';
const LITERAL = 'literal';
const NUMBER = 'number';
const IDENTIFIER = 'identifier';

const SQLITE = 'sqlite';
const MYSQL = 'mysql';
const POSTGRES = 'postgres';
const JAVASCRIPT = 'javascript';

const RANK = Object.freeze({
  [IDENTIFIER]: 1,
  [NUMBER]: 2,
  [LITERAL]: 3,
  [STRUCTURE]: 4,
});

const META = {
  [SQLITE]: new Set("'\"`;#-/*"),
  [MYSQL]: new Set("'\"`;#-/*\\"),
  [POSTGRES]: new Set("'\";-/*$\\"),
  [JAVASCRIPT]: new Set("'\"`;\\/(){}|&+"),
};

const NUM = '0[xX][0-9a-fA-F]+|(?:\\d+\\.?\\d*|\\.\\d+)(?:[eE][+-]?\\d+)?';

// Token definitions ordered identically to iast_agent/detection/sql.py
function buildLexer(patterns) {
  const src = patterns.map(([name, body]) => `(?<${name}>${body.replace(/NUMBER/g, NUM)})`).join('|');
  return new RegExp(src, 'gsu');
}

const LEXERS = {
  [SQLITE]: buildLexer([
    ['ws', '\\s+'],
    ['comment', '--[^\\n]*|#[^\\n]*|/\\*.*?(?:\\*/|$)'],
    ['string', "[nNeEbBxX]?'(?:[^']|'')*'"],
    ['quoted', '"(?:[^"]|"")*"|`[^`]*`'],
    ['open', "[nNeEbBxX]?'.*|\".*|`.*"],
    ['number', 'NUMBER'],
    ['param', '\\?\\d*|%\\([^)\\s]+\\)s|%s|\\$\\d+|[:@][A-Za-z_]\\w*'],
    ['word', '[\\p{L}_][\\p{L}\\p{N}_]*'],
    ['op', '<>|<=|>=|!=|==|\\|\\||::|<<|>>|[-+*/%=<>!~&|^]'],
    ['punct', '[(),;.\\[\\]{}]'],
    ['other', '.'],
  ]),
  [MYSQL]: buildLexer([
    ['ws', '\\s+'],
    ['comment', '--(?=\\s|$)[^\\n]*|#[^\\n]*|/\\*.*?(?:\\*/|$)'],
    ['string', "(?:_[A-Za-z0-9]+|[nNbBxX])?'(?:[^'\\\\]|\\\\.|'')*'|\"(?:[^\"\\\\]|\\\\.|\"\")*\""],
    ['quoted', '`(?:[^`]|``)*`'],
    ['open', "(?:_[A-Za-z0-9]+|[nNbBxX])?'.*|\".*|`.*"],
    ['number', 'NUMBER'],
    ['param', '\\?|%\\([^)\\s]+\\)s|%s|(?<!@)@[A-Za-z_][\\w.$]*'],
    ['word', '[\\p{L}_][\\p{L}\\p{N}_]*'],
    ['op', '<=>|->>|->|:=|&&|<>|<=|>=|!=|\\|\\||<<|>>|[-+*/%=<>!~&|^]'],
    ['punct', '[(),;.\\[\\]{}]'],
    ['other', '.'],
  ]),
  [POSTGRES]: buildLexer([
    ['ws', '\\s+'],
    ['comment', '--[^\\n]*|/\\*.*?(?:\\*/|$)'],
    [
      'string',
      "[eE]'(?:[^'\\\\]|\\\\.|'')*'|(?:[uU]&|[nNbBxX])?'(?:[^']|'')*'|\\$(?<tag>(?:[\\p{L}_][\\p{L}\\p{N}_]*)?)\\$.*?\\$\\k<tag>\\$",
    ],
    ['quoted', '(?:[uU]&)?\"(?:[^\"]|\"\")*\"'],
    ['open', "(?:[eE]|[uU]&|[nNbBxX])?'.*|(?:[uU]&)?\".*|\\$(?:[\\p{L}_][\\p{L}\\p{N}_]*)?\\$.*"],
    ['number', 'NUMBER'],
    ['param', '%\\([^)\\s]+\\)[sbt]|%[sbt]|\\$\\d+'],
    ['word', '[\\p{L}_][\\p{L}\\p{N}_$]*'],
    ['op', '::|->>|->|#>>|#>|@>|<@|<>|<=|>=|!=|\\|\\||<<|>>|[-+*/%=<>!~&|^#@?]'],
    ['punct', '[(),;.\\[\\]{}]'],
    ['other', '.'],
  ]),
  [JAVASCRIPT]: buildLexer([
    ['ws', '\\s+'],
    ['comment', '//[^\\n]*|/\\*.*?(?:\\*/|$)'],
    ['string', "'(?:[^'\\\\\\n]|\\\\.)*'|\"(?:[^\"\\\\\\n]|\\\\.)*\"|`(?:[^`\\\\]|\\\\.)*`"],
    ['open', '[\'"`].*'],
    ['number', 'NUMBER'],
    ['word', '[\\p{L}_$][\\p{L}\\p{N}_$]*'],
    ['op', '===|!==|==|!=|<=|>=|&&|\\|\\||=>|\\+\\+|--|[-+*/%=<>!~&|^?:]'],
    ['punct', '[(),;.\\[\\]{}]'],
    ['other', '.'],
  ]),
};

const GROUP_NAMES = ['ws', 'comment', 'string', 'quoted', 'open', 'number', 'param', 'word', 'op', 'punct', 'other'];

function tokenize(statement, dialect = SQLITE) {
  const base = LEXERS[dialect] || LEXERS[SQLITE];
  const lexer = new RegExp(base.source, base.flags);
  const tokens = [];
  let m;
  while ((m = lexer.exec(statement)) !== null) {
    let kind = 'other';
    for (const name of GROUP_NAMES) {
      if (m.groups && m.groups[name] !== undefined) {
        kind = name;
        break;
      }
    }
    if (kind !== 'ws') {
      tokens.push({ kind, start: m.index, end: m.index + m[0].length });
    }
    if (m[0].length === 0) lexer.lastIndex += 1;
  }
  return tokens;
}

function hasMeta(value, dialect = SQLITE) {
  if (!value) return false;
  const meta = META[dialect] || META[SQLITE];
  for (const ch of value) {
    if (meta.has(ch)) return true;
  }
  return false;
}

function isBroken(statement, tokens) {
  for (const tok of tokens) {
    if (tok.kind === 'open') return true;
    if (tok.kind === 'comment' && statement.startsWith('/*', tok.start)) {
      const text = statement.slice(tok.start, tok.end);
      if (text.length < 4 || !text.endsWith('*/')) return true;
    }
  }
  return false;
}

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function contentSpan(statement, tok) {
  const text = statement.slice(tok.start, tok.end);
  if (text.startsWith('$')) {
    const n = text.indexOf('$', 1) + 1;
    return [tok.start + n, tok.end - n];
  }
  let q = 0;
  while (q < text.length && !`'"\``.includes(text[q])) q += 1;
  return [tok.start + q + 1, tok.end - 1];
}

function takesBackslashes(text, dialect) {
  if (dialect === JAVASCRIPT) return true;
  if (dialect === MYSQL) return !text.startsWith('`');
  if (dialect === POSTGRES) return text.startsWith('e') || text.startsWith('E');
  return false;
}

function escapesTheQuote(statement, tok, s, e, dialect) {
  if (!takesBackslashes(statement.slice(tok.start, tok.end), dialect)) return false;
  const value = statement.slice(s, e);
  let trailing = 0;
  for (let i = value.length - 1; i >= 0 && value[i] === '\\'; i -= 1) trailing += 1;
  return trailing % 2 === 1 && (statement[e] === "'" || statement[e] === '"');
}

function isAlnumChar(statement, i) {
  if (i < 0 || i >= statement.length) return false;
  return /[\p{L}\p{N}]/u.test(statement[i]);
}

function isQualifiedIdentifier(statement, hit) {
  if (hit.length < 3 || hit.length % 2 === 0) return false;
  for (let i = 0; i < hit.length; i += 1) {
    const tok = hit[i];
    if (i % 2 === 0) {
      if (tok.kind !== 'word' && tok.kind !== 'quoted') return false;
    } else if (tok.kind !== 'punct' || statement.slice(tok.start, tok.end) !== '.') {
      return false;
    }
  }
  return true;
}

function classifySpan(statement, tokens, s, e, dialect) {
  const hit = tokens.filter((t) => t.start < e && t.end > s);
  if (hit.length === 0) return null;
  if (hit.length === 1) {
    const tok = hit[0];
    if (tok.kind === 'open') return STRUCTURE;
    if (tok.kind === 'string' || tok.kind === 'quoted') {
      const [start, end] = contentSpan(statement, tok);
      if (!(start <= s && e <= end)) return STRUCTURE;
      if (escapesTheQuote(statement, tok, s, e, dialect)) return STRUCTURE;
      if (isAlnumChar(statement, s - 1) || isAlnumChar(statement, e)) return null;
      return LITERAL;
    }
    if (tok.kind === 'comment') return s <= tok.start ? STRUCTURE : null;
    if (s !== tok.start || e !== tok.end) return null;
    if (tok.kind === 'number') return NUMBER;
    if (tok.kind === 'word') return IDENTIFIER;
    if (tok.kind === 'param') return null;
    return STRUCTURE;
  }

  const first = hit[0];
  const last = hit[hit.length - 1];
  const cutStart = (first.kind === 'word' || first.kind === 'number') && first.start < s;
  const cutEnd = (last.kind === 'word' || last.kind === 'number') && last.end > e;
  if (cutStart || cutEnd) {
    const hasSyntax = hit.some((t) =>
      ['op', 'punct', 'comment', 'open', 'string', 'quoted'].includes(t.kind)
    );
    const underscoreStart = cutStart && s > 0 && statement[s - 1] === '_';
    const underscoreEnd = cutEnd && e < statement.length && statement[e] === '_';
    if (cutStart && cutEnd) {
      if (
        !(
          hit.some((t) => t.kind === 'open' || t.kind === 'comment') ||
          (hasSyntax && underscoreStart && underscoreEnd)
        )
      ) {
        return null;
      }
    } else if (!(hasSyntax || underscoreStart || underscoreEnd)) {
      return null;
    }
  }
  if (isQualifiedIdentifier(statement, hit)) return IDENTIFIER;
  return STRUCTURE;
}

function classify(statement, value, tokens = null, dialect = SQLITE) {
  if (!value || !statement || !statement.includes(value)) return null;
  const toks = tokens || tokenize(statement, dialect);
  let worst = null;
  let start = statement.indexOf(value);
  while (start !== -1) {
    const verdict = classifySpan(statement, toks, start, start + value.length, dialect);
    if (rank(verdict) > rank(worst)) {
      worst = verdict;
      if (worst === STRUCTURE) break;
    }
    start = statement.indexOf(value, start + 1);
  }
  return worst;
}

module.exports = {
  STRUCTURE,
  LITERAL,
  NUMBER,
  IDENTIFIER,
  SQLITE,
  MYSQL,
  POSTGRES,
  JAVASCRIPT,
  tokenize,
  hasMeta,
  isBroken,
  rank,
  classify,
};
