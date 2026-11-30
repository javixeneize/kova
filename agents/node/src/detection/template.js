'use strict';

const SYNTAX = 'syntax';
const TEXT = 'text';

const RANK = Object.freeze({
  [TEXT]: 1,
  [SYNTAX]: 2,
});

// Matches Jinja2/Nunjucks/Handlebars ({{ }}, {% %}, {# #}), EJS (<% %>), and Pug (#{ }) syntax.
const SYNTAX_RE =
  /\{\{[-+]?\s*[^\s{}]+|\{%[-+]?\s*[A-Za-z_]|(?:\{\{|\{%|\{#).{1,256}?(?:\}\}|%\}|#\})|<%[=\-_#]?\s*[^%]+%>|#\{[^}]{1,256}\}/s;

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function hasMeta(value) {
  return Boolean(value && SYNTAX_RE.test(value));
}

function isAlnum(ch) {
  return Boolean(ch && /[\p{L}\p{N}]/u.test(ch));
}

function classify(source, value) {
  if (!value || !source || !source.includes(value)) return null;
  if (hasMeta(value)) return SYNTAX;
  if (!/[\p{L}\p{N}]/u.test(value)) return null;

  let start = source.indexOf(value);
  while (start !== -1) {
    const end = start + value.length;
    const before = start > 0 ? source[start - 1] : '';
    const after = end < source.length ? source[end] : '';
    if (!isAlnum(before) && !isAlnum(after)) return TEXT;
    start = source.indexOf(value, start + 1);
  }
  return null;
}

module.exports = {
  SYNTAX,
  TEXT,
  rank,
  hasMeta,
  classify,
};
