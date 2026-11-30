'use strict';

const sql = require('./sql');

const STRUCTURE = 'structure';
const LITERAL = 'literal';

const RANK = Object.freeze({
  [LITERAL]: 1,
  [STRUCTURE]: 2,
});

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function hasMeta(value) {
  return sql.hasMeta(value, sql.JAVASCRIPT);
}

function classify(code, value) {
  if (!value || !code || !code.includes(value)) return null;
  const verdict = sql.classify(code, value, null, sql.JAVASCRIPT);
  if (!verdict) return null;
  return verdict === sql.STRUCTURE ? STRUCTURE : LITERAL;
}

module.exports = {
  STRUCTURE,
  LITERAL,
  rank,
  hasMeta,
  classify,
};
