'use strict';

const GADGET = 'gadget';
const DATA = 'data';

const RANK = Object.freeze({
  [DATA]: 1,
  [GADGET]: 2,
});

const YAML_GADGET_RE = /!!(?:js\/(?:function|regexp|undefined)|python\/)|tag:yaml\.org,2002:(?:js|python)\//i;
const NODE_SERIALIZE_GADGET_RE = /_\$\$ND_FUNC\$\$_/;

function rank(verdict) {
  return (verdict && RANK[verdict]) || 0;
}

function classifyYaml(text, value) {
  if (!text || !value || !text.includes(value)) return null;
  if (YAML_GADGET_RE.test(text) && YAML_GADGET_RE.test(value)) return GADGET;
  return DATA;
}

function classifyNodeSerialize(text, value) {
  if (!text || !value || !text.includes(value)) return null;
  if (NODE_SERIALIZE_GADGET_RE.test(text) && NODE_SERIALIZE_GADGET_RE.test(value)) return GADGET;
  return DATA;
}

module.exports = {
  GADGET,
  DATA,
  rank,
  classifyYaml,
  classifyNodeSerialize,
};
