'use strict';

// Mirrors iast_agent/rules.py and docs/protocol.md, plus Node-specific prototype-pollution.
const RULES = Object.freeze({
  'sql-injection': {
    title: 'SQL injection',
    cwe: 89,
    severity: 'critical',
    summary: 'Request input reaches an SQL query.',
  },
  'command-injection': {
    title: 'OS command injection',
    cwe: 78,
    severity: 'critical',
    summary: 'Request input reaches a shell command, or chooses the program to run.',
  },
  'argument-injection': {
    title: 'Argument injection',
    cwe: 88,
    severity: 'medium',
    summary: 'Request input adds options or arguments to a command.',
  },
  'path-traversal': {
    title: 'Path traversal',
    cwe: 22,
    severity: 'high',
    summary: 'Request input chooses a file, or climbs out of its folder.',
  },
  ssrf: {
    title: 'Server-side request forgery',
    cwe: 918,
    severity: 'critical',
    summary: 'Request input chooses where the server connects to.',
  },
  'code-injection': {
    title: 'Code injection',
    cwe: 94,
    severity: 'critical',
    summary: 'Request input reaches eval, Function, or vm execution.',
  },
  ssti: {
    title: 'Server-side template injection',
    cwe: 1336,
    severity: 'critical',
    summary: "Request input becomes part of a template's source.",
  },
  'insecure-deserialization': {
    title: 'Insecure deserialization',
    cwe: 502,
    severity: 'critical',
    summary: 'Request data is deserialized with an unsafe loader.',
  },
  'open-redirect': {
    title: 'Open redirect',
    cwe: 601,
    severity: 'medium',
    summary: 'Request input chooses where the browser is redirected.',
  },
  'reflected-xss': {
    title: 'Reflected cross-site scripting',
    cwe: 79,
    severity: 'high',
    summary: 'Request input with markup comes back unescaped in an HTML page.',
  },
  'weak-hash': {
    title: 'Weak hash',
    cwe: 328,
    severity: 'medium',
    summary: 'Request input is hashed with MD5 or SHA-1.',
  },
  'insecure-cookie': {
    title: 'Insecure cookie',
    cwe: 1004,
    severity: 'medium',
    summary: 'A cookie is set without HttpOnly, SameSite or Secure.',
  },
  'regex-injection': {
    title: 'Regular expression injection',
    cwe: 1333,
    severity: 'high',
    summary: 'Request input is used as a regular expression.',
  },
  'nosql-injection': {
    title: 'NoSQL injection',
    cwe: 943,
    severity: 'critical',
    summary: 'Request input adds operators or JavaScript to a MongoDB query.',
  },
  'ldap-injection': {
    title: 'LDAP injection',
    cwe: 90,
    severity: 'critical',
    summary: 'Request input changes an LDAP search filter or DN.',
  },
  xxe: {
    title: 'XML external entities',
    cwe: 611,
    severity: 'critical',
    summary: 'Request XML is parsed with external entities resolved, so it can read files or reach other hosts.',
  },
  'prototype-pollution': {
    title: 'Prototype pollution',
    cwe: 1321,
    severity: 'high',
    summary: 'Request input modifies Object.prototype via __proto__ or constructor.prototype.',
  },
  'cors-misconfiguration': {
    title: 'CORS misconfiguration',
    cwe: 942,
    severity: 'high',
    summary: "Access-Control-Allow-Origin reflects an untrusted origin or 'null' with credentials enabled.",
  },
  'insecure-jwt': {
    title: 'Insecure JWT',
    cwe: 347,
    severity: 'critical',
    summary: 'Application accepted an unsigned/alg:none JWT, untrusted key header, or weak HMAC signing secret.',
  },
});

const SEVERITY_ORDER = Object.freeze(['critical', 'high', 'medium', 'low']);

module.exports = { RULES, SEVERITY_ORDER };
