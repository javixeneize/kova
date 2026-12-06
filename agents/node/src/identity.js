'use strict';

const pkg = require('../package.json');
const { detectServerlessPlatform } = require('./config');

const LANGUAGE = 'nodejs';
const AGENT_VERSION = pkg.version || '0.4.0';

function runtime(env = process.env) {
  const base = `node ${process.version}`;
  const plat = detectServerlessPlatform(env);
  const text = plat ? `${base} (${plat})` : base;
  return text.length <= 80 ? text : text.slice(0, 80);
}

function fields(env = process.env) {
  return {
    language: LANGUAGE,
    agent_version: AGENT_VERSION,
    runtime: runtime(env),
  };
}

module.exports = { LANGUAGE, AGENT_VERSION, runtime, fields };
