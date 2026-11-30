'use strict';

const pkg = require('../package.json');

const LANGUAGE = 'nodejs';
const AGENT_VERSION = pkg.version || '0.1.0';

function runtime() {
  return `node ${process.version}`;
}

function fields() {
  return {
    language: LANGUAGE,
    agent_version: AGENT_VERSION,
    runtime: runtime(),
  };
}

module.exports = { LANGUAGE, AGENT_VERSION, runtime, fields };
