'use strict';

const core = require('./core');
const sql = require('./sql');
const nosql = require('./nosql');
const ldap = require('./ldap');
const commands = require('./commands');
const files = require('./files');
const network = require('./network');
const code = require('./code');
const deserialize = require('./deserialize');
const cryptoRegex = require('./crypto_regex');
const responses = require('./responses');

function install() {
  sql.install();
  nosql.install();
  ldap.install();
  commands.install();
  files.install();
  network.install();
  code.install();
  deserialize.install();
  cryptoRegex.install();
}

module.exports = {
  install,
  core,
  sql,
  nosql,
  ldap,
  commands,
  files,
  network,
  code,
  deserialize,
  cryptoRegex,
  responses,
};
