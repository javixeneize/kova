'use strict';

const cp = require('node:child_process');
const agent = require('../agent');
const { analyzeShell, checkArgvOrSubshell } = require('./core');

let installed = false;

function extractSpawnArgs(command, args, options) {
  let argvArgs = [];
  let opts = options;
  if (Array.isArray(args)) {
    argvArgs = args;
  } else if (args && typeof args === 'object') {
    opts = args;
  }
  const useShell = Boolean(opts && opts.shell);
  return { argv: [String(command || ''), ...argvArgs.map((a) => String(a || ''))], useShell };
}

function install() {
  if (installed) return;
  installed = true;

  for (const name of ['exec', 'execSync']) {
    const orig = cp[name];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    cp[name] = function kovaCpExec(command) {
      if (typeof command === 'string' && command) {
        agent.guarded((ctx) => analyzeShell(ctx, command, `child_process.${name}`));
      }
      return orig.apply(this, arguments);
    };
    cp[name]._kovaWrapped = true;
  }

  for (const name of ['spawn', 'spawnSync', 'execFile', 'execFileSync']) {
    const orig = cp[name];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    cp[name] = function kovaCpSpawn(command, args, options) {
      const { argv, useShell } = extractSpawnArgs(command, args, options);
      if (useShell) {
        agent.guarded((ctx) => analyzeShell(ctx, argv.join(' '), `child_process.${name}(shell=true)`));
      } else {
        agent.guarded((ctx) => checkArgvOrSubshell(ctx, argv, `child_process.${name}`));
      }
      return orig.apply(this, arguments);
    };
    cp[name]._kovaWrapped = true;
  }
}

module.exports = { install };
