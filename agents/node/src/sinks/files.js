'use strict';

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const { fileURLToPath } = require('node:url');
const agent = require('../agent');
const hook = require('../hook');
const { analyzePath } = require('./core');

let installed = false;

function pathText(arg) {
  if (typeof arg === 'string') return arg;
  if (Buffer.isBuffer(arg)) return arg.toString('utf8');
  if (arg instanceof URL) {
    try {
      return fileURLToPath(arg);
    } catch (_) {
      return arg.href;
    }
  }
  return '';
}

function wrapFsMethod(target, method, sinkName) {
  const orig = target[method];
  if (typeof orig !== 'function' || orig._kovaWrapped) return;
  target[method] = function kovaFsOp(filePath) {
    const text = pathText(filePath);
    if (text) {
      agent.guarded((ctx) => analyzePath(ctx, text, sinkName));
    }
    return orig.apply(this, arguments);
  };
  target[method]._kovaWrapped = true;
}

const SYNC_AND_CB_METHODS = [
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'appendFile',
  'appendFileSync',
  'open',
  'openSync',
  'unlink',
  'unlinkSync',
  'rm',
  'rmSync',
  'createReadStream',
  'createWriteStream',
];

const PROMISE_METHODS = ['readFile', 'writeFile', 'appendFile', 'open', 'unlink', 'rm'];

function patchExpressSendFile(expressMod) {
  const proto = expressMod && expressMod.response;
  if (!proto || typeof proto.sendFile !== 'function' || proto.sendFile._kovaWrapped) {
    return expressMod;
  }
  const orig = proto.sendFile;
  proto.sendFile = function kovaSendFile(filePath) {
    const text = pathText(filePath);
    if (text) {
      agent.guarded((ctx) => analyzePath(ctx, text, 'express.response.sendFile'));
    }
    return orig.apply(this, arguments);
  };
  proto.sendFile._kovaWrapped = true;
  return expressMod;
}

function install() {
  if (installed) return;
  installed = true;

  for (const method of SYNC_AND_CB_METHODS) {
    wrapFsMethod(fs, method, `fs.${method}`);
  }
  for (const method of PROMISE_METHODS) {
    wrapFsMethod(fsp, method, `fs.promises.${method}`);
    if (fs.promises && fs.promises !== fsp) {
      wrapFsMethod(fs.promises, method, `fs.promises.${method}`);
    }
  }
  hook.registerModuleHook('express', patchExpressSendFile);
}

module.exports = { install };
