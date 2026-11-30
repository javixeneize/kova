'use strict';

const agent = require('./agent');
const { Config, detectServerlessPlatform, isServerless, serverlessServiceName } = require('./config');
const context = require('./context');
const coverage = require('./coverage');
const { KovaBlocked } = require('./errors');
const frames = require('./frames');
const hook = require('./hook');
const identity = require('./identity');
const reporter = require('./reporter');
const { RULES, SEVERITY_ORDER } = require('./rules');
const sarif = require('./sarif');
const scrub = require('./scrub');
const sender = require('./sender');
const sources = require('./sources');
const url = require('./detection/url');
const responses = require('./sinks/responses');
const sinks = require('./sinks');
const frameworks = require('./frameworks');

module.exports = {
  install: agent.install,
  uninstall: agent.uninstall,
  reset: agent.reset,
  isInstalled: agent.isInstalled,
  config: agent.config,
  setConfig: agent.setConfig,
  serviceName: agent.serviceName,
  emit: agent.emit,
  guarded: agent.guarded,
  flush: agent.flush,
  wrapLambda: frameworks.lambda.wrapHandler,
  Config,
  detectServerlessPlatform,
  isServerless,
  serverlessServiceName,
  KovaBlocked,
  RULES,
  SEVERITY_ORDER,
  context,
  coverage,
  frames,
  frameworks,
  hook,
  identity,
  reporter,
  responses,
  sarif,
  scrub,
  sender,
  sinks,
  sources,
  url,
};
