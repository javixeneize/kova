'use strict';

const path = require('node:path');
const { Config } = require('./config');
const cbom = require('./cbom');
const context = require('./context');
const coverage = require('./coverage');
const { KovaBlocked } = require('./errors');
const hook = require('./hook');
const identity = require('./identity');
const log = require('./log');
const policy = require('./policy');
const reporter = require('./reporter');
const { RULES } = require('./rules');
const scrub = require('./scrub');
const sender = require('./sender');

let baseConfig = Config.fromEnv();
let currentConfig = baseConfig;
let installed = false;
let exitSummaryHooked = false;

function scriptName() {
  const argv1 = process.argv && process.argv[1];
  return argv1 ? path.basename(argv1) : 'node-app';
}

function serviceName() {
  return currentConfig.service || scriptName();
}

function config() {
  return currentConfig;
}

function senderTimeoutFor(cfg) {
  return cfg.flushOnRequest ? Math.min(5000, cfg.flushTimeoutMs) : 5000;
}

function configureTelemetry(cfg) {
  sender.configure(cfg.collector, cfg.token, {
    requestTimeoutMs: senderTimeoutFor(cfg),
    environment: cfg.environment,
    release: cfg.release,
  });
  coverage.configure({
    getService: serviceName,
    hasCollector: () => Boolean(currentConfig.collector),
    isFlushOnRequest: () => Boolean(currentConfig.flushOnRequest),
  });
  cbom.configure({
    enabled: currentConfig.cbomEnabled,
    getService: serviceName,
    getEnvironment: () => currentConfig.environment,
    getRelease: () => currentConfig.release,
    getOutput: () => currentConfig.cbomOutput,
    hasCollector: () => Boolean(currentConfig.collector),
    isFlushOnRequest: () => Boolean(currentConfig.flushOnRequest),
  });
  policy.configure(cfg.collector, cfg.token, serviceName(), cfg.policyPollSeconds, applyPolicy);
}

function applyPolicy(policyData) {
  currentConfig = baseConfig.withPolicy(policyData);
  return currentConfig;
}

function syncPolicy(timeoutMs) {
  return policy.syncOnce(timeoutMs);
}

function setConfig(cfg) {
  baseConfig = cfg instanceof Config ? cfg : new Config(cfg || {});
  currentConfig = baseConfig;
  configureTelemetry(currentConfig);
  return currentConfig;
}

async function flush(timeoutMs = null) {
  if (!currentConfig.collector) return;
  const budget = Math.max(
    50,
    timeoutMs !== null && timeoutMs !== undefined ? Number(timeoutMs) || currentConfig.flushTimeoutMs : currentConfig.flushTimeoutMs
  );
  const deadline = Date.now() + budget;
  try {
    let rem = deadline - Date.now();
    if (rem > 0) {
      await sender.waitForRoutes(rem);
    }
    rem = deadline - Date.now();
    if (rem > 0) {
      await sender.flush(rem);
    }
    rem = deadline - Date.now();
    if (rem > 0) {
      await coverage.report(rem);
    }
    rem = deadline - Date.now();
    if (rem > 0 && currentConfig.cbomEnabled) {
      await cbom.report(rem);
    }
  } catch (err) {
    log.debug('flush failed', err);
  }
}

function onRequestEnded(ctx) {
  coverage.record(ctx);
  if (currentConfig.collector && currentConfig.flushOnRequest) {
    return flush(currentConfig.flushTimeoutMs);
  }
  return null;
}

function isInstalled() {
  return installed;
}

function clip(text, limit) {
  const str = String(text === undefined || text === null ? '' : text);
  return str.length <= limit ? str : `${str.slice(0, limit - 3)}...`;
}

/**
 * Record a finding and return it (with `blocked: true` when RASP must abort the call).
 */
function emit(ctx, ruleSpec, sink, sinkValue, source, opts = {}) {
  const {
    location = null,
    blockable = true,
    redact = false,
    repeat = true,
  } = opts;
  const { rule: ruleName, cwe, kind, confidence, message, severity: explicitSeverity } = ruleSpec;
  const cfg = currentConfig;
  if (!cfg.enabled || cfg.disabled.has(ruleName)) {
    return null;
  }

  const known = RULES[ruleName];
  const severity = known ? known.severity : explicitSeverity || 'medium';

  let safeSinkValue = String(sinkValue === undefined || sinkValue === null ? '' : sinkValue);
  let safeValue = source && source.value !== undefined ? String(source.value) : '';
  if (safeValue && (redact || scrub.isSensitiveSource(source))) {
    safeSinkValue = safeSinkValue.split(safeValue).join('<redacted>');
    safeValue = '<redacted>';
  }
  safeSinkValue = scrub.scrubSecrets(ctx, safeSinkValue);

  const cweStr = typeof cwe === 'number' ? `CWE-${cwe}` : String(cwe || (known ? `CWE-${known.cwe}` : ''));

  const finding = {
    rule: ruleName,
    ...(cweStr ? { cwe: cweStr } : {}),
    kind,
    severity,
    confidence: confidence || 'high',
    message: message || ruleName,
    sink: String(sink || ''),
    sink_value: clip(safeSinkValue, 500),
    source: {
      origin: (source && source.origin) || 'unknown',
      name: (source && source.name) || '',
      value: clip(safeValue, 200),
    },
    request: {
      method: (ctx && ctx.method) || 'GET',
      path: (ctx && ctx.path) || '/',
      framework: (ctx && ctx.framework) || 'http',
    },
    service: serviceName(),
    mode: cfg.mode,
    blocked: cfg.shouldBlock(ruleName, kind, blockable),
    ...(cfg.environment ? { environment: cfg.environment } : {}),
    ...(cfg.release ? { release: cfg.release } : {}),
    ...identity.fields(),
  };

  reporter.record(finding, cfg.output, { quiet: cfg.quiet, location, repeat });
  return finding;
}

/**
 * Execute sink analysis fail-open for the active RequestContext.
 * Throws `KovaBlocked` if `mode === "block"` and the analyzer emits a blocked exploit.
 */
function guarded(analyzeFn) {
  if (!currentConfig.enabled || context.busy()) return null;
  const ctx = context.current();
  if (!ctx) return null;
  let finding = null;
  try {
    finding = context.guard(() => analyzeFn(ctx));
  } catch (err) {
    log.debug('analysis failed', err);
    return null;
  }
  if (finding && finding.blocked) {
    ctx.notes.blocked = finding;
    throw new KovaBlocked(finding);
  }
  return finding;
}

function install(overrides = {}) {
  const cfg = Config.fromEnv(overrides);
  baseConfig = cfg;
  currentConfig = cfg;
  if (!cfg.enabled) {
    return false;
  }
  if (installed) {
    configureTelemetry(cfg);
    return true;
  }

  configureTelemetry(cfg);
  context.onRequestEnd(onRequestEnded);
  hook.installHookLoader();
  require('./frameworks').install();
  require('./sinks').install();
  if (cfg.cbomEnabled) {
    cbom.install();
  }

  if (!exitSummaryHooked) {
    exitSummaryHooked = true;
    process.on('exit', () => {
      if (!currentConfig.launched && !currentConfig.quiet && reporter.count() > 0) {
        log.info(`${reporter.count()} finding(s) written to ${currentConfig.output}`);
      }
    });
  }

  installed = true;
  return true;
}

function uninstall() {
  hook.uninstallHookLoader();
  installed = false;
}

function reset() {
  policy.reset();
  reporter.reset();
  coverage.reset();
  cbom.reset();
  sender.reset();
}

module.exports = {
  install,
  uninstall,
  reset,
  isInstalled,
  config,
  setConfig,
  applyPolicy,
  syncPolicy,
  serviceName,
  emit,
  guarded,
  flush,
};
