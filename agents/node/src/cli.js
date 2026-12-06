'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const frames = require('./frames');
const reporter = require('./reporter');
const { SEVERITY_ORDER } = require('./rules');
const sarif = require('./sarif');

const REGISTER_CJS = path.resolve(__dirname, '..', 'register.cjs');

function printHelp() {
  process.stdout.write(
    `usage: kova-node [options] [--] <command...>\n\n` +
      `Run a Node.js command with the Kova agent injected via NODE_OPTIONS. The app's code does not change.\n\n` +
      `options:\n` +
      `  --mode report|block       report records findings; block also stops attacks (default: report)\n` +
      `  --output PATH             JSON lines file for findings (default: iast-findings.jsonl)\n` +
      `  --sarif PATH              SARIF 2.1.0 file written when the command ends\n` +
      `  --cbom PATH               CycloneDX 1.6 CBOM JSON file written when the command ends\n` +
      `  --no-cbom                 disable runtime cryptographic asset discovery (CBOM)\n` +
      `  --service NAME            app name in findings\n` +
      `  --collector URL           URL of kova-server, e.g. http://localhost:8800\n` +
      `  --token TOKEN             Bearer token for the collector\n` +
      `  --env NAME                deployment environment tag (e.g. production, staging, ci)\n` +
      `  --release TAG             deployed version or commit SHA (e.g. v1.4.2)\n` +
      `  --block-rules LIST        comma-separated allowlist of rules to block\n` +
      `  --unblock-rules LIST      comma-separated rules removed from blocking (still reported)\n` +
      `  --exclude-paths LIST      comma-separated path globs to skip (e.g. /health,/static/*)\n` +
      `  --fail-on LEVEL           exit 1 if a finding is >= critical|high|medium|low\n` +
      `  --append                  keep findings from earlier runs\n` +
      `  -h, --help                show this help message\n\n` +
      `examples:\n` +
      `  kova-node node server.js\n` +
      `  kova-node --mode block --collector http://localhost:8800 -- node server.js\n`
  );
}

function parseArgs(argv, env = process.env) {
  const opts = {
    mode: env.IAST_MODE || 'report',
    output: env.IAST_OUTPUT || 'iast-findings.jsonl',
    sarif: '',
    cbom: env.IAST_CBOM_OUTPUT || '',
    noCbom: false,
    service: env.IAST_SERVICE || '',
    collector: env.IAST_COLLECTOR || '',
    token: env.IAST_TOKEN || '',
    environment: env.IAST_ENV || '',
    release: env.IAST_RELEASE || '',
    blockRules: env.IAST_BLOCK_RULES || '',
    unblockRules: env.IAST_UNBLOCK_RULES || '',
    excludePaths: env.IAST_EXCLUDE_PATHS || '',
    failOn: '',
    append: false,
    help: false,
    command: [],
  };

  let i = 0;
  while (i < argv.length) {
    const arg = argv[i];
    if (arg === '--') {
      opts.command = argv.slice(i + 1);
      break;
    }
    if (!arg.startsWith('-')) {
      opts.command = argv.slice(i);
      break;
    }
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
      return opts;
    }
    if (arg === '--append') {
      opts.append = true;
      i += 1;
      continue;
    }
    if (arg === '--no-cbom') {
      opts.noCbom = true;
      i += 1;
      continue;
    }

    const eq = arg.indexOf('=');
    const flag = eq >= 0 ? arg.slice(0, eq) : arg;
    const nextVal = () => {
      if (eq >= 0) return arg.slice(eq + 1);
      if (i + 1 >= argv.length) {
        throw new Error(`missing value for ${flag}`);
      }
      i += 1;
      return argv[i];
    };

    switch (flag) {
      case '--mode':
        opts.mode = nextVal();
        if (opts.mode !== 'report' && opts.mode !== 'block') {
          throw new Error(`invalid --mode '${opts.mode}' (expected 'report' or 'block')`);
        }
        break;
      case '--output':
        opts.output = nextVal();
        break;
      case '--sarif':
        opts.sarif = nextVal();
        break;
      case '--cbom':
        opts.cbom = nextVal();
        break;
      case '--service':
        opts.service = nextVal();
        break;
      case '--collector':
        opts.collector = nextVal();
        break;
      case '--token':
        opts.token = nextVal();
        break;
      case '--env':
        opts.environment = nextVal();
        break;
      case '--release':
        opts.release = nextVal();
        break;
      case '--block-rules':
        opts.blockRules = nextVal();
        break;
      case '--unblock-rules':
        opts.unblockRules = nextVal();
        break;
      case '--exclude-paths':
        opts.excludePaths = nextVal();
        break;
      case '--fail-on':
        opts.failOn = nextVal().toLowerCase();
        if (!SEVERITY_ORDER.includes(opts.failOn)) {
          throw new Error(`invalid --fail-on '${opts.failOn}' (expected ${SEVERITY_ORDER.join('|')})`);
        }
        break;
      default:
        throw new Error(`unknown option: ${flag}`);
    }
    i += 1;
  }

  return opts;
}

function formatNodeOptionPath(filePath) {
  return /\s/.test(filePath) ? `"${filePath.replace(/"/g, '\\"')}"` : filePath;
}

function buildChildEnv(opts, baseEnv = process.env) {
  const output = path.resolve((opts.output || '').trim() || 'iast-findings.jsonl');
  const cbomPath = opts.cbom && !opts.noCbom ? path.resolve(opts.cbom) : '';
  const env = { ...baseEnv };
  const requireFlag = `--require ${formatNodeOptionPath(REGISTER_CJS)}`;
  const existing = (env.NODE_OPTIONS || '').trim();
  env.NODE_OPTIONS = existing ? `${requireFlag} ${existing}` : requireFlag;
  env.IAST_ENABLED = '1';
  env.IAST_MODE = opts.mode;
  env.IAST_OUTPUT = output;
  env.IAST_LAUNCHER = '1';
  if (opts.noCbom) {
    env.IAST_CBOM = '0';
    delete env.IAST_CBOM_OUTPUT;
  } else if (cbomPath) {
    env.IAST_CBOM = '1';
    env.IAST_CBOM_OUTPUT = cbomPath;
  }
  if (opts.service) env.IAST_SERVICE = opts.service;
  if (opts.collector) env.IAST_COLLECTOR = opts.collector;
  if (opts.token) env.IAST_TOKEN = opts.token;
  if (opts.environment) env.IAST_ENV = opts.environment;
  if (opts.release) env.IAST_RELEASE = opts.release;
  if (opts.blockRules) env.IAST_BLOCK_RULES = opts.blockRules;
  if (opts.unblockRules) env.IAST_UNBLOCK_RULES = opts.unblockRules;
  if (opts.excludePaths) env.IAST_EXCLUDE_PATHS = opts.excludePaths;
  return { env, output, cbomPath };
}

function isRegularOrMissing(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch (err) {
    return Boolean(err && err.code === 'ENOENT');
  }
}

async function runMain(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`kova-node: ${err.message}\n`);
    return 2;
  }

  if (opts.help) {
    printHelp();
    return 0;
  }

  if (!opts.command || opts.command.length === 0) {
    process.stderr.write('kova-node: missing the command to run, e.g. kova-node node server.js\n');
    return 2;
  }

  const { env, output, cbomPath } = buildChildEnv(opts);
  const parsedOut = path.parse(output);
  const sarifPath = opts.sarif
    ? path.resolve(opts.sarif)
    : path.join(parsedOut.dir, `${parsedOut.name}.sarif`);

  const kept = isRegularOrMissing(output);
  if (!opts.append && kept && fs.existsSync(output)) {
    try {
      fs.unlinkSync(output);
    } catch (_) {
      // Fail open
    }
  }
  if (cbomPath && fs.existsSync(cbomPath)) {
    try {
      fs.unlinkSync(cbomPath);
    } catch (_) {
      // Fail open
    }
  }

  const [cmd, ...cmdArgs] = opts.command;
  let child;
  try {
    child = spawn(cmd, cmdArgs, { stdio: 'inherit', env });
  } catch (err) {
    process.stderr.write(`kova-node: cannot start '${cmd}': ${err.message}\n`);
    return 127;
  }

  let interrupts = 0;
  const onSigInt = () => {
    interrupts += 1;
    try {
      if (interrupts === 2) child.kill('SIGTERM');
      else if (interrupts > 2) child.kill('SIGKILL');
    } catch (_) {
      // ignore
    }
  };
  const forwardSig = (sig) => () => {
    try {
      child.kill(sig);
    } catch (_) {
      // ignore
    }
  };
  const onSigTerm = forwardSig('SIGTERM');
  const onSigHup = forwardSig('SIGHUP');

  process.on('SIGINT', onSigInt);
  process.on('SIGTERM', onSigTerm);
  process.on('SIGHUP', onSigHup);

  const code = await new Promise((resolve) => {
    child.on('error', (err) => {
      process.stderr.write(`kova-node: cannot start '${cmd}': ${err.message}\n`);
      resolve(127);
    });
    child.on('exit', (exitCode, sig) => {
      if (exitCode !== null && exitCode !== undefined) {
        resolve(exitCode);
      } else {
        resolve(sig === 'SIGINT' ? 130 : sig === 'SIGTERM' ? 143 : 1);
      }
    });
  });

  process.removeListener('SIGINT', onSigInt);
  process.removeListener('SIGTERM', onSigTerm);
  process.removeListener('SIGHUP', onSigHup);

  if (!kept) {
    process.stderr.write(`[kova] ${output} is not a regular file: no summary or SARIF.\n`);
    return code;
  }

  const findings = sarif.load(output);
  sarif.write(findings, sarifPath);
  process.stderr.write(
    `[kova] ${findings.length || 'no'} finding(s). SARIF: ${frames.displayPath(sarifPath)}\n`
  );
  for (const finding of findings) {
    process.stderr.write(`  ${reporter.describe(finding)}\n`);
  }
  if (opts.collector && findings.length > 0) {
    process.stderr.write(`[kova] also sent to ${opts.collector}\n`);
  }
  if (cbomPath && fs.existsSync(cbomPath)) {
    let count = 0;
    try {
      const parsed = JSON.parse(fs.readFileSync(cbomPath, 'utf8'));
      count = Array.isArray(parsed.components) ? parsed.components.length : 0;
    } catch (_) {
      count = 0;
    }
    process.stderr.write(`[kova] CBOM (CycloneDX 1.6): ${frames.displayPath(cbomPath)} (${count} asset(s))\n`);
  }

  if (opts.failOn && code === 0) {
    const rank = Object.fromEntries(SEVERITY_ORDER.map((s, idx) => [s, idx]));
    const threshold = rank[opts.failOn];
    if (findings.some((f) => (rank[f.severity] !== undefined ? rank[f.severity] : 99) <= threshold)) {
      return 1;
    }
  }

  return code;
}

module.exports = {
  REGISTER_CJS,
  parseArgs,
  buildChildEnv,
  runMain,
};
