'use strict';

function info(msg) {
  try {
    process.stderr.write(`[kova] ${msg}\n`);
  } catch (_) {
    // Fail open
  }
}

function debug(msg, err) {
  if (!process.env.IAST_DEBUG) {
    return;
  }
  try {
    const detail = err ? `: ${err && err.stack ? err.stack : err}` : '';
    process.stderr.write(`[kova:debug] ${msg}${detail}\n`);
  } catch (_) {
    // Fail open
  }
}

module.exports = { info, debug };
