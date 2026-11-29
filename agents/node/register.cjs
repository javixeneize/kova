'use strict';

// Loaded automatically via NODE_OPTIONS="--require @kova/agent/register" or `kova-node`.
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const agent = require('./src/agent');

try {
  agent.install();
  // Register ESM customization hooks on Node 20.6+ / 18.19+ when available so ESM imports can be hooked too.
  const mod = require('node:module');
  if (typeof mod.register === 'function' && !process.env.IAST_NO_ESM_LOADER) {
    try {
      mod.register(pathToFileURL(path.join(__dirname, 'src', 'loader.mjs')).href);
    } catch (_) {
      // Fail open if the host runtime disallows module.register()
    }
  }
} catch (_) {
  // Never prevent the host application from starting.
}
