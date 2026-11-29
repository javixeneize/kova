// Loaded automatically via NODE_OPTIONS="--import @kova/agent/register".
import { createRequire, register } from 'node:module';

const require = createRequire(import.meta.url);

try {
  const agent = require('./src/agent.js');
  agent.install();
  if (typeof register === 'function' && !process.env.IAST_NO_ESM_LOADER) {
    try {
      register(new URL('./src/loader.mjs', import.meta.url));
    } catch (_) {
      // Fail open if ESM loader registration is unavailable.
    }
  }
} catch (_) {
  // Never prevent the host application from starting.
}
