'use strict';

const hook = require('../hook');
const log = require('../log');

/**
 * NestJS runs on top of Express (@nestjs/platform-express) or Fastify (@nestjs/platform-fastify).
 * Both adapters are instrumented automatically by our Express/Fastify hooks; this hook tags the
 * underlying HTTP instance so Kova reports `framework: "nestjs"`.
 */
function wrapNestCore(nestCore) {
  if (!nestCore || !nestCore.NestFactory || nestCore.NestFactory._kovaWrapped) {
    return nestCore;
  }
  const origCreate = nestCore.NestFactory.create;
  if (typeof origCreate === 'function') {
    nestCore.NestFactory.create = async function kovaNestCreate() {
      const app = await origCreate.apply(this, arguments);
      try {
        if (app && typeof app.getHttpAdapter === 'function') {
          const adapter = app.getHttpAdapter();
          const instance = adapter && typeof adapter.getInstance === 'function' ? adapter.getInstance() : null;
          if (instance) {
            instance._kovaFramework = 'nestjs';
          }
        }
      } catch (err) {
        log.debug('nestjs adapter tagging failed', err);
      }
      return app;
    };
    nestCore.NestFactory._kovaWrapped = true;
  }
  return nestCore;
}

function install() {
  hook.registerModuleHook('@nestjs/core', wrapNestCore);
}

module.exports = { install };
