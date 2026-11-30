'use strict';

const agent = require('../agent');
const hook = require('../hook');
const { analyzeLdapDn, analyzeLdapFilter } = require('./core');

function patchLdapClient(ClientCtor, prefix) {
  if (!ClientCtor || !ClientCtor.prototype) return;
  const proto = ClientCtor.prototype;

  if (typeof proto.search === 'function' && !proto.search._kovaWrapped) {
    const origSearch = proto.search;
    proto.search = function kovaLdapSearch(base, options) {
      if (typeof base === 'string' && base) {
        agent.guarded((ctx) => analyzeLdapDn(ctx, base, `${prefix}.search(dn)`));
      }
      const filter = options && options.filter !== undefined ? String(options.filter) : '';
      if (filter) {
        agent.guarded((ctx) => analyzeLdapFilter(ctx, filter, `${prefix}.search(filter)`));
      }
      return origSearch.apply(this, arguments);
    };
    proto.search._kovaWrapped = true;
  }

  for (const dnMethod of ['bind', 'add', 'del', 'modify', 'compare']) {
    if (typeof proto[dnMethod] === 'function' && !proto[dnMethod]._kovaWrapped) {
      const orig = proto[dnMethod];
      proto[dnMethod] = function kovaLdapDn(dn) {
        if (typeof dn === 'string' && dn) {
          agent.guarded((ctx) => analyzeLdapDn(ctx, dn, `${prefix}.${dnMethod}`));
        }
        return orig.apply(this, arguments);
      };
      proto[dnMethod]._kovaWrapped = true;
    }
  }
}

function patchLdapjs(mod) {
  if (mod && mod.Client) patchLdapClient(mod.Client, 'ldapjs.Client');
  return mod;
}

function patchLdapts(mod) {
  if (mod && mod.Client) patchLdapClient(mod.Client, 'ldapts.Client');
  return mod;
}

function install() {
  hook.registerModuleHook('ldapjs', patchLdapjs);
  hook.registerModuleHook('ldapts', patchLdapts);
}

module.exports = {
  install,
  patchLdapjs,
  patchLdapts,
};
