'use strict';

const vm = require('node:vm');
const agent = require('../agent');
const hook = require('../hook');
const { analyzeCode, analyzeTemplate } = require('./core');

let installed = false;

function wrapVm() {
  for (const method of ['runInContext', 'runInNewContext', 'runInThisContext', 'compileFunction']) {
    const orig = vm[method];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    vm[method] = function kovaVm(code) {
      if (typeof code === 'string' && code) {
        agent.guarded((ctx) => analyzeCode(ctx, code, `vm.${method}`));
      }
      return orig.apply(this, arguments);
    };
    vm[method]._kovaWrapped = true;
  }

  if (typeof vm.Script === 'function' && !vm.Script._kovaWrapped) {
    const OrigScript = vm.Script;
    class KovaScript extends OrigScript {
      constructor(code, options) {
        if (typeof code === 'string' && code) {
          agent.guarded((ctx) => analyzeCode(ctx, code, 'vm.Script'));
        }
        super(code, options);
      }
    }
    KovaScript._kovaWrapped = true;
    vm.Script = KovaScript;
  }
}

function wrapTemplateMethods(mod, methods, prefix) {
  if (!mod || typeof mod !== 'object') return mod;
  for (const method of methods) {
    const orig = mod[method];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    mod[method] = function kovaTemplateRender(templateSource) {
      if (typeof templateSource === 'string' && templateSource) {
        agent.guarded((ctx) => analyzeTemplate(ctx, templateSource, `${prefix}.${method}`));
      }
      return orig.apply(this, arguments);
    };
    mod[method]._kovaWrapped = true;
  }
  return mod;
}

function patchEjs(ejs) {
  return wrapTemplateMethods(ejs, ['render', 'compile'], 'ejs');
}

function patchPug(pug) {
  return wrapTemplateMethods(pug, ['render', 'compile'], 'pug');
}

function patchHandlebars(hb) {
  return wrapTemplateMethods(hb, ['compile', 'precompile'], 'handlebars');
}

function patchNunjucks(nj) {
  wrapTemplateMethods(nj, ['renderString'], 'nunjucks');
  if (nj && nj.Environment && nj.Environment.prototype) {
    wrapTemplateMethods(nj.Environment.prototype, ['renderString'], 'nunjucks.Environment');
  }
  return nj;
}

function install() {
  if (installed) return;
  installed = true;
  wrapVm();
  hook.registerModuleHook('ejs', patchEjs);
  hook.registerModuleHook('pug', patchPug);
  hook.registerModuleHook('handlebars', patchHandlebars);
  hook.registerModuleHook('nunjucks', patchNunjucks);
}

module.exports = {
  install,
  patchEjs,
  patchPug,
  patchHandlebars,
  patchNunjucks,
};
