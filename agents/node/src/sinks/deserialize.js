'use strict';

const agent = require('../agent');
const hook = require('../hook');
const xmldoc = require('../detection/xmldoc');
const { analyzeDeserialize, analyzeXml } = require('./core');

const SAFE_YAML_SCHEMAS = new Set(['FAILSAFE_SCHEMA', 'JSON_SCHEMA', 'CORE_SCHEMA']);

function isUnsafeYamlOptions(mod, opts) {
  if (!opts || !opts.schema) return false;
  if (mod && (opts.schema === mod.FAILSAFE_SCHEMA || opts.schema === mod.JSON_SCHEMA || opts.schema === mod.CORE_SCHEMA)) {
    return false;
  }
  const name = opts.schema.name || '';
  if (SAFE_YAML_SCHEMAS.has(name)) return false;
  return true;
}

function patchJsYaml(mod) {
  if (!mod || typeof mod !== 'object') return mod;
  for (const method of ['load', 'loadAll']) {
    const orig = mod[method];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    mod[method] = function kovaYamlLoad(input, opts) {
      const text = typeof input === 'string' ? input : Buffer.isBuffer(input) ? input.toString('utf8') : '';
      // Flag when unsafe schema is passed OR when input contains executable !!js/ or !!python/ tags
      if (text && (isUnsafeYamlOptions(mod, opts) || /!!(?:js|python)\//i.test(text))) {
        agent.guarded((ctx) => analyzeDeserialize(ctx, text, 'yaml', `js-yaml.${method}`));
      }
      return orig.apply(this, arguments);
    };
    mod[method]._kovaWrapped = true;
  }
  return mod;
}

function patchNodeSerialize(mod) {
  if (!mod || typeof mod.unserialize !== 'function' || mod.unserialize._kovaWrapped) return mod;
  const orig = mod.unserialize;
  mod.unserialize = function kovaNodeUnserialize(obj) {
    const text = typeof obj === 'string' ? obj : JSON.stringify(obj || '');
    if (text) {
      agent.guarded((ctx) => analyzeDeserialize(ctx, text, 'node-serialize', 'node-serialize.unserialize'));
    }
    return orig.apply(this, arguments);
  };
  mod.unserialize._kovaWrapped = true;
  return mod;
}

function patchLibxmljs(mod, name = 'libxmljs') {
  if (!mod) return mod;
  for (const method of ['parseXml', 'parseXmlString']) {
    const orig = mod[method];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    mod[method] = function kovaLibxmlParse(doc, opts) {
      if (opts && (opts.noent === true || opts.dtdload === true)) {
        const text = xmldoc.textOf(doc);
        if (text) {
          agent.guarded((ctx) => analyzeXml(ctx, text, `${name}.${method}`));
        }
      }
      return orig.apply(this, arguments);
    };
    mod[method]._kovaWrapped = true;
  }
  return mod;
}

function patchFastXmlParser(mod) {
  if (!mod || typeof mod.XMLParser !== 'function' || mod.XMLParser._kovaWrapped) return mod;
  const OrigParser = mod.XMLParser;
  class KovaXMLParser extends OrigParser {
    constructor(options) {
      super(options);
      this._kovaProcessEntities = Boolean(options && options.processEntities === true);
    }

    parse(xmlData) {
      if (this._kovaProcessEntities) {
        const text = xmldoc.textOf(xmlData);
        if (text) {
          agent.guarded((ctx) => analyzeXml(ctx, text, 'fast-xml-parser.XMLParser.parse'));
        }
      }
      return super.parse(...arguments);
    }
  }
  KovaXMLParser._kovaWrapped = true;
  mod.XMLParser = KovaXMLParser;
  return mod;
}

function install() {
  hook.registerModuleHook('js-yaml', patchJsYaml);
  hook.registerModuleHook('node-serialize', patchNodeSerialize);
  hook.registerModuleHook('libxmljs', (m) => patchLibxmljs(m, 'libxmljs'));
  hook.registerModuleHook('libxmljs2', (m) => patchLibxmljs(m, 'libxmljs2'));
  hook.registerModuleHook('fast-xml-parser', patchFastXmlParser);
}

module.exports = {
  install,
  patchJsYaml,
  patchNodeSerialize,
  patchLibxmljs,
  patchFastXmlParser,
};
