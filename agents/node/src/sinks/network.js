'use strict';

const http = require('node:http');
const https = require('node:https');
const agent = require('../agent');
const { current, guard } = require('../context');
const { KovaBlocked } = require('../errors');
const hook = require('../hook');
const { analyzeFetch, checkRedirectTarget, sourceForFetch } = require('./core');

let installed = false;

function formatNodeRequestUrl(defaultScheme, arg0, arg1) {
  if (typeof arg0 === 'string') return arg0;
  if (arg0 instanceof URL) return arg0.href;
  const opts = arg0 && typeof arg0 === 'object' ? arg0 : arg1 && typeof arg1 === 'object' ? arg1 : null;
  if (!opts) return '';
  if (typeof opts.href === 'string') return opts.href;
  const proto = String(opts.protocol || `${defaultScheme}:`).replace(/:$/, '');
  const host = opts.hostname || opts.host || '';
  if (!host) return '';
  const hasPort = String(host).includes(':') && !String(host).startsWith('[');
  const port = opts.port && !hasPort ? `:${opts.port}` : '';
  const reqPath = opts.path || '/';
  return `${proto}://${host}${port}${reqPath.startsWith('/') ? reqPath : `/${reqPath}`}`;
}

function wrapHttpModule(mod, scheme) {
  for (const method of ['request', 'get']) {
    const orig = mod[method];
    if (typeof orig !== 'function' || orig._kovaWrapped) continue;
    mod[method] = function kovaHttpClient(arg0, arg1) {
      const target = formatNodeRequestUrl(scheme, arg0, arg1);
      if (target) {
        agent.guarded((ctx) => analyzeFetch(ctx, target, `${scheme}.${method}`));
      }
      return guard(() => orig.apply(this, arguments));
    };
    mod[method]._kovaWrapped = true;
  }
}

function wrapGlobalFetch() {
  if (typeof globalThis.fetch !== 'function' || globalThis.fetch._kovaWrapped) return;
  const origFetch = globalThis.fetch;

  async function kovaFetch(input, init) {
    const target =
      typeof input === 'string'
        ? input
        : input instanceof URL
          ? input.href
          : input && typeof input.url === 'string'
            ? input.url
            : '';

    const ctx = current();
    if (target) {
      agent.guarded((c) => analyzeFetch(c, target, 'fetch'));
    }

    const fetchSrc = ctx && target ? sourceForFetch(ctx, target) : null;
    const redirectMode = (init && init.redirect) || 'follow';

    // When the destination came from request input and redirect following is enabled,
    // follow hops manually so we can inspect EVERY redirect target for SSRF bypasses!
    if (fetchSrc && redirectMode === 'follow') {
      const prevSrc = ctx.notes._activeFetchSource;
      ctx.notes._activeFetchSource = fetchSrc;
      try {
        let currentUrl = target;
        let currentInit = { ...(init || {}), redirect: 'manual' };
        for (let hop = 0; hop < 10; hop += 1) {
          const res = await guard(() => origFetch(currentUrl, currentInit));
          if (res.status >= 300 && res.status < 400) {
            const loc = res.headers.get('location');
            if (!loc) return res;
            const nextUrl = new URL(loc, currentUrl).href;
            const finding = checkRedirectTarget(ctx, nextUrl, 'fetch (redirect)');
            if (finding && finding.blocked) {
              ctx.notes.blocked = finding;
              throw new KovaBlocked(finding);
            }
            currentUrl = nextUrl;
            // Follow standard 303/301/302 method downgrade to GET if needed
            if (res.status === 303 && currentInit.method && currentInit.method !== 'GET' && currentInit.method !== 'HEAD') {
              currentInit = { ...currentInit, method: 'GET', body: undefined };
            }
            continue;
          }
          return res;
        }
        return await guard(() => origFetch(currentUrl, { ...(init || {}), redirect: 'error' }));
      } finally {
        if (prevSrc === undefined) delete ctx.notes._activeFetchSource;
        else ctx.notes._activeFetchSource = prevSrc;
      }
    }

    return guard(() => origFetch(input, init));
  }

  kovaFetch._kovaWrapped = true;
  globalThis.fetch = kovaFetch;
}

function patchAxios(axios) {
  if (!axios || axios._kovaWrapped) return axios;
  const wrapReq = (orig, sinkName) =>
    function kovaAxiosReq(urlOrCfg, cfg) {
      const target =
        typeof urlOrCfg === 'string'
          ? urlOrCfg
          : urlOrCfg && typeof urlOrCfg === 'object'
            ? (urlOrCfg.baseURL ? `${urlOrCfg.baseURL.replace(/\/+$/, '')}/${String(urlOrCfg.url || '').replace(/^\/+/, '')}` : urlOrCfg.url || '')
            : '';
      if (target) {
        agent.guarded((ctx) => analyzeFetch(ctx, target, sinkName));
      }
      return orig.apply(this, arguments);
    };

  if (axios.Axios && axios.Axios.prototype && typeof axios.Axios.prototype.request === 'function') {
    axios.Axios.prototype.request = wrapReq(axios.Axios.prototype.request, 'axios.request');
  }
  axios._kovaWrapped = true;
  return axios;
}

function patchGot(got) {
  if (typeof got !== 'function' || got._kovaWrapped) return got;
  function kovaGot(urlOrOpts) {
    const target =
      typeof urlOrOpts === 'string'
        ? urlOrOpts
        : urlOrOpts instanceof URL
          ? urlOrOpts.href
          : urlOrOpts && typeof urlOrOpts.url === 'string'
            ? urlOrOpts.url
            : '';
    if (target) {
      agent.guarded((ctx) => analyzeFetch(ctx, target, 'got'));
    }
    return got.apply(this, arguments);
  }
  Object.assign(kovaGot, got);
  kovaGot._kovaWrapped = true;
  return kovaGot;
}

function install() {
  if (installed) return;
  installed = true;
  wrapHttpModule(http, 'http');
  wrapHttpModule(https, 'https');
  wrapGlobalFetch();
  hook.registerModuleHook('axios', patchAxios);
  hook.registerModuleHook('got', patchGot);
}

module.exports = {
  install,
  patchAxios,
  patchGot,
};
