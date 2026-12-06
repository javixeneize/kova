'use strict';

/**
 * Zero-dependency Runtime Cryptography Bill of Materials (CBOM) sensor for Node.js.
 *
 * Hooks built-in `node:crypto` and `node:tls` (plus JWT `alg` headers from responses.js),
 * deduplicates per call-site with near-zero overhead, streams batches to `POST /api/crypto`
 * on kova-server, and writes standalone CycloneDX 1.6 CBOM JSON files (`--cbom` / `IAST_CBOM_OUTPUT`).
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const tls = require('node:tls');

const { busy } = require('./context');
const frames = require('./frames');
const identity = require('./identity');
const log = require('./log');
const sender = require('./sender');

// Snapshot pristine primitives BEFORE patching node:crypto so CBOM's own hashing never triggers hooks.
const rawCreateHash = crypto.createHash.bind(crypto);
const rawRandomUUID = typeof crypto.randomUUID === 'function' ? crypto.randomUUID.bind(crypto) : null;

const INTERVAL_MS = 10000;
const MAX_ASSETS = 1000;

const CBOM_FILE = fs.realpathSync(__filename).replace(/\\/g, '/');
const FRAMES_FILE = path.join(path.dirname(CBOM_FILE), 'frames.js').replace(/\\/g, '/');
const CRYPTO_REGEX_FILE = path.join(path.dirname(CBOM_FILE), 'sinks', 'crypto_regex.js').replace(/\\/g, '/');

const OIDS = {
  MD5: '1.2.840.113549.2.5',
  'SHA-1': '1.3.14.3.2.26',
  'SHA-224': '2.16.840.1.101.3.4.2.4',
  'SHA-256': '2.16.840.1.101.3.4.2.1',
  'SHA-384': '2.16.840.1.101.3.4.2.2',
  'SHA-512': '2.16.840.1.101.3.4.2.3',
  'SHA3-256': '2.16.840.1.101.3.4.2.8',
  'SHA3-384': '2.16.840.1.101.3.4.2.9',
  'SHA3-512': '2.16.840.1.101.3.4.2.10',
  'HMAC-MD5': '1.3.6.1.5.5.8.1.1',
  'HMAC-SHA1': '1.2.840.113549.2.7',
  'HMAC-SHA256': '1.2.840.113549.2.9',
  'HMAC-SHA384': '1.2.840.113549.2.10',
  'HMAC-SHA512': '1.2.840.113549.2.11',
  'AES-128-CBC': '2.16.840.1.101.3.4.1.2',
  'AES-128-GCM': '2.16.840.1.101.3.4.1.6',
  'AES-128-ECB': '2.16.840.1.101.3.4.1.1',
  'AES-192-CBC': '2.16.840.1.101.3.4.1.22',
  'AES-192-GCM': '2.16.840.1.101.3.4.1.26',
  'AES-256-CBC': '2.16.840.1.101.3.4.1.42',
  'AES-256-GCM': '2.16.840.1.101.3.4.1.46',
  'AES-256-ECB': '2.16.840.1.101.3.4.1.41',
  '3DES': '1.2.840.113549.3.7',
  DES: '1.3.14.3.2.7',
  RC4: '1.2.840.113549.3.4',
  'CHACHA20-POLY1305': '1.2.840.113549.1.9.16.3.18',
  RSA: '1.2.840.113549.1.1.1',
  ECDSA: '1.2.840.10045.2.1',
  ED25519: '1.3.101.112',
  ED448: '1.3.101.113',
  X25519: '1.3.101.110',
  X448: '1.3.101.111',
  PBKDF2: '1.2.840.113549.1.5.12',
  SCRYPT: '1.3.6.1.4.1.11591.4.11',
};

const PQC_TOKENS = ['ml-kem', 'mlkem', 'kyber', 'ml-dsa', 'mldsa', 'dilithium', 'slh-dsa', 'sphincs'];
const WEAK_TLS_SUITE_TOKENS = ['rc4', '3des', 'des_cbc', '_des_', 'null', 'export', 'md5', 'anon'];
const MODE_RE = /(?:^|[-_/])(gcm|cbc|ctr|ecb|ccm|cfb|ofb|ocb|xts)(?:$|[-_/])/i;
const BITS_RE = /(?:^|[-_/])(56|64|112|128|160|192|224|256|384|512|1024|2048|3072|4096|8192)(?:$|[-_/])/;

let pending = new Map();
let allAssets = new Map();
let installed = false;
let suppressDepth = 0;
let timer = null;
let exitHooked = false;

let enabled = true;
let getService = () => 'node-app';
let getEnvironment = () => '';
let getRelease = () => '';
let getOutput = () => '';
let hasCollector = () => false;
let isFlushOnRequest = () => false;

function withSuppressed(fn) {
  suppressDepth += 1;
  try {
    return fn();
  } finally {
    suppressDepth -= 1;
  }
}

function cleanHashName(raw) {
  const text = String(raw || '').trim();
  const low = text.toLowerCase().replace(/_/g, '-');
  const map = {
    md5: 'MD5',
    md4: 'MD4',
    sha1: 'SHA-1',
    'sha-1': 'SHA-1',
    sha224: 'SHA-224',
    'sha-224': 'SHA-224',
    sha256: 'SHA-256',
    'sha-256': 'SHA-256',
    sha384: 'SHA-384',
    'sha-384': 'SHA-384',
    sha512: 'SHA-512',
    'sha-512': 'SHA-512',
    'sha3-224': 'SHA3-224',
    'sha3-256': 'SHA3-256',
    'sha3-384': 'SHA3-384',
    'sha3-512': 'SHA3-512',
    blake2b512: 'BLAKE2b',
    blake2s256: 'BLAKE2s',
  };
  return map[low] || (text ? text.toUpperCase() : 'UNKNOWN');
}

function parseCipherSpec(rawAlg, key) {
  const raw = String(rawAlg || '').trim();
  const low = raw.toLowerCase().replace(/_/g, '-');
  const modeMatch = MODE_RE.exec(low);
  const mode = modeMatch ? modeMatch[1].toLowerCase() : null;
  let keyBits = null;
  if (key && typeof key.byteLength === 'number' && key.byteLength > 0) {
    keyBits = key.byteLength * 8;
  } else if (typeof key === 'string' && key.length > 0) {
    keyBits = Buffer.byteLength(key, 'utf8') * 8;
  } else {
    const bitsMatch = BITS_RE.exec(low);
    if (bitsMatch) keyBits = Number.parseInt(bitsMatch[1], 10);
  }

  let algorithm = raw.toUpperCase();
  let primitive = 'block-cipher';
  if (low.includes('chacha20-poly1305') || low.includes('chacha20poly1305')) {
    algorithm = 'ChaCha20-Poly1305';
    primitive = 'ae';
    keyBits = keyBits || 256;
  } else if (low.includes('chacha20')) {
    algorithm = 'ChaCha20';
    primitive = 'stream-cipher';
    keyBits = keyBits || 256;
  } else if (low.startsWith('rc4') || low.startsWith('arc4')) {
    algorithm = 'RC4';
    primitive = 'stream-cipher';
  } else if (low.includes('des-ede3') || low.includes('3des') || low.includes('des3') || low.includes('tripledes')) {
    algorithm = mode ? `3DES-${mode.toUpperCase()}` : '3DES';
    primitive = 'block-cipher';
    keyBits = keyBits || 168;
  } else if (low === 'des' || low.startsWith('des-')) {
    algorithm = mode ? `DES-${mode.toUpperCase()}` : 'DES';
    primitive = 'block-cipher';
    keyBits = keyBits || 56;
  } else if (low.startsWith('aes')) {
    const bitsMatch = BITS_RE.exec(low);
    const bits = bitsMatch ? Number.parseInt(bitsMatch[1], 10) : keyBits;
    keyBits = bits || keyBits;
    algorithm = bits && mode ? `AES-${bits}-${mode.toUpperCase()}` : raw.toUpperCase().replace(/_/g, '-');
    primitive = mode && ['gcm', 'ccm', 'ocb'].includes(mode) ? 'ae' : 'block-cipher';
  } else if (mode && ['gcm', 'ccm', 'ocb'].includes(mode)) {
    primitive = 'ae';
  }

  return { algorithm, primitive, mode, keyBits };
}

function normalizeTlsVersion(raw) {
  const text = String(raw || '').trim().toLowerCase();
  if (!text) return null;
  if (text.includes('1.3')) return '1.3';
  if (text.includes('1.2')) return '1.2';
  if (text.includes('1.1')) return '1.1';
  if (text.includes('1.0') || text === 'tlsv1' || text === 'tls1') return '1.0';
  if (text.includes('ssl')) return text.toUpperCase();
  return String(raw).trim().slice(0, 32);
}

function callerLocation(allowAgent = false) {
  const stack = frames.readFrames();
  let checkedDirect = false;
  let firstNonAgent = null;
  let firstApp = null;

  for (const fr of stack) {
    const posix = String(fr.file || '').replace(/\\/g, '/');
    if (
      posix === CBOM_FILE ||
      posix === FRAMES_FILE ||
      posix === CRYPTO_REGEX_FILE ||
      posix.endsWith('/src/cbom.js') ||
      posix.endsWith('/src/frames.js') ||
      posix.endsWith('/src/sinks/crypto_regex.js')
    ) {
      continue;
    }
    if (!checkedDirect) {
      checkedDirect = true;
      if (fr.kind === frames.AGENT && !allowAgent) {
        return null; // Kova internal crypto (sarif, api_security, sender, etc.)
      }
    }
    if (fr.kind !== frames.AGENT) {
      const loc = {
        file: frames.displayPath(fr.file),
        line: fr.line || 0,
        function: fr.function || '',
      };
      if (!firstNonAgent) firstNonAgent = loc;
      if (fr.kind === frames.APP) {
        firstApp = loc;
        break;
      }
    }
  }
  return firstApp || firstNonAgent || { file: '', line: 0, function: '' };
}

function ensureTimer() {
  if (timer || !hasCollector() || isFlushOnRequest()) return;
  timer = setInterval(() => {
    report().catch((err) => log.debug('cbom flush failed', err));
  }, INTERVAL_MS);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }
}

function ensureExitHooks() {
  if (exitHooked) return;
  exitHooked = true;
  process.on('beforeExit', () => {
    if (hasCollector() && pending.size > 0) {
      report(2000).catch((err) => log.debug('cbom beforeExit flush failed', err));
    }
  });
  process.on('exit', () => {
    const outPath = getOutput();
    if (outPath && outPath !== '/dev/null') {
      try {
        writeCbom(outPath);
      } catch (err) {
        log.debug(`could not write CBOM to ${outPath}`, err);
      }
    }
  });
}

function configure(opts = {}) {
  if (opts.enabled !== undefined) enabled = Boolean(opts.enabled);
  if (typeof opts.getService === 'function') getService = opts.getService;
  if (typeof opts.getEnvironment === 'function') getEnvironment = opts.getEnvironment;
  if (typeof opts.getRelease === 'function') getRelease = opts.getRelease;
  if (typeof opts.getOutput === 'function') getOutput = opts.getOutput;
  if (typeof opts.hasCollector === 'function') hasCollector = opts.hasCollector;
  if (typeof opts.isFlushOnRequest === 'function') isFlushOnRequest = opts.isFlushOnRequest;
  if (hasCollector() || getOutput()) {
    ensureExitHooks();
  }
}

function makeEntry(fields) {
  const entry = {
    asset_type: fields.assetType,
    name: fields.name,
    algorithm: fields.algorithm,
    primitive: fields.primitive,
    uses: 1,
  };
  if (fields.mode) entry.mode = fields.mode;
  if (fields.keyBits) entry.key_bits = fields.keyBits;
  if (fields.protocolVersion) entry.protocol_version = fields.protocolVersion;
  if (fields.cipherSuite) entry.cipher_suite = fields.cipherSuite;
  if (fields.target) entry.target = fields.target;
  if (fields.library) entry.library = fields.library;
  if (fields.api) entry.api = fields.api;
  if (fields.file) entry.file = fields.file;
  if (fields.line) entry.line = fields.line;
  if (fields.fn) entry.function = fields.fn;
  return entry;
}

function record(opts) {
  if (!enabled || suppressDepth > 0) return;
  if (!opts || !opts.algorithm) return;
  if (!opts.allowWhileBusy && busy()) return;

  const alg = String(opts.algorithm).trim();
  if (!alg) return;

  let loc;
  if (opts.location) {
    loc = {
      file: opts.location.relative || frames.displayPath(opts.location.file || ''),
      line: Number(opts.location.line) || 0,
      function: String(opts.location.function || ''),
    };
  } else {
    loc = callerLocation(Boolean(opts.allowWhileBusy));
    if (loc === null) return;
  }

  const assetType = opts.assetType || 'algorithm';
  const primitive = opts.primitive || 'other';
  const mode = opts.mode ? String(opts.mode).trim().toLowerCase() : null;
  const keyBits = Number.isInteger(opts.keyBits) && opts.keyBits > 0 ? opts.keyBits : null;
  const protocolVersion = opts.protocolVersion || null;
  const cipherSuite = opts.cipherSuite || null;
  const target = opts.target || null;
  const library = opts.library || null;
  const api = opts.api || null;
  const name = String(opts.name || alg).trim();

  const key = [
    assetType,
    alg,
    primitive,
    mode || '',
    keyBits || 0,
    protocolVersion || '',
    cipherSuite || '',
    target || '',
    library || '',
    api || '',
    loc.file || '',
    loc.line || 0,
    loc.function || '',
  ].join('\0');

  ensureTimer();
  ensureExitHooks();

  const existing = pending.get(key);
  if (existing) {
    existing.uses += 1;
  } else if (pending.size < MAX_ASSETS) {
    pending.set(
      key,
      makeEntry({
        assetType,
        name,
        algorithm: alg,
        primitive,
        mode,
        keyBits,
        protocolVersion,
        cipherSuite,
        target,
        library,
        api,
        file: loc.file,
        line: loc.line,
        fn: loc.function,
      })
    );
  }

  const life = allAssets.get(key);
  if (life) {
    life.uses += 1;
  } else if (allAssets.size < MAX_ASSETS) {
    allAssets.set(
      key,
      makeEntry({
        assetType,
        name,
        algorithm: alg,
        primitive,
        mode,
        keyBits,
        protocolVersion,
        cipherSuite,
        target,
        library,
        api,
        file: loc.file,
        line: loc.line,
        fn: loc.function,
      })
    );
  }
}

function recordJwt(alg, location = null) {
  const clean = String(alg || '').trim();
  if (!clean) return;
  const low = clean.toLowerCase();
  let primitive = 'signature';
  let keyBits = null;
  let label = clean;
  if (low === 'hs256' || low === 'hs384' || low === 'hs512') {
    primitive = 'mac';
    keyBits = Number.parseInt(low.slice(2), 10);
    label = clean.toUpperCase();
  } else if (low === 'es256' || low === 'es384' || low === 'es512') {
    keyBits = Number.parseInt(low.slice(2), 10);
    label = clean.toUpperCase();
  } else if (low === 'eddsa') {
    keyBits = 256;
    label = 'EdDSA';
  } else if (low === 'none') {
    label = 'none';
  } else if (/^(rs|ps)(256|384|512)$/.test(low)) {
    label = clean.toUpperCase();
  }
  record({
    algorithm: label,
    name: `JWT ${label}`,
    primitive,
    keyBits,
    library: 'jwt',
    api: 'JWT header.alg',
    location,
    allowWhileBusy: true,
  });
}

function take() {
  const items = [...pending.values()].map((item) => ({ ...item }));
  pending = new Map();
  return items;
}

function snapshot() {
  return [...allAssets.values()].map((item) => ({ ...item }));
}

function putBack(assets) {
  for (const item of assets) {
    const key = [
      item.asset_type || 'algorithm',
      item.algorithm || '',
      item.primitive || 'other',
      item.mode || '',
      item.key_bits || 0,
      item.protocol_version || '',
      item.cipher_suite || '',
      item.target || '',
      item.library || '',
      item.api || '',
      item.file || '',
      item.line || 0,
      item.function || '',
    ].join('\0');
    const existing = pending.get(key);
    if (existing) {
      existing.uses += Number(item.uses) || 1;
    } else if (pending.size < MAX_ASSETS) {
      pending.set(key, { ...item });
    }
  }
}

async function report(timeoutMs = 5000) {
  if (!hasCollector()) return;
  const assets = take();
  if (assets.length === 0) return;
  try {
    await sender.postCrypto(getService(), assets, timeoutMs);
  } catch (err) {
    putBack(assets);
    log.debug(`could not send ${assets.length} crypto asset(s) to collector`, err);
  }
}

function reset() {
  pending = new Map();
  allAssets = new Map();
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

// ── Local CycloneDX 1.6 classifier & writer ──

function classifyLocal(asset) {
  const assetType = asset.asset_type || 'algorithm';
  const alg = asset.algorithm || '';
  const low = alg.toLowerCase().replace(/_/g, '-');
  const prim = asset.primitive || 'other';
  const mode = String(asset.mode || '').toLowerCase();
  let bits = asset.key_bits || null;
  const protoVer = String(asset.protocol_version || '');
  const suite = String(asset.cipher_suite || '').toLowerCase();

  if (assetType === 'protocol' || prim === 'tls') {
    if (PQC_TOKENS.some((tok) => low.includes(tok) || suite.includes(tok))) {
      return { risk: 'quantum-safe', pqcStatus: 'ready', nistLevel: 3, classicalBits: 256, reason: `Hybrid post-quantum TLS (${protoVer || alg}).` };
    }
    if (protoVer === '1.0' || protoVer === '1.1' || protoVer.toLowerCase().includes('ssl')) {
      return { risk: 'weak', pqcStatus: 'broken', nistLevel: 0, classicalBits: 0, reason: `Deprecated TLS/SSL protocol (${protoVer}) prohibited by RFC 8996.` };
    }
    if (WEAK_TLS_SUITE_TOKENS.some((tok) => suite.includes(tok))) {
      return { risk: 'weak', pqcStatus: 'broken', nistLevel: 0, classicalBits: 0, reason: `TLS negotiated a weak cipher suite (${asset.cipher_suite}).` };
    }
    return { risk: 'quantum-vulnerable', pqcStatus: 'migrate', nistLevel: 0, classicalBits: 128, reason: `Classical TLS ${protoVer} key exchange is vulnerable to harvest-now-decrypt-later.` };
  }

  if (low === 'none') {
    return { risk: 'weak', pqcStatus: 'broken', nistLevel: 0, classicalBits: 0, reason: "Unsigned algorithm ('none') provides no cryptographic protection." };
  }
  if (PQC_TOKENS.some((tok) => low.includes(tok))) {
    return { risk: 'quantum-safe', pqcStatus: 'ready', nistLevel: 3, classicalBits: 256, reason: `NIST-standardized post-quantum algorithm (${alg}).` };
  }
  if (
    low.includes('md5') || low.includes('md4') || low.includes('md2') ||
    low === 'sha-1' || low === 'sha1' || low === 'hmac-sha1' || low === 'hmac-sha-1' ||
    low.startsWith('pbkdf2-hmac-sha1') || low.startsWith('pbkdf2-hmac-md5')
  ) {
    return { risk: 'weak', pqcStatus: 'broken', nistLevel: 0, classicalBits: 0, reason: `Broken hash/MAC construction (${alg}).` };
  }
  if (
    low.includes('rc4') || low.includes('arc4') || low.includes('rc2') || low.includes('blowfish') ||
    low.includes('3des') || low.includes('des-ede') || low === 'des' || low.startsWith('des-') || low.startsWith('des/')
  ) {
    return { risk: 'weak', pqcStatus: 'broken', nistLevel: 0, classicalBits: 56, reason: `Deprecated or weak symmetric cipher (${alg}).` };
  }
  if (mode === 'ecb') {
    return { risk: 'weak', pqcStatus: 'broken', nistLevel: 0, classicalBits: 0, reason: 'ECB block mode leaks plaintext structure across identical blocks.' };
  }
  if (/(rsa|ecdsa|ed25519|ed448|x25519|x448|ecdh|rs256|rs384|rs512|ps256|ps384|ps512|es256|es384|es512|eddsa)/.test(low)) {
    if (low.includes('rsa') && bits && bits < 2048) {
      return { risk: 'weak', pqcStatus: 'broken', nistLevel: 0, classicalBits: 80, reason: `RSA-${bits} is below the NIST 2048-bit minimum.` };
    }
    return { risk: 'quantum-vulnerable', pqcStatus: 'migrate', nistLevel: 0, classicalBits: 128, reason: `Classical public-key primitive (${alg}) is vulnerable to Shor's algorithm.` };
  }
  if (['hash', 'mac', 'kdf', 'ae', 'block-cipher', 'stream-cipher'].includes(prim)) {
    if (!bits) {
      if (low.includes('512') || low.includes('blake2b')) bits = 512;
      else if (low.includes('384')) bits = 384;
      else if (low.includes('224')) bits = 224;
      else if (low.includes('256') || low.includes('blake2s')) bits = 256;
      else {
        const m = BITS_RE.exec(alg);
        bits = m ? Number.parseInt(m[1], 10) : 256;
      }
    }
    return { risk: 'quantum-safe', pqcStatus: 'ready', nistLevel: bits >= 256 ? 5 : 1, classicalBits: bits, reason: `Modern symmetric/hash/KDF primitive (${alg}) retains security against Grover's algorithm.` };
  }
  return { risk: 'quantum-safe', pqcStatus: 'ready', nistLevel: 1, classicalBits: bits || 128, reason: `Observed cryptographic primitive (${alg}).` };
}

function oidFor(alg) {
  const up = String(alg || '').toUpperCase();
  if (OIDS[up]) return OIDS[up];
  if (up.startsWith('RSA')) return OIDS.RSA;
  if (up.startsWith('ECDSA')) return OIDS.ECDSA;
  if (up.startsWith('PBKDF2')) return OIDS.PBKDF2;
  return null;
}

function cryptoFunctions(prim) {
  const table = {
    hash: ['digest'],
    mac: ['tag', 'verify'],
    kdf: ['keyderive'],
    ae: ['encrypt', 'decrypt', 'tag'],
    'block-cipher': ['encrypt', 'decrypt'],
    'stream-cipher': ['encrypt', 'decrypt'],
    signature: ['sign', 'verify'],
    pke: ['encrypt', 'decrypt', 'keygen'],
    'key-agree': ['keyderive'],
  };
  return table[prim] || ['other'];
}

function toCycloneDx(assets = null, service = null) {
  const items = assets === null ? snapshot() : [...assets];
  const svc = service || getService() || 'node-app';
  const envTag = getEnvironment();
  const relTag = getRelease();
  const components = [];

  for (const asset of items) {
    const assetType = asset.asset_type || 'algorithm';
    const alg = asset.algorithm || asset.name || 'UNKNOWN';
    const prim = asset.primitive || 'other';
    const c = classifyLocal(asset);

    const seed = [
      svc,
      assetType,
      alg,
      prim,
      asset.mode || '',
      asset.key_bits || '',
      asset.protocol_version || '',
      asset.cipher_suite || '',
      asset.file || '',
      asset.line || '',
      asset.function || '',
    ].join('|');
    const bomRef = `crypto-${rawCreateHash('sha256').update(seed, 'utf8').digest('hex').slice(0, 16)}`;

    let displayName;
    let cryptoProperties;
    if (assetType === 'protocol' || prim === 'tls') {
      displayName = asset.protocol_version ? `TLSv${asset.protocol_version}` : asset.name || alg;
      const protocolProperties = { type: 'tls' };
      if (asset.protocol_version) protocolProperties.version = asset.protocol_version;
      if (asset.cipher_suite) protocolProperties.cipherSuites = [{ name: asset.cipher_suite }];
      cryptoProperties = { assetType: 'protocol', protocolProperties };
    } else {
      displayName = asset.name || alg;
      const cdxPrim = ['hash', 'block-cipher', 'stream-cipher', 'ae', 'mac', 'kdf', 'pke', 'signature', 'key-agree', 'other'].includes(prim)
        ? prim
        : 'other';
      const algorithmProperties = {
        primitive: cdxPrim,
        cryptoFunctions: cryptoFunctions(cdxPrim),
        nistQuantumSecurityLevel: c.nistLevel,
      };
      if (asset.key_bits) algorithmProperties.parameterSetIdentifier = String(asset.key_bits);
      if (asset.mode) algorithmProperties.mode = asset.mode;
      if (c.classicalBits) algorithmProperties.classicalSecurityLevel = c.classicalBits;
      cryptoProperties = { assetType: 'algorithm', algorithmProperties };
      const oid = oidFor(alg);
      if (oid) cryptoProperties.oid = oid;
    }

    const properties = [
      { name: 'kova:risk', value: c.risk },
      { name: 'kova:pqc_status', value: c.pqcStatus },
      { name: 'kova:service', value: svc },
      { name: 'kova:language', value: identity.LANGUAGE },
    ];
    if (envTag) properties.push({ name: 'kova:environment', value: envTag });
    if (relTag) properties.push({ name: 'kova:release', value: relTag });
    if (asset.library) properties.push({ name: 'kova:library', value: String(asset.library) });
    if (asset.api) properties.push({ name: 'kova:api', value: String(asset.api) });
    if (asset.target) properties.push({ name: 'kova:target', value: String(asset.target) });
    properties.push({ name: 'kova:reason', value: c.reason });
    if (asset.uses) properties.push({ name: 'kova:uses', value: String(asset.uses) });

    const comp = {
      type: 'cryptographic-asset',
      'bom-ref': bomRef,
      name: displayName,
      cryptoProperties,
      properties,
    };
    if (asset.file) {
      const occ = { location: asset.file };
      if (asset.line) occ.line = asset.line;
      if (asset.function) occ.symbol = asset.function;
      comp.evidence = { occurrences: [occ] };
    }
    components.push(comp);
  }

  const serial = rawRandomUUID ? `urn:uuid:${rawRandomUUID()}` : `urn:uuid:${Date.now().toString(16)}`;
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: serial,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
      tools: {
        components: [
          {
            type: 'application',
            name: 'kova',
            version: identity.AGENT_VERSION,
            description: 'Zero-code Runtime IAST + RASP + CBOM agent',
          },
        ],
      },
      component: {
        type: 'application',
        name: svc,
      },
    },
    components,
  };
}

function writeCbom(filePath, assets = null, service = null) {
  const doc = toCycloneDx(assets, service);
  const dest = path.resolve(filePath);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = `${dest}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
  fs.renameSync(tmp, dest);
  return doc;
}

// ── Runtime hooks for node:crypto and node:tls ──

function recordKeyPair(type, options, api) {
  const t = String(type || '').toLowerCase();
  const opts = options && typeof options === 'object' ? options : {};
  if (t === 'rsa' || t === 'rsa-pss') {
    const bits = Number.isInteger(opts.modulusLength) ? opts.modulusLength : null;
    record({
      algorithm: bits ? `RSA-${bits}` : 'RSA',
      primitive: 'pke',
      keyBits: bits,
      library: 'node:crypto',
      api,
    });
  } else if (t === 'ec') {
    const curve = String(opts.namedCurve || 'P-256');
    let bits = null;
    if (/256/.test(curve)) bits = 256;
    else if (/384/.test(curve)) bits = 384;
    else if (/521/.test(curve)) bits = 521;
    record({
      algorithm: `ECDSA-${curve}`,
      primitive: 'signature',
      keyBits: bits,
      library: 'node:crypto',
      api,
    });
  } else if (t === 'ed25519' || t === 'ed448') {
    record({
      algorithm: t === 'ed25519' ? 'Ed25519' : 'Ed448',
      primitive: 'signature',
      keyBits: t === 'ed25519' ? 256 : 448,
      library: 'node:crypto',
      api,
    });
  } else if (t === 'x25519' || t === 'x448') {
    record({
      algorithm: t === 'x25519' ? 'X25519' : 'X448',
      primitive: 'key-agree',
      keyBits: t === 'x25519' ? 256 : 448,
      library: 'node:crypto',
      api,
    });
  } else if (t) {
    record({
      algorithm: String(type).toUpperCase(),
      primitive: 'pke',
      library: 'node:crypto',
      api,
    });
  }
}

function patchCrypto() {
  const origHash = crypto.createHash;
  if (typeof origHash === 'function' && !origHash._kovaCbomWrapped) {
    crypto.createHash = function kovaCbomCreateHash(algorithm) {
      const alg = cleanHashName(algorithm);
      record({ algorithm: alg, primitive: 'hash', library: 'node:crypto', api: 'crypto.createHash' });
      return withSuppressed(() => origHash.apply(this, arguments));
    };
    crypto.createHash._kovaCbomWrapped = true;
    if (origHash._kovaWrapped) crypto.createHash._kovaWrapped = true;
  }

  const origHmac = crypto.createHmac;
  if (typeof origHmac === 'function' && !origHmac._kovaCbomWrapped) {
    crypto.createHmac = function kovaCbomCreateHmac(algorithm) {
      const h = cleanHashName(algorithm).replace(/-/g, '');
      record({ algorithm: `HMAC-${h}`, primitive: 'mac', library: 'node:crypto', api: 'crypto.createHmac' });
      return withSuppressed(() => origHmac.apply(this, arguments));
    };
    crypto.createHmac._kovaCbomWrapped = true;
  }

  for (const method of ['createCipheriv', 'createDecipheriv']) {
    const orig = crypto[method];
    if (typeof orig === 'function' && !orig._kovaCbomWrapped) {
      crypto[method] = function kovaCbomCipher(algorithm, key) {
        const spec = parseCipherSpec(algorithm, key);
        record({
          algorithm: spec.algorithm,
          primitive: spec.primitive,
          mode: spec.mode,
          keyBits: spec.keyBits,
          library: 'node:crypto',
          api: `crypto.${method}`,
        });
        return withSuppressed(() => orig.apply(this, arguments));
      };
      crypto[method]._kovaCbomWrapped = true;
    }
  }

  for (const method of ['createSign', 'createVerify']) {
    const orig = crypto[method];
    if (typeof orig === 'function' && !orig._kovaCbomWrapped) {
      crypto[method] = function kovaCbomSign(algorithm) {
        const alg = String(algorithm || '').trim();
        if (alg) {
          record({ algorithm: alg, primitive: 'signature', library: 'node:crypto', api: `crypto.${method}` });
        }
        return withSuppressed(() => orig.apply(this, arguments));
      };
      crypto[method]._kovaCbomWrapped = true;
    }
  }

  for (const method of ['pbkdf2', 'pbkdf2Sync']) {
    const orig = crypto[method];
    if (typeof orig === 'function' && !orig._kovaCbomWrapped) {
      crypto[method] = function kovaCbomPbkdf2(password, salt, iterations, keylen, digest) {
        const h = cleanHashName(digest || 'sha256').replace(/-/g, '');
        const bits = Number.isInteger(keylen) && keylen > 0 ? keylen * 8 : null;
        record({
          algorithm: `PBKDF2-HMAC-${h}`,
          primitive: 'kdf',
          keyBits: bits,
          library: 'node:crypto',
          api: `crypto.${method}`,
        });
        return withSuppressed(() => orig.apply(this, arguments));
      };
      crypto[method]._kovaCbomWrapped = true;
    }
  }

  for (const method of ['scrypt', 'scryptSync']) {
    const orig = crypto[method];
    if (typeof orig === 'function' && !orig._kovaCbomWrapped) {
      crypto[method] = function kovaCbomScrypt(password, salt, keylen) {
        const bits = Number.isInteger(keylen) && keylen > 0 ? keylen * 8 : null;
        record({
          algorithm: 'scrypt',
          primitive: 'kdf',
          keyBits: bits,
          library: 'node:crypto',
          api: `crypto.${method}`,
        });
        return withSuppressed(() => orig.apply(this, arguments));
      };
      crypto[method]._kovaCbomWrapped = true;
    }
  }

  for (const method of ['generateKeyPair', 'generateKeyPairSync']) {
    const orig = crypto[method];
    if (typeof orig === 'function' && !orig._kovaCbomWrapped) {
      crypto[method] = function kovaCbomGenKeyPair(type, options) {
        recordKeyPair(type, options, `crypto.${method}`);
        return withSuppressed(() => orig.apply(this, arguments));
      };
      crypto[method]._kovaCbomWrapped = true;
    }
  }
}

function patchTls() {
  const origConnect = tls.connect;
  if (typeof origConnect !== 'function' || origConnect._kovaCbomWrapped) return;

  tls.connect = function kovaCbomTlsConnect() {
    const isAgentInternal = busy() || suppressDepth > 0;
    const callLoc = isAgentInternal ? null : callerLocation(false);
    const socket = origConnect.apply(this, arguments);
    if (!isAgentInternal && callLoc !== null && socket && typeof socket.once === 'function') {
      socket.once('secureConnect', () => {
        try {
          const protoRaw = typeof socket.getProtocol === 'function' ? socket.getProtocol() : '';
          const cipherInfo = typeof socket.getCipher === 'function' ? socket.getCipher() : null;
          const suite = cipherInfo ? cipherInfo.standardName || cipherInfo.name || null : null;
          const ver = normalizeTlsVersion(protoRaw);
          const display = ver && /^\d/.test(ver) ? `TLSv${ver}` : protoRaw || 'TLS';
          const host = socket.servername || socket.remoteAddress || '';
          const port = socket.remotePort || '';
          const target = host && port ? `${host}:${port}` : host || null;
          record({
            assetType: 'protocol',
            name: display,
            algorithm: display,
            primitive: 'tls',
            protocolVersion: ver,
            cipherSuite: suite,
            target,
            library: 'node:tls',
            api: 'tls.connect',
            location: callLoc,
            allowWhileBusy: true,
          });
        } catch (_) {
          // Fail open
        }
      });
    }
    return socket;
  };
  tls.connect._kovaCbomWrapped = true;
}

function install() {
  if (installed) return;
  installed = true;
  patchCrypto();
  patchTls();
}

module.exports = {
  install,
  configure,
  record,
  recordJwt,
  take,
  snapshot,
  report,
  reset,
  toCycloneDx,
  writeCbom,
};
