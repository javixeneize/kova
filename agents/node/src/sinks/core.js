'use strict';

const path = require('node:path');
const agent = require('../agent');
const frames = require('../frames');
const sql = require('../detection/sql');
const shell = require('../detection/shell');
const pathRule = require('../detection/path');
const urlRule = require('../detection/url');
const jscode = require('../detection/jscode');
const templateRule = require('../detection/template');
const regexRule = require('../detection/regex');
const nosql = require('../detection/nosql');
const ldapRule = require('../detection/ldap');
const xmldoc = require('../detection/xmldoc');
const deserRule = require('../detection/deserialize');
const protoRule = require('../detection/prototype');

const LDAP_FILTER_ESCAPED = 'ldap filter escaped values';
const LDAP_DN_ESCAPED = 'ldap dn escaped values';

const SHELL_NAMES = new Set([
  'sh',
  'bash',
  'dash',
  'zsh',
  'ash',
  'ksh',
  'csh',
  'tcsh',
  'cmd',
  'cmd.exe',
  'powershell',
  'pwsh',
]);
const SHELL_FLAGS = new Set(['-c', '/c', '-command']);
const WEAK_HASHES = { md5: 'MD5', sha1: 'SHA-1' };

const SQL_TABLE = {
  [sql.STRUCTURE]: {
    rule: 'sql-injection',
    cwe: 89,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input changed the structure of an SQL query',
  },
  [sql.LITERAL]: {
    rule: 'sql-injection',
    cwe: 89,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input was concatenated into an SQL query',
  },
  [sql.NUMBER]: {
    rule: 'sql-injection',
    cwe: 89,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input was concatenated into an SQL query as a number',
  },
  [sql.IDENTIFIER]: {
    rule: 'sql-injection',
    cwe: 89,
    kind: 'vulnerable',
    confidence: 'low',
    message: 'Request input was used as an SQL name or keyword',
  },
};

const SHELL_TABLE = {
  [shell.STRUCTURE]: {
    rule: 'command-injection',
    cwe: 78,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input changed the structure of a shell command',
  },
  [shell.EXECUTABLE]: {
    rule: 'command-injection',
    cwe: 78,
    kind: 'vulnerable',
    confidence: 'high',
    message: 'Request input chose the program to run',
  },
  [shell.WORD]: {
    rule: 'command-injection',
    cwe: 78,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input was concatenated into a shell command',
  },
  [shell.ARGUMENT]: {
    rule: 'argument-injection',
    cwe: 88,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input with spaces was concatenated into a shell command, so it can add arguments',
  },
  [shell.OPTION]: {
    rule: 'argument-injection',
    cwe: 88,
    kind: 'exploit',
    confidence: 'medium',
    message: "Request input starting with '-' reached a command as an option",
  },
};

const PATH_TABLE = {
  [pathRule.TRAVERSAL]: {
    rule: 'path-traversal',
    cwe: 22,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input climbed out of its folder in a file path',
  },
  [pathRule.ABSOLUTE]: {
    rule: 'path-traversal',
    cwe: 22,
    kind: 'vulnerable',
    confidence: 'high',
    message: 'Request input chose the whole file path',
  },
  [pathRule.COMPONENT]: {
    rule: 'path-traversal',
    cwe: 22,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input chose a file or folder name',
  },
};

const FETCH_TABLE = {
  [urlRule.INTERNAL]: {
    rule: 'ssrf',
    cwe: 918,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input pointed a server-side request at an internal address or an unsafe scheme',
  },
  [urlRule.DESTINATION]: {
    rule: 'ssrf',
    cwe: 918,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input chose the host of a server-side request',
  },
};

const CODE_TABLE = {
  [jscode.STRUCTURE]: {
    rule: 'code-injection',
    cwe: 94,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input added JavaScript code to eval, Function, or vm',
  },
  [jscode.LITERAL]: {
    rule: 'code-injection',
    cwe: 94,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input was concatenated into code for eval, Function, or vm',
  },
};

const TEMPLATE_TABLE = {
  [templateRule.SYNTAX]: {
    rule: 'ssti',
    cwe: 1336,
    kind: 'exploit',
    confidence: 'high',
    message: "Request input added syntax to a template's source",
  },
  [templateRule.TEXT]: {
    rule: 'ssti',
    cwe: 1336,
    kind: 'vulnerable',
    confidence: 'medium',
    message: "Request input was concatenated into a template's source",
  },
};

const REGEX_TABLE = {
  [regexRule.NESTED]: {
    rule: 'regex-injection',
    cwe: 1333,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input with nested quantifiers was used as a regular expression',
  },
  [regexRule.PATTERN]: {
    rule: 'regex-injection',
    cwe: 1333,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input was used as a regular expression',
  },
};

const NOSQL_TABLE = {
  operator: {
    rule: 'nosql-injection',
    cwe: 943,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input added query operators to a MongoDB query',
  },
  key: {
    rule: 'nosql-injection',
    cwe: 943,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input chose an operator of a MongoDB query',
  },
};

const NOSQL_JS_TABLE = {
  [sql.STRUCTURE]: {
    rule: 'nosql-injection',
    cwe: 943,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input changed the JavaScript a MongoDB query runs',
  },
  [sql.LITERAL]: {
    rule: 'nosql-injection',
    cwe: 943,
    kind: 'vulnerable',
    confidence: 'high',
    message: 'Request input was put into the JavaScript a MongoDB query runs',
  },
  [sql.NUMBER]: {
    rule: 'nosql-injection',
    cwe: 943,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input was put into the JavaScript a MongoDB query runs',
  },
  [sql.IDENTIFIER]: {
    rule: 'nosql-injection',
    cwe: 943,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input chose a name in the JavaScript a MongoDB query runs',
  },
};

const LDAP_FILTER_TABLE = {
  [ldapRule.STRUCTURE]: {
    rule: 'ldap-injection',
    cwe: 90,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input changed the structure of an LDAP filter',
  },
  [ldapRule.WILDCARD]: {
    rule: 'ldap-injection',
    cwe: 90,
    kind: 'exploit',
    confidence: 'medium',
    message: 'Request input added a wildcard to an LDAP filter',
  },
  [ldapRule.VALUE]: {
    rule: 'ldap-injection',
    cwe: 90,
    kind: 'vulnerable',
    confidence: 'high',
    message: 'Request input was put into an LDAP filter without escaping',
  },
  [ldapRule.ATTRIBUTE]: {
    rule: 'ldap-injection',
    cwe: 90,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input chose an attribute of an LDAP filter',
  },
};

const LDAP_DN_TABLE = {
  [ldapRule.STRUCTURE]: {
    rule: 'ldap-injection',
    cwe: 90,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request input changed the structure of an LDAP DN',
  },
  [ldapRule.VALUE]: {
    rule: 'ldap-injection',
    cwe: 90,
    kind: 'vulnerable',
    confidence: 'high',
    message: 'Request input was put into an LDAP DN without escaping',
  },
  [ldapRule.ATTRIBUTE]: {
    rule: 'ldap-injection',
    cwe: 90,
    kind: 'vulnerable',
    confidence: 'medium',
    message: 'Request input chose an attribute of an LDAP DN',
  },
};

const XXE_TABLE = {
  external: {
    rule: 'xxe',
    cwe: 611,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request XML declared external entities, and the parser resolves them',
  },
  parser: {
    rule: 'xxe',
    cwe: 611,
    kind: 'vulnerable',
    confidence: 'high',
    message: 'Request XML was parsed with external entities turned on',
  },
};

const DESER_TABLE = {
  [deserRule.GADGET]: {
    rule: 'insecure-deserialization',
    cwe: 502,
    kind: 'exploit',
    confidence: 'high',
    message: 'Request data contained executable deserialization tags or functions',
  },
  [deserRule.DATA]: {
    rule: 'insecure-deserialization',
    cwe: 502,
    kind: 'vulnerable',
    confidence: 'high',
    message: 'Request data was passed to an unsafe deserializer',
  },
};

const PROTO_RULE = {
  rule: 'prototype-pollution',
  cwe: 1321,
  kind: 'exploit',
  confidence: 'high',
  message: 'Request input attempted to pollute Object.prototype via __proto__ or constructor.prototype',
};

function findWorst(candidates, classifyFn, rankFn) {
  let worst = null;
  for (const source of candidates) {
    const verdict = classifyFn(source.value);
    if (verdict && (!worst || rankFn(verdict) > rankFn(worst[0]))) {
      worst = [verdict, source];
    }
  }
  return worst;
}

function analyzeGeneric(ctx, text, sink, table, classifyFn, rankFn, hasMetaFn = null, requireApp = false) {
  if (!text || typeof text !== 'string') return null;
  const minimum = agent.config().minLength;
  const candidates = ctx.sources.filter(
    (s) => s.value && text.includes(s.value) && (s.value.length >= minimum || (hasMetaFn && hasMetaFn(s.value)))
  );
  if (candidates.length === 0) return null;
  const worst = findWorst(candidates, (val) => classifyFn(text, val), rankFn);
  if (!worst) return null;
  const ruleSpec = table[worst[0]];
  if (requireApp && ruleSpec.kind !== 'exploit' && !frames.callerIsApp()) {
    return null;
  }
  return agent.emit(ctx, ruleSpec, sink, text, worst[1]);
}

function analyzeSql(ctx, statement, sink, dialect = sql.SQLITE) {
  let tokens = null;
  const minimum = agent.config().minLength;
  const classify = (text, value) => {
    if (!tokens) tokens = sql.tokenize(text, dialect);
    if (value.length < minimum && !sql.isBroken(text, tokens)) return null;
    return sql.classify(text, value, tokens, dialect);
  };
  return analyzeGeneric(ctx, statement, sink, SQL_TABLE, classify, sql.rank, (v) => sql.hasMeta(v, dialect));
}

function analyzeShell(ctx, command, sink) {
  const minimum = agent.config().minLength;
  const classify = (text, value) => {
    if (value.length < minimum && !shell.isBroken(text)) return null;
    return shell.classifyShell(text, value);
  };
  return analyzeGeneric(ctx, command, sink, SHELL_TABLE, classify, shell.rank, shell.hasMeta);
}

function analyzeArgv(ctx, argv, sink) {
  if (!Array.isArray(argv) || argv.length === 0) return null;
  const list = argv.map((a) => String(a || ''));
  const minimum = agent.config().minLength;
  const candidates = ctx.sources.filter(
    (s) => s.value && (s.value.length >= minimum || s.value.startsWith('-')) && list.some((a) => a.includes(s.value))
  );
  if (candidates.length === 0) return null;
  const worst = findWorst(candidates, (val) => shell.classifyArgv(list, val), shell.rank);
  if (!worst) return null;
  return agent.emit(ctx, SHELL_TABLE[worst[0]], sink, list.join(' '), worst[1]);
}

function checkArgvOrSubshell(ctx, argv, sink) {
  if (!Array.isArray(argv) || argv.length === 0 || !argv[0]) return null;
  const base = path.basename(String(argv[0])).toLowerCase();
  if (SHELL_NAMES.has(base) && argv.length >= 3) {
    for (let i = 1; i < argv.length - 1; i += 1) {
      const flag = String(argv[i] || '').toLowerCase();
      if (SHELL_FLAGS.has(flag) && argv[i + 1]) {
        const finding = analyzeShell(ctx, String(argv[i + 1]), `${sink}(${base} ${argv[i]})`);
        if (finding) return finding;
        break;
      }
    }
  }
  return analyzeArgv(ctx, argv, sink);
}

function analyzePath(ctx, filePath, sink) {
  if (!filePath || typeof filePath !== 'string') return null;
  const minimum = agent.config().minLength;
  const candidates = ctx.sources.filter(
    (s) =>
      s.value &&
      ((filePath.includes(s.value) && (s.value.length >= minimum || pathRule.hasMeta(s.value))) ||
        pathRule.hasDotdot(s.value))
  );
  if (candidates.length === 0) return null;
  const worst = findWorst(candidates, (val) => pathRule.classify(filePath, val), pathRule.rank);
  if (!worst) return null;
  const ruleSpec = PATH_TABLE[worst[0]];
  if (ruleSpec.kind !== 'exploit' && !frames.callerIsApp()) {
    return null;
  }
  return agent.emit(ctx, ruleSpec, sink, filePath, worst[1]);
}

function analyzeFetch(ctx, target, sink) {
  return analyzeGeneric(ctx, target, sink, FETCH_TABLE, urlRule.classifyFetch, urlRule.rank, urlRule.hasMeta);
}

function sourceForFetch(ctx, target) {
  for (const s of ctx.sources) {
    if (s.value && target.includes(s.value) && urlRule.classifyFetch(target, s.value)) {
      return s;
    }
  }
  return null;
}

function checkRedirectTarget(ctx, target, sink) {
  const fetchSrc = ctx.notes._activeFetchSource;
  if (!fetchSrc || !target) return null;
  const parts = urlRule.safeUrlsplit(target);
  if (!parts) return null;
  if (!urlRule.WEB_SCHEMES.has(parts.scheme) || urlRule.isInternal(parts.hostname || '')) {
    return agent.emit(ctx, FETCH_TABLE[urlRule.INTERNAL], sink, target, fetchSrc);
  }
  return null;
}

function analyzeCode(ctx, code, sink) {
  return analyzeGeneric(ctx, code, sink, CODE_TABLE, jscode.classify, jscode.rank, jscode.hasMeta, true);
}

function analyzeTemplate(ctx, source, sink) {
  return analyzeGeneric(ctx, source, sink, TEMPLATE_TABLE, templateRule.classify, templateRule.rank, templateRule.hasMeta);
}

function analyzeRegex(ctx, pattern, sink) {
  return analyzeGeneric(ctx, pattern, sink, REGEX_TABLE, regexRule.classify, regexRule.rank, null, true);
}

function analyzeMongo(ctx, documents, sink) {
  if (!Array.isArray(documents)) return null;
  const injected = new Map();
  const injectedKeys = new Map();
  for (const s of ctx.sources) {
    const doc = nosql.parseOperators(s.value);
    if (doc) {
      const canon = nosql.canonical(doc);
      if (!injected.has(canon)) injected.set(canon, s);
      for (const opKey of nosql.operatorKeys(doc)) {
        if (!injectedKeys.has(opKey)) injectedKeys.set(opKey, s);
      }
    }
  }
  const chosen = new Map();
  for (const s of ctx.sources) {
    if (s.value && s.value.startsWith('$') && !chosen.has(s.value)) {
      chosen.set(s.value, s);
    }
  }

  for (const document of documents) {
    if (!document || typeof document !== 'object') continue;
    const shown = nosql.canonical(document);
    if (injected.size > 0) {
      for (const [, node] of nosql.nodes(document)) {
        const src = injected.get(nosql.canonical(node));
        if (src) return agent.emit(ctx, NOSQL_TABLE.operator, sink, shown, src);
      }
    }
    for (const key of nosql.operatorKeys(document)) {
      if (chosen.has(key)) return agent.emit(ctx, NOSQL_TABLE.key, sink, shown, chosen.get(key));
      if (injectedKeys.has(key)) return agent.emit(ctx, NOSQL_TABLE.operator, sink, shown, injectedKeys.get(key));
    }
    for (const code of nosql.javascript(document)) {
      const tokens = sql.tokenize(code, sql.JAVASCRIPT);
      const minimum = agent.config().minLength;
      const classify = (text, val) => {
        if (val.length < minimum && !sql.isBroken(text, tokens)) return null;
        return sql.classify(text, val, tokens, sql.JAVASCRIPT);
      };
      const finding = analyzeGeneric(ctx, code, sink, NOSQL_JS_TABLE, classify, sql.rank, (v) =>
        sql.hasMeta(v, sql.JAVASCRIPT)
      );
      if (finding) return finding;
    }
  }
  return null;
}

function analyzeLdapFilter(ctx, searchFilter, sink) {
  const tokens = ldapRule.tokenizeFilter(searchFilter);
  const minimum = agent.config().minLength;
  const escaped = ctx.notes[LDAP_FILTER_ESCAPED] || new Set();
  const classify = (text, val) => {
    if (escaped.has(val)) return null;
    if (val.length < minimum && !val.includes('*') && !ldapRule.isBrokenFilter(text)) return null;
    return ldapRule.classifyFilter(text, val, tokens);
  };
  return analyzeGeneric(ctx, searchFilter, sink, LDAP_FILTER_TABLE, classify, ldapRule.rank, ldapRule.hasMeta);
}

function analyzeLdapDn(ctx, dn, sink) {
  const tokens = ldapRule.tokenizeDn(dn);
  const minimum = agent.config().minLength;
  const escaped = ctx.notes[LDAP_DN_ESCAPED] || new Set();
  const classify = (text, val) => {
    if (escaped.has(val) || val.length < minimum) return null;
    return ldapRule.classifyDn(text, val, tokens);
  };
  return analyzeGeneric(ctx, dn, sink, LDAP_DN_TABLE, classify, ldapRule.rank, ldapRule.hasMeta);
}

function analyzeXml(ctx, document, sink) {
  if (!document || typeof document !== 'string' || !document.includes('<')) return null;
  const head = xmldoc.stripProlog(document);
  if (!head.startsWith('<')) return null;
  const docExternal = xmldoc.externalEntities(document);
  for (const s of ctx.sources) {
    const mine = xmldoc.stripProlog(s.value);
    if (mine.length < 5 || !mine.startsWith('<') || !mine.includes('>')) continue;
    const matched =
      head === mine ||
      (mine.length >= 12 &&
        (head.startsWith(mine.slice(0, 128)) ||
          mine.startsWith(head.slice(0, 128)) ||
          document.includes(mine.slice(0, 128))));
    if (matched) {
      const ruleSpec = docExternal && xmldoc.externalEntities(s.value) ? XXE_TABLE.external : XXE_TABLE.parser;
      return agent.emit(ctx, ruleSpec, sink, document, s);
    }
  }
  return null;
}

function analyzeDeserialize(ctx, text, format, sink) {
  if (!text || typeof text !== 'string') return null;
  const classifyFn = format === 'node-serialize' ? deserRule.classifyNodeSerialize : deserRule.classifyYaml;
  const minimum = agent.config().minLength;
  const candidates = ctx.sources.filter((s) => s.value && s.value.length >= minimum && text.includes(s.value));
  if (candidates.length === 0) return null;
  const worst = findWorst(candidates, (val) => classifyFn(text, val), deserRule.rank);
  if (!worst) return null;
  return agent.emit(ctx, DESER_TABLE[worst[0]], sink, text.slice(0, 300), worst[1]);
}

function analyzeHash(ctx, data, algorithm, sink) {
  const norm = String(algorithm || '')
    .toLowerCase()
    .replace(/[-_]/g, '');
  const label = WEAK_HASHES[norm];
  if (!label) return null;
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data || ''), 'utf8');
  const minimum = Math.max(agent.config().minLength, 4);
  for (const s of ctx.sources) {
    if (s.value && s.value.length >= minimum && buf.includes(Buffer.from(s.value, 'utf8'))) {
      if (!frames.callerIsApp()) return null;
      const ruleSpec = {
        rule: 'weak-hash',
        cwe: 328,
        kind: 'vulnerable',
        confidence: 'medium',
        message: `Request input was hashed with ${label}`,
      };
      return agent.emit(ctx, ruleSpec, sink, `${sink}(<${buf.length} bytes>)`, s, { redact: true });
    }
  }
  return null;
}

function analyzePrototypePollution(ctx, payloadOrPath, sink) {
  const dangerPath = protoRule.findDangerousPath(payloadOrPath);
  if (!dangerPath) return null;
  const matchedSource = ctx.sources.find(
    (s) =>
      s.value === '__proto__' ||
      s.value === 'constructor' ||
      s.value === 'prototype' ||
      (s.name && (s.name.includes('__proto__') || s.name.includes('prototype'))) ||
      (s.value && (s.value.includes('__proto__') || s.value.includes('prototype')))
  );
  if (!matchedSource) return null;
  const shown =
    typeof payloadOrPath === 'string'
      ? payloadOrPath
      : `${dangerPath} in ${nosql.canonical(payloadOrPath).slice(0, 240)}`;
  return agent.emit(ctx, PROTO_RULE, sink, shown, matchedSource);
}

module.exports = {
  LDAP_FILTER_ESCAPED,
  LDAP_DN_ESCAPED,
  WEAK_HASHES,
  analyzeSql,
  analyzeShell,
  analyzeArgv,
  checkArgvOrSubshell,
  analyzePath,
  analyzeFetch,
  sourceForFetch,
  checkRedirectTarget,
  analyzeCode,
  analyzeTemplate,
  analyzeRegex,
  analyzeMongo,
  analyzeLdapFilter,
  analyzeLdapDn,
  analyzeXml,
  analyzeDeserialize,
  analyzeHash,
  analyzePrototypePollution,
};
