'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const identity = require('./identity');
const { findingKey } = require('./reporter');
const { RULES, SEVERITY_ORDER } = require('./rules');

const LEVEL = { critical: 'error', high: 'error', medium: 'warning', low: 'note' };
const SCORE = { critical: '9.5', high: '8.0', medium: '5.5', low: '3.0' };

function safeInt(value, fallback = 0) {
  const n = Number.parseInt(value, 10);
  return Number.isNaN(n) ? fallback : n;
}

function escapeSarifText(value) {
  const text = value === undefined || value === null ? '' : String(value);
  return text.replace(/([\\\[\]{}])/g, '\\$1');
}

function encodeUriPath(p) {
  return p
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

function toArtifactUri(filePath, baseDir) {
  if (!filePath || filePath === '?' || (filePath.startsWith('<') && filePath.endsWith('>'))) {
    return 'unknown';
  }
  try {
    const resolvedBase = fs.realpathSync(baseDir);
    let resolvedFile = filePath;
    try {
      resolvedFile = fs.realpathSync(filePath);
    } catch (_) {
      resolvedFile = path.resolve(filePath);
    }
    const rel = path.relative(resolvedBase, resolvedFile);
    if (rel && rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel)) {
      return encodeUriPath(rel.replace(/\\/g, '/'));
    }
  } catch (_) {
    // Fallback below
  }
  if (path.isAbsolute(filePath)) {
    return pathToFileURL(filePath).href;
  }
  return encodeUriPath(filePath.replace(/\\/g, '/'));
}

function fingerprint(finding, uri) {
  const location = finding.location || {};
  const source = finding.source || {};
  const parts = [
    finding.rule || null,
    finding.kind || null,
    uri,
    location.function || null,
    finding.sink || null,
    source.origin || null,
    source.name || null,
  ];
  return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 32);
}

function load(jsonlPath) {
  let content;
  try {
    content = fs.readFileSync(jsonlPath, 'utf8');
  } catch (err) {
    if (err && err.code === 'ENOENT') return [];
    throw err;
  }
  const findings = [];
  const seen = new Set();
  for (const line of content.split(/\r?\n/)) {
    if (!line.trim()) continue;
    let parsed;
    try {
      parsed = JSON.parse(line);
    } catch (_) {
      continue;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) continue;
    const k = findingKey(parsed);
    if (!seen.has(k)) {
      seen.add(k);
      findings.push(parsed);
    }
  }

  const rank = Object.fromEntries(SEVERITY_ORDER.map((s, i) => [s, i]));
  findings.sort((a, b) => {
    const ra = rank[a.severity] !== undefined ? rank[a.severity] : SEVERITY_ORDER.length;
    const rb = rank[b.severity] !== undefined ? rank[b.severity] : SEVERITY_ORDER.length;
    if (ra !== rb) return ra - rb;
    const fa = String((a.location && a.location.file) || '');
    const fb = String((b.location && b.location.file) || '');
    if (fa !== fb) return fa.localeCompare(fb);
    return safeInt(a.location && a.location.line, 0) - safeInt(b.location && b.location.line, 0);
  });
  return findings;
}

function pascalCase(ruleId) {
  return (
    String(ruleId || 'finding')
      .split('-')
      .filter(Boolean)
      .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
      .join('') || 'Finding'
  );
}

function toSarif(findings, baseDir = process.cwd()) {
  const list = Array.isArray(findings) ? findings.filter((f) => f && typeof f === 'object') : [];
  const rulesMap = new Map();

  for (const [ruleId, rule] of Object.entries(RULES)) {
    rulesMap.set(ruleId, {
      id: ruleId,
      name: pascalCase(ruleId),
      shortDescription: { text: rule.title },
      fullDescription: { text: `${rule.summary} Found at runtime by Kova (CWE-${rule.cwe}).` },
      helpUri: `https://cwe.mitre.org/data/definitions/${rule.cwe}.html`,
      defaultConfiguration: { level: LEVEL[rule.severity] },
      properties: {
        tags: ['security', `external/cwe/cwe-${rule.cwe}`],
        'security-severity': SCORE[rule.severity],
      },
    });
  }

  for (const f of list) {
    const ruleId = String(f.rule || 'finding');
    if (!rulesMap.has(ruleId)) {
      const sev = LEVEL[f.severity] ? f.severity : 'medium';
      rulesMap.set(ruleId, {
        id: ruleId,
        name: pascalCase(ruleId),
        shortDescription: { text: ruleId.replace(/-/g, ' ') },
        defaultConfiguration: { level: LEVEL[sev] },
        properties: { tags: ['security'], 'security-severity': SCORE[sev] },
      });
    }
  }

  const results = list.map((f) => {
    const location = f.location || {};
    const source = f.source || {};
    const ruleId = String(f.rule || 'finding');
    const uri = toArtifactUri(location.file || '', baseDir);
    let text = `${escapeSarifText(f.message || ruleId)}: ${escapeSarifText(source.origin)} value '${escapeSarifText(source.name)}' reached ${escapeSarifText(f.sink)}`;
    if (f.blocked) {
      text += ' (blocked)';
    }
    const properties = {};
    for (const k of [
      'kind',
      'severity',
      'confidence',
      'cwe',
      'sink',
      'sink_value',
      'source',
      'request',
      'blocked',
      'service',
      'stack',
    ]) {
      properties[k] = f[k] !== undefined ? f[k] : null;
    }
    return {
      ruleId,
      level: LEVEL[f.severity] || 'warning',
      message: { text },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine: Math.max(1, safeInt(location.line, 1)) },
          },
        },
      ],
      partialFingerprints: { 'iastFinding/v2': fingerprint(f, uri) },
      properties,
    };
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'kova',
            version: identity.AGENT_VERSION,
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

function write(findings, outputPath, baseDir = process.cwd()) {
  const dir = path.dirname(path.resolve(outputPath));
  if (dir) fs.mkdirSync(dir, { recursive: true });
  const doc = toSarif(findings, baseDir);
  fs.writeFileSync(outputPath, `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
}

module.exports = {
  SEVERITY_ORDER,
  load,
  toSarif,
  write,
};
