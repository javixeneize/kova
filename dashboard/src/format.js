export const SEVERITIES = ['critical', 'high', 'medium', 'low']

// Each severity has its own icon shape, so it never depends on color alone.
export const SEVERITY = {
  critical: { label: 'Critical', icon: 'octagon-alert' },
  high: { label: 'High', icon: 'triangle-alert' },
  medium: { label: 'Medium', icon: 'circle-alert' },
  low: { label: 'Low', icon: 'info' },
}

export const STATUSES = {
  open: 'Open',
  fixed: 'Fixed',
  false_positive: 'False positive',
  accepted: 'Accepted risk',
}

const RULES = {
  'sql-injection': { label: 'SQL injection', icon: 'database' },
  'command-injection': { label: 'Command injection', icon: 'terminal' },
  'argument-injection': { label: 'Argument injection', icon: 'terminal' },
  'path-traversal': { label: 'Path traversal', icon: 'folder' },
  ssrf: { label: 'SSRF', icon: 'link' },
  'code-injection': { label: 'Code injection', icon: 'code' },
  ssti: { label: 'Template injection', icon: 'braces' },
  'insecure-deserialization': { label: 'Insecure deserialization', icon: 'package' },
  'open-redirect': { label: 'Open redirect', icon: 'external' },
  'reflected-xss': { label: 'Reflected XSS', icon: 'window' },
  'weak-hash': { label: 'Weak hash', icon: 'hash' },
  'insecure-cookie': { label: 'Insecure cookie', icon: 'cookie' },
  'regex-injection': { label: 'Regex injection', icon: 'asterisk' },
  'nosql-injection': { label: 'NoSQL injection', icon: 'filter' },
  'ldap-injection': { label: 'LDAP injection', icon: 'users' },
  xxe: { label: 'XML external entities', icon: 'file-code' },
  'prototype-pollution': { label: 'Prototype pollution', icon: 'layers' },
  'cors-misconfiguration': { label: 'CORS misconfiguration', icon: 'globe' },
  'insecure-jwt': { label: 'Insecure JWT', icon: 'lock' },
}

export function rule(id) {
  if (RULES[id]) return RULES[id]
  const words = (id || 'finding').replace(/[-_]+/g, ' ')
  return { label: words.charAt(0).toUpperCase() + words.slice(1), icon: 'circle-alert' }
}

const ORIGINS = {
  query: 'Query',
  path: 'Path',
  json: 'JSON',
  form: 'Form',
  header: 'Header',
  cookie: 'Cookie',
  body: 'Body',
  response: 'Response',
}

export function origin(id) {
  return ORIGINS[id] || id || 'Input'
}

const plain = new Intl.NumberFormat('en')
const short = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 })

export function compact(n) {
  const value = Number(n) || 0
  return value >= 10000 ? short.format(value) : plain.format(value)
}

const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' })

export function ago(iso, now = Date.now()) {
  if (!iso) return ''
  const parsed = Date.parse(iso)
  if (Number.isNaN(parsed)) return String(iso)
  const seconds = Math.round((parsed - now) / 1000)
  for (const [unit, size] of [['day', 86400], ['hour', 3600], ['minute', 60]]) {
    if (Math.abs(seconds) >= size) return relative.format(Math.round(seconds / size), unit)
  }
  return Math.abs(seconds) < 10 ? 'just now' : relative.format(seconds, 'second')
}

const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' })
const dayClock = new Intl.DateTimeFormat('en-GB', { weekday: 'short', hour: '2-digit', minute: '2-digit' })
const monthDay = new Intl.DateTimeFormat('en-GB', { month: 'short', day: 'numeric' })
const fullDate = new Intl.DateTimeFormat('en-GB', {
  year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit',
})

export function exactDate(iso) {
  if (!iso) return ''
  const date = new Date(iso)
  return Number.isNaN(date.getTime()) ? iso : fullDate.format(date)
}

export function bucketLabel(epochSeconds, step) {
  const date = new Date(epochSeconds * 1000)
  if (step >= 86400) return monthDay.format(date)
  return step >= 21600 ? dayClock.format(date) : clock.format(date)
}

export function windowLabel(window) {
  return {
    3600: 'last hour',
    86400: 'last 24 hours',
    604800: 'last 7 days',
    2592000: 'last 30 days',
  }[window] || ''
}

export function stepLabel(step) {
  return { 300: '5 minutes', 3600: 'hour', 21600: '6 hours', 86400: 'day' }[step] || `${step} s`
}

export function methodClass(method) {
  const m = (method || '').toUpperCase()
  if (m === 'GET') return 'method-get'
  if (m === 'POST') return 'method-post'
  if (m === 'PUT' || m === 'PATCH') return 'method-put'
  if (m === 'DELETE') return 'method-delete'
  return ''
}

export function appAvatarClass(name) {
  let hash = 0
  for (const ch of String(name || 'app')) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0
  return `avatar-${hash % 6}`
}

export function appInitials(name) {
  const parts = String(name || 'app').split(/[-_.\s/]+/).filter(Boolean)
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase()
  return String(name || 'AP').slice(0, 2).toUpperCase()
}

// The languages Kova has agents for, under the names the collector stores (docs/protocol.md): what
// the dashboard calls each, and the code fence its snippets go in.
export const LANGUAGES = {
  python: { label: 'Python', fence: 'python' },
  nodejs: { label: 'Node.js', fence: 'javascript' },
  java: { label: 'Java', fence: 'java' },
  go: { label: 'Go', fence: 'go' },
}

const inLanguage = (language, frameworks) => Object.fromEntries(frameworks.map((fw) => [fw, language]))
// What an agent from before the protocol, which says only its framework, is written in.
const FRAMEWORK_LANGUAGE = {
  ...inLanguage('python', ['flask', 'django', 'starlette', 'fastapi', 'wsgi', 'asgi']),
  ...inLanguage('nodejs', ['express', 'fastify', 'koa', 'nestjs', 'hapi', 'http', 'node:http']),
  ...inLanguage('java', ['spring', 'spring-boot', 'spring-webflux', 'servlet', 'jax-rs', 'quarkus', 'micronaut']),
  ...inLanguage('go', ['net/http', 'gin', 'echo', 'chi', 'fiber']),
}

// The language an app or a finding is written in, as the collector names it ("nodejs"): what its
// agent says, else the language of its framework. Unknown is an empty string.
export function languageKeyOf(item) {
  const reported = String(item?.language || '').trim().toLowerCase()
  return reported || FRAMEWORK_LANGUAGE[String(item?.framework || '').trim().toLowerCase()] || ''
}

// What the dashboard calls a language: "Node.js" for "nodejs". One with no agent of its own yet
// keeps its name, capitalized.
export function languageName(key) {
  return LANGUAGES[key]?.label || (key ? key.charAt(0).toUpperCase() + key.slice(1) : '')
}

export function languageOf(item) {
  return languageName(languageKeyOf(item))
}

// The row of boxes in a tile, the same on the home and on an app: the total first, then its parts.
export function severityBoxes(counts, total) {
  return [
    { key: 'total', label: 'Total', value: total || 0, strong: true },
    ...SEVERITIES.map((s) => ({ key: s, label: SEVERITY[s].label, value: counts?.[s] || 0, dot: `sev-${s}` })),
  ]
}

// Attack attempts in total, then the distinct ways in (vectors), the ones the agent stopped and the
// ones that ran with the payload in them.
// Attacks that ran with their payload: every attack seen, less the ones the agent stopped. Takes an
// app's row in /api/summary, or the summary itself.
export function exploitedAttacks({ attacks = 0, blocked = 0 } = {}) {
  return Math.max(0, attacks - blocked)
}

// The attacks one endpoint of /api/map took, by how they ended. Like every attack count, it leaves
// out false positives and keeps attacks on code since fixed or accepted: those did happen.
export function endpointAttacks(ep) {
  let blocked = 0
  let exploited = 0
  for (const f of ep?.findings || []) {
    if (f.kind !== 'exploit' || f.status === 'false_positive') continue
    const attempts = attemptsOf(f)
    blocked += attempts.blocked
    exploited += attempts.exploited
  }
  return { blocked, exploited, total: blocked + exploited }
}

// How an attack's attempts ended: blocked by the agent, or run with the payload in them. A collector
// from before the counts says only whether the latest attempt was blocked.
export function attemptsOf(f) {
  const total = f?.occurrences || 1
  const blocked = Math.min(total, f?.blocked_count ?? (f?.blocked ? total : 0))
  return { total, blocked, exploited: total - blocked }
}

// The attacks on a row of the vulnerabilities view (`attacks`, of which `attacks_blocked` were
// blocked). A collector from before the counts says only whether they were blocked.
export function attacksOnVulnerability(f) {
  const total = f?.attacks || 0
  const raw = f?.attacks_blocked
  const blocked = Math.min(total, typeof raw === 'number' ? raw : raw ? total : 0)
  return { total, blocked, exploited: total - blocked }
}

export function attackBoxes({ exploits = 0, blocked = 0, attacks = 0 } = {}) {
  return [
    { key: 'total', label: 'Total', value: attacks, strong: true },
    { key: 'blocked', label: 'Blocked', value: blocked, cls: 'text-good' },
    { key: 'exploited', label: 'Exploited', value: exploitedAttacks({ attacks, blocked }), cls: 'text-critical' },
    { key: 'vectors', label: 'Attack vectors', value: exploits },
  ]
}

const FRAMEWORKS = {
  flask: 'Flask',
  django: 'Django',
  starlette: 'FastAPI / Starlette',
  fastapi: 'FastAPI',
  wsgi: 'WSGI',
  asgi: 'ASGI',
  express: 'Express',
  fastify: 'Fastify',
  koa: 'Koa',
  nestjs: 'NestJS',
  hapi: 'hapi',
  http: 'node:http',
  'node:http': 'node:http',
  spring: 'Spring',
  'spring-boot': 'Spring Boot',
  'spring-webflux': 'Spring WebFlux',
  servlet: 'Servlet',
  'jax-rs': 'JAX-RS',
  quarkus: 'Quarkus',
  micronaut: 'Micronaut',
  'net/http': 'net/http',
  gin: 'Gin',
  echo: 'Echo',
  chi: 'Chi',
  fiber: 'Fiber',
}

export function frameworkLabel(fw) {
  return FRAMEWORKS[String(fw || '').trim().toLowerCase()] || fw || ''
}

function mdCode(value) {
  const s = String(value ?? '').replace(/[\r\n]+/g, ' ')
  const runs = s.match(/`+/g)
  const ticks = '`'.repeat((runs ? Math.max(...runs.map((r) => r.length)) : 0) + 1)
  const padded = s.startsWith('`') || s.endsWith('`') || (s.startsWith(' ') && s.endsWith(' ') && s.trim()) ? ` ${s} ` : s
  return `${ticks}${padded}${ticks}`
}

function mdFence(content, lang = '') {
  const text = String(content ?? '')
  const runs = text.match(/`{3,}/g)
  const fence = '`'.repeat(Math.max(3, runs ? Math.max(...runs.map((r) => r.length)) + 1 : 3))
  return [`${fence}${lang}`, text, fence]
}

export function toMarkdownIssue(f, guide) {
  const info = rule(f.rule)
  const attempts = attemptsOf(f)
  const ended = !attempts.exploited ? 'blocked' : !attempts.blocked ? 'exploited'
    : `${attempts.exploited} exploited, ${attempts.blocked} blocked`
  const kindLabel = f.kind === 'exploit' ? `Attack (${ended})` : 'Vulnerable code'
  const lines = [
    `## [${(f.severity || '').toUpperCase()}] ${info.label} in ${mdCode(f.service)}`,
    '',
    `- **Classification**: ${kindLabel}${f.cwe ? ` (${f.cwe})` : ''}`,
    `- **Endpoint**: ${mdCode(`${f.method || '?'} ${f.path || '?'}`)}`,
    ...(f.environment ? [`- **Environment**: ${mdCode(f.environment)}`] : []),
    ...(f.release ? [`- **Release**: ${mdCode(f.release)}`] : []),
    `- **Location**: ${mdCode(`${f.file}:${f.line}`)} in ${mdCode(f.function || '?')}`,
    `- **Source**: ${origin(f.source_origin)} ${mdCode(f.source_name || '')}`,
    `- **Sink**: ${mdCode(f.sink || '?')}`,
    `- **Occurrences**: ${f.occurrences || 1} (first seen ${f.first_seen}, last seen ${f.last_seen})`,
    '',
    '### Evidence',
    ...mdFence(f.sink_value || '(none)'),
  ]
  if (f.source_value) {
    lines.push('', '### Request Input', ...mdFence(f.source_value))
  }
  if (f.stack && f.stack.length) {
    lines.push('', '### Stack Trace', ...mdFence(f.stack.join('\n')))
  }
  if (guide) {
    lines.push('', '### Recommended Fix', guide.summary, '', ...mdFence(guide.safe, guide.fence || ''))
  }
  return lines.join('\n')
}

// Clean axis ticks for counts: whole numbers, 1/2/5 steps, about `count` of them.
export function niceTicks(max, count = 4) {
  if (!(max > 0)) return [0, 1]
  const raw = max / count
  const power = 10 ** Math.floor(Math.log10(raw))
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * power).find((s) => s >= raw))
  const top = Math.ceil(max / step) * step
  const ticks = []
  for (let value = 0; value <= top; value += step) ticks.push(value)
  return ticks
}

// Splits text into plain and highlighted parts, so the page shows them without v-html:
// findings carry attack payloads, and they must never become markup.
export function segments(text, needle) {
  if (!text) return []
  if (!needle) return [{ text, hit: false }]
  const parts = []
  let start = 0
  for (let i = text.indexOf(needle); i !== -1; i = text.indexOf(needle, start)) {
    if (i > start) parts.push({ text: text.slice(start, i), hit: false })
    parts.push({ text: needle, hit: true })
    start = i + needle.length
  }
  if (start < text.length) parts.push({ text: text.slice(start), hit: false })
  return parts
}

export function cweUrl(cwe) {
  const id = /^CWE-(\d+)$/.exec(cwe || '')?.[1]
  return id ? `https://cwe.mitre.org/data/definitions/${id}.html` : null
}
