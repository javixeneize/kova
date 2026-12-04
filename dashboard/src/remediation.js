import { LANGUAGES } from './format'
import go from './guides/go'
import java from './guides/java'
import nodejs from './guides/nodejs'
import python from './guides/python'

// How to fix each rule Kova detects, in each language it has agents for: one file per language in
// guides/, each with a summary, the vulnerable code next to its safe version, and a checklist.
const GUIDES = { python, nodejs, java, go }

// Where a rule's guide comes from when the finding's language has none for it: Python, the
// reference, then Node.js, for the rules only it has (prototype pollution).
const FALLBACK = ['python', 'nodejs']

// The OWASP Top 10 (2021) category of each rule: the same in every language.
const OWASP = {
  'sql-injection': 'A03:2021 Injection',
  'nosql-injection': 'A03:2021 Injection',
  'ldap-injection': 'A03:2021 Injection',
  'command-injection': 'A03:2021 Injection',
  'argument-injection': 'A03:2021 Injection',
  'path-traversal': 'A01:2021 Broken Access Control',
  ssrf: 'A10:2021 Server-Side Request Forgery',
  'code-injection': 'A03:2021 Injection',
  ssti: 'A03:2021 Injection',
  'insecure-deserialization': 'A08:2021 Software and Data Integrity Failures',
  xxe: 'A05:2021 Security Misconfiguration',
  'weak-hash': 'A02:2021 Cryptographic Failures',
  'regex-injection': 'A03:2021 Injection',
  'open-redirect': 'A01:2021 Broken Access Control',
  'reflected-xss': 'A03:2021 Injection',
  'insecure-cookie': 'A05:2021 Security Misconfiguration',
  'prototype-pollution': 'A08:2021 Software and Data Integrity Failures',
  'cors-misconfiguration': 'A05:2021 Security Misconfiguration',
  'insecure-jwt': 'A07:2021 Identification and Authentication Failures',
}

// The guide for a rule, for a finding in `language` (as the collector names it: "nodejs"). Says
// which language its code is in, and the Markdown code fence for it.
export function remediation(ruleId, language) {
  const lang = [language, ...FALLBACK].find((l) => GUIDES[l]?.[ruleId])
  if (!lang) return generic(language)
  return { owasp: OWASP[ruleId] || 'OWASP Top 10', language: lang, fence: LANGUAGES[lang].fence, ...GUIDES[lang][ruleId] }
}

// A rule no guide knows (one an agent reports of its own): the advice that holds everywhere.
function generic(language) {
  const lang = LANGUAGES[language] ? language : 'python'
  const comment = lang === 'python' ? '#' : '//'
  return {
    owasp: 'OWASP Top 10',
    language: lang,
    fence: LANGUAGES[lang].fence,
    summary: 'Validate and sanitize untrusted request input before passing it to sensitive sinks.',
    vulnerable: `${comment} Untrusted request data reaches the sink directly`,
    safe: `${comment} Validate against an allowlist, or use a safe parameterized API`,
    checklist: ['Validate input against an explicit schema or allowlist at the boundary.'],
  }
}
