<script setup>
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from './Icon.vue'
import SeverityChip from './SeverityChip.vue'
import SinkValue from './SinkValue.vue'
import StatusPill from './StatusPill.vue'
import {
  STATUSES,
  ago,
  appAvatarClass,
  appInitials,
  attacksOnVulnerability,
  attemptsOf,
  compact,
  cweUrl,
  exactDate,
  languageKeyOf,
  languageName,
  methodClass,
  origin,
  rule,
  toMarkdownIssue,
} from '../format'
import { remediation } from '../remediation'

// One finding over the whole window, told the way the page that opened it asks. As a
// vulnerability: where the bug is, how to fix it and its triage. As an attack: what was sent,
// whether it got through, how often, and the vulnerability behind it. The main column tells the
// story; the side column holds what you act on and the details.
const props = defineProps({
  finding: { type: Object, required: true },
  variant: { type: String, default: 'vulnerability' }, // vulnerability | attack
  backLabel: { type: String, default: '' },
  position: { type: String, default: '' },
  canPrev: { type: Boolean, default: false },
  canNext: { type: Boolean, default: false },
  now: { type: Number, default: () => Date.now() },
  busy: { type: Boolean, default: false },
})
const emit = defineEmits(['close', 'status', 'prev', 'next', 'add-note', 'delete-note', 'open'])

const noteDraft = ref('')
const statusReason = ref('')
const copied = ref('') // which copy button just worked
const body = ref(null)
const backBtn = ref(null)
let copyTimer = null
let previouslyFocused = null

onMounted(() => {
  previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null
  backBtn.value?.focus({ preventScroll: true })
})
onBeforeUnmount(() => {
  clearTimeout(copyTimer)
  if (previouslyFocused?.isConnected) previouslyFocused.focus({ preventScroll: true })
})

const f = computed(() => props.finding)
const isExploit = computed(() => f.value.kind === 'exploit')
const asAttack = computed(() => props.variant === 'attack' && isExploit.value)
const info = computed(() => rule(f.value.rule))
// How to fix it, in the language of the app it was found in.
const guide = computed(() => remediation(f.value.rule, languageKeyOf(f.value)))
const cwe = computed(() => cweUrl(f.value.cwe))
const shortFile = computed(() => (f.value.file || '').split(/[\\/]/).pop())
const notes = computed(() => f.value.notes || [])
const eventsLoaded = computed(() => Array.isArray(f.value.events))
const events = computed(() => (eventsLoaded.value ? f.value.events : []))
const attacksHere = computed(() =>
  (f.value.related || []).filter((r) => r.kind === 'exploit' && r.status !== 'false_positive'),
)
const vulnerabilityBehind = computed(() => {
  const vulns = (f.value.related || []).filter((r) => r.kind === 'vulnerable')
  return vulns.find((r) => r.source_origin === f.value.source_origin && r.source_name === f.value.source_name)
    || vulns[0] || null
})
const plural = (n, word) => `${compact(n)} ${word}${n === 1 ? '' : 's'}`

watch(() => props.finding?.id, () => {
  statusReason.value = ''
  noteDraft.value = ''
})
// Another finding, or the same one told the other way, starts at the top.
watch(() => [props.finding?.id, asAttack.value], () => body.value?.scrollTo?.({ top: 0 }))

// How the attempts ended, all of them: blocked, run with the payload, or some of each.
const outcome = computed(() => {
  const { blocked, total } = attemptsOf(f.value)
  if (blocked === total) return { tone: 'tone-good', icon: 'shield-check', label: 'Attack blocked' }
  if (blocked === 0) return { tone: 'tone-critical', icon: 'bolt', label: 'Exploited' }
  return { tone: 'tone-critical', icon: 'bolt', label: `Exploited ${compact(total - blocked)} of ${compact(total)} attempts` }
})

// "blocked", "exploited", or both with their counts when an attack went both ways.
function endedAs(attack) {
  const { blocked, exploited } = attemptsOf(attack)
  if (!exploited) return 'blocked'
  if (!blocked) return 'exploited'
  return `${compact(exploited)} exploited and ${compact(blocked)} blocked`
}

// Whether the code behind a vulnerability was attacked, and how that ended: the vulnerability's
// own attempts when an attack is how it is known, else those of the attack on the same code and
// input. Until the detail loads, the table row says it.
const attackState = computed(() => {
  const BLOCKED = { tone: 'tone-good', icon: 'shield-check', label: 'Attacked · blocked' }
  const EXPLOITED = { tone: 'tone-critical', icon: 'bolt', label: 'Exploited' }
  // One attempt that got through is enough to call it exploited.
  if (isExploit.value) return attemptsOf(f.value).exploited ? EXPLOITED : BLOCKED
  if (!f.value.related) {
    const attacks = attacksOnVulnerability(f.value)
    return attacks.total ? (attacks.exploited ? EXPLOITED : BLOCKED) : null
  }
  const twins = attacksHere.value.filter((r) => r.status !== 'false_positive'
    && r.source_origin === f.value.source_origin && r.source_name === f.value.source_name)
  if (!twins.length) return null
  return twins.some((r) => attemptsOf(r).exploited) ? EXPLOITED : BLOCKED
})

// Where the sink stands in the flow: an attack that changed it, or code that would let one.
const sinkNote = computed(() => {
  if (!attackState.value) return { icon: 'circle-alert', cls: 'text-warning', text: 'Vulnerable code, no attack seen here' }
  if (attackState.value.tone === 'tone-good') return { icon: 'shield-check', cls: 'text-good', text: 'Attack blocked before it ran' }
  return { icon: 'bolt', cls: 'text-critical', text: 'Ran with the attack in it' }
})

// Only said when the input is hidden, so its absence makes sense.
const hint = computed(() =>
  f.value.source_value === '<redacted>' ? 'The input is not shown: it may be a password, a token or a session cookie.' : '')

async function copyText(text, key) {
  try {
    await navigator.clipboard.writeText(text || '')
    copied.value = key
    clearTimeout(copyTimer)
    copyTimer = setTimeout(() => (copied.value = copied.value === key ? '' : copied.value), 1600)
  } catch {
    // no clipboard access
  }
}

function submitNote() {
  const clean = noteDraft.value.trim()
  if (!clean || props.busy) return
  emit('add-note', clean)
  noteDraft.value = ''
}

function pickStatus(status) {
  emit('status', { status, note: statusReason.value.trim() })
  statusReason.value = ''
}
</script>

<template>
  <section class="page-bg flex flex-col" role="dialog" aria-modal="true"
    :aria-label="`${asAttack ? 'Attack' : 'Vulnerability'}: ${info.label} in ${f.service}`">
    <!-- The way back, and to the neighbours in the list -->
    <header class="shrink-0 border-b border-line bg-surface">
      <div class="mx-auto flex h-14 max-w-7xl items-center gap-2 px-4 sm:px-6 lg:px-7">
        <button ref="backBtn" type="button" class="btn-sm" @click="emit('close')">
          <Icon name="arrow-left" class="h-3.5 w-3.5" />{{ backLabel || (asAttack ? 'Attacks' : 'Vulnerabilities') }}
        </button>
        <div class="ml-1 flex items-center gap-1.5">
          <button type="button" class="btn-sm px-2" :disabled="!canPrev"
            :title="asAttack ? 'Previous attack' : 'Previous vulnerability'" aria-label="Previous" @click="emit('prev')">
            <Icon name="chevron-left" class="h-3.5 w-3.5" />
          </button>
          <button type="button" class="btn-sm px-2" :disabled="!canNext"
            :title="asAttack ? 'Next attack' : 'Next vulnerability'" aria-label="Next" @click="emit('next')">
            <Icon name="chevron-right" class="h-3.5 w-3.5" />
          </button>
          <span v-if="position" class="ml-1 text-xs tabular-nums text-ink-2">{{ position }}</span>
        </div>
        <div class="ml-auto flex items-center gap-2">
          <button type="button" class="btn-sm" title="Copy as a Markdown issue for GitHub or Jira"
            @click="copyText(toMarkdownIssue(f, guide), 'issue')">
            <Icon :name="copied === 'issue' ? 'check' : 'file-text'" class="h-3.5 w-3.5" />
            <span class="hidden sm:inline">{{ copied === 'issue' ? 'Copied' : 'Copy issue' }}</span>
          </button>
          <button type="button" class="grid h-8 w-8 place-items-center rounded-lg text-ink-2 hover:bg-surface-2 hover:text-ink"
            aria-label="Close" title="Close (Esc)" @click="emit('close')">
            <Icon name="x" class="h-5 w-5" />
          </button>
        </div>
      </div>
    </header>

    <div ref="body" class="min-h-0 flex-1 overflow-y-auto">
      <div class="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-7">
        <!-- What it is -->
        <div class="flex flex-wrap items-center gap-2">
          <span class="inline-flex items-center gap-1.5 rounded-md bg-surface-2 px-2 py-0.5 text-xs font-semibold text-ink"
            :title="`Application: ${f.service}`">
            <span class="grid h-4 w-4 place-items-center rounded text-[9px] font-bold text-white"
              :class="appAvatarClass(f.service)">{{ appInitials(f.service) }}</span>
            {{ f.service }}
          </span>
          <span v-if="f.environment" class="tag font-medium text-accent-ink">{{ f.environment }}</span>
          <span v-if="f.release" class="tag font-mono" :title="`Release: ${f.release}`">{{ f.release }}</span>
          <template v-if="asAttack">
            <span class="tone-bg inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold" :class="outcome.tone">
              <Icon :name="outcome.icon" class="tone-icon h-3.5 w-3.5" />{{ outcome.label }}
            </span>
            <SeverityChip :severity="f.severity" />
          </template>
          <template v-else>
            <SeverityChip :severity="f.severity" />
            <StatusPill :status="f.status" />
            <span v-if="attackState" class="tone-bg inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-semibold"
              :class="attackState.tone">
              <Icon :name="attackState.icon" class="tone-icon h-3.5 w-3.5" />{{ attackState.label }}
            </span>
          </template>
          <a v-if="cwe" :href="cwe" target="_blank" rel="noopener noreferrer"
            class="inline-flex items-center gap-1 text-xs font-medium text-accent-ink hover:underline">
            {{ f.cwe }}<Icon name="external" class="h-3 w-3" />
          </a>
        </div>
        <h1 class="mt-2 text-2xl font-semibold tracking-tight">{{ info.label }}</h1>
        <p class="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-ink-2">
          <span class="tag font-mono font-semibold" :class="methodClass(f.method)">{{ f.method }}</span>
          <span class="break-all font-mono text-ink">{{ f.path }}</span>
          <template v-if="asAttack">
            <span aria-hidden="true">·</span>
            <span>{{ origin(f.source_origin) }} <code class="font-mono text-ink">{{ f.source_name }}</code></span>
            <span aria-hidden="true">·</span>
            <span :title="exactDate(f.last_seen)">{{ plural(f.occurrences || 1, 'attempt') }}, last {{ ago(f.last_seen, now) }}</span>
          </template>
          <template v-else>
            <span aria-hidden="true">·</span>
            <span class="font-mono" :title="f.file">{{ shortFile }}:{{ f.line }}</span>
            <span v-if="f.function">in <code class="font-mono">{{ f.function }}</code></span>
          </template>
        </p>

        <div class="mt-6 grid gap-6 lg:grid-cols-[minmax(0,1fr)_22rem]">
          <!-- ============================== ATTACK ============================== -->
          <template v-if="asAttack">
            <div class="min-w-0 space-y-6">
              <section class="tone-bg flex items-start gap-3 rounded-2xl p-4" :class="outcome.tone">
                <span class="grid h-9 w-9 shrink-0 place-items-center rounded-xl bg-surface">
                  <Icon :name="outcome.icon" class="tone-icon h-5 w-5" />
                </span>
                <div class="min-w-0">
                  <p class="text-sm font-semibold">{{ outcome.label }}</p>
                  <p class="mt-0.5 text-sm text-ink-2">{{ f.message }}.</p>
                </div>
              </section>

              <section v-if="f.source_value" class="card p-5">
                <div class="flex items-center justify-between">
                  <h2 class="label">Payload</h2>
                  <button type="button" class="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-ink-2 hover:bg-surface-2 hover:text-ink"
                    @click="copyText(f.source_value, 'payload')">
                    <Icon :name="copied === 'payload' ? 'check' : 'copy'" class="h-3.5 w-3.5" />{{ copied === 'payload' ? 'Copied' : 'Copy' }}
                  </button>
                </div>
                <p class="mt-2 break-all rounded-xl border border-critical/30 bg-[var(--code-bg)] px-4 py-3 font-mono text-[13px] text-[var(--code-ink)]">
                  {{ f.source_value }}
                </p>
              </section>

              <section class="card p-5">
                <h2 class="label">What it did at the sink</h2>
                <SinkValue class="mt-2" :text="f.sink_value" :needle="f.source_value" :exploit="true" />
                <p v-if="hint" class="mt-2 text-xs text-ink-2">{{ hint }}</p>
              </section>

              <section class="card p-5">
                <h2 class="label">What it hit</h2>
                <ol class="mt-2.5 grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
                  <li class="step min-w-0">
                    <p class="flex items-center gap-1.5 text-xs font-medium text-ink-2"><Icon name="code" class="h-3.5 w-3.5" />Code</p>
                    <p class="mt-1.5 [overflow-wrap:anywhere] font-mono text-sm font-medium" :title="f.file">{{ shortFile }}:{{ f.line }}</p>
                    <p class="mt-0.5 truncate text-xs text-ink-2">in {{ f.function }}</p>
                  </li>
                  <li class="grid place-items-center text-muted" aria-hidden="true">
                    <Icon name="arrow-right" class="hidden h-4 w-4 sm:block" /><Icon name="arrow-down" class="h-4 w-4 sm:hidden" />
                  </li>
                  <li class="step min-w-0">
                    <p class="flex items-center gap-1.5 text-xs font-medium text-ink-2"><Icon :name="info.icon" class="h-3.5 w-3.5" />Sink</p>
                    <p class="mt-1.5 [overflow-wrap:anywhere] font-mono text-sm font-medium">{{ f.sink }}</p>
                  </li>
                </ol>
              </section>
            </div>

            <aside class="min-w-0 space-y-4">
              <section class="card p-4">
                <div class="flex items-center justify-between">
                  <h2 class="label">Attempts</h2>
                  <span class="text-xs tabular-nums text-ink-2">{{ plural(f.occurrences || 1, 'attempt') }}</span>
                </div>
                <ol v-if="events.length" class="mt-2 divide-y divide-line">
                  <li v-for="(e, i) in events" :key="i" class="flex items-center gap-2 py-2 text-xs">
                    <span class="tabular-nums text-ink" :title="exactDate(e.at)">{{ exactDate(e.at) }}</span>
                    <span class="ml-auto inline-flex items-center gap-1 rounded-full px-2 py-0.5 font-semibold tone-bg"
                      :class="e.blocked ? 'tone-good' : 'tone-critical'">
                      <Icon :name="e.blocked ? 'shield-check' : 'bolt'" class="tone-icon h-3 w-3" />
                      {{ e.blocked ? 'Blocked' : 'Exploited' }}
                    </span>
                  </li>
                </ol>
                <p v-else-if="!eventsLoaded" class="mt-2 text-xs text-ink-2">Loading the attempts…</p>
                <p v-else class="mt-2 text-xs text-ink-2">No attempts in the last 30 days.</p>
                <p v-if="(f.occurrences || 0) > events.length && events.length" class="mt-1 text-xs text-ink-2">
                  The latest {{ events.length }} are listed.
                </p>
              </section>

              <section class="card p-4">
                <h2 class="label">The vulnerability behind it</h2>
                <p class="mt-2 text-sm">
                  The code at <span class="font-mono">{{ shortFile }}:{{ f.line }}</span> lets this attack in. {{ guide.summary }}
                </p>
                <div class="mt-3 flex flex-wrap items-center gap-2">
                  <button v-if="vulnerabilityBehind" type="button" class="btn-primary h-8 px-3 text-xs"
                    @click="emit('open', { id: vulnerabilityBehind.id, variant: 'vulnerability' })">
                    <Icon name="shield" class="h-3.5 w-3.5" />Open the vulnerability
                  </button>
                  <button type="button" :class="vulnerabilityBehind ? 'btn-sm' : 'btn-primary h-8 px-3 text-xs'"
                    @click="emit('open', { id: f.id, variant: 'vulnerability' })">
                    <Icon name="book" class="h-3.5 w-3.5" />How to fix and triage
                  </button>
                  <StatusPill v-if="vulnerabilityBehind" :status="vulnerabilityBehind.status" />
                </div>
              </section>

              <details class="card group">
                <summary class="flex cursor-pointer list-none items-center gap-2 px-4 py-3 text-xs font-medium text-ink-2 hover:text-ink">
                  <Icon name="chevron-right" class="h-3.5 w-3.5 transition-transform group-open:rotate-90" />Technical details
                </summary>
                <div class="space-y-3 border-t border-line px-4 py-3">
                  <dl class="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-xs">
                    <dt class="text-ink-2">Finding</dt><dd class="font-mono">#{{ f.id }} · {{ f.rule }}</dd>
                    <template v-if="f.environment"><dt class="text-ink-2">Environment</dt><dd>{{ f.environment }}</dd></template>
                    <template v-if="f.release"><dt class="text-ink-2">Release</dt><dd class="font-mono">{{ f.release }}</dd></template>
                    <dt class="text-ink-2">Confidence</dt><dd>{{ f.confidence || '—' }}</dd>
                    <dt class="text-ink-2">Location</dt><dd class="break-all font-mono">{{ f.file }}:{{ f.line }}</dd>
                    <dt class="text-ink-2">First seen</dt><dd>{{ exactDate(f.first_seen) }}</dd>
                    <dt class="text-ink-2">Last seen</dt><dd>{{ exactDate(f.last_seen) }}</dd>
                  </dl>
                  <ol v-if="f.stack?.length" class="divide-y divide-line rounded-xl border border-line bg-[var(--code-bg)] font-mono text-xs text-[var(--code-ink)]">
                    <li v-for="(frame, i) in f.stack" :key="i" class="flex items-start gap-3 px-3 py-1.5">
                      <span class="w-4 shrink-0 text-right tabular-nums text-[var(--code-muted)]">{{ i + 1 }}</span>
                      <span class="break-all">{{ frame }}</span>
                    </li>
                  </ol>
                </div>
              </details>
            </aside>
          </template>

          <!-- =========================== VULNERABILITY =========================== -->
          <template v-else>
            <div class="min-w-0 space-y-6">
              <section class="card p-5">
                <p class="text-sm text-ink">{{ f.message }}.</p>
                <ol class="mt-3 grid gap-2 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto_minmax(0,1fr)]">
                  <li class="step min-w-0">
                    <p class="flex items-center gap-1.5 text-xs font-medium text-ink-2"><Icon name="globe" class="h-3.5 w-3.5" />Input</p>
                    <p class="mt-1.5 truncate text-sm font-medium">{{ origin(f.source_origin) }} <code class="font-mono">{{ f.source_name }}</code></p>
                  </li>
                  <li class="grid place-items-center text-muted" aria-hidden="true">
                    <Icon name="arrow-right" class="hidden h-4 w-4 sm:block" /><Icon name="arrow-down" class="h-4 w-4 sm:hidden" />
                  </li>
                  <li class="step min-w-0">
                    <p class="flex items-center gap-1.5 text-xs font-medium text-ink-2"><Icon name="code" class="h-3.5 w-3.5" />Code</p>
                    <p class="mt-1.5 [overflow-wrap:anywhere] font-mono text-sm font-medium" :title="f.file">{{ shortFile }}:{{ f.line }}</p>
                    <p class="mt-0.5 truncate text-xs text-ink-2">in {{ f.function }}</p>
                  </li>
                  <li class="grid place-items-center text-muted" aria-hidden="true">
                    <Icon name="arrow-right" class="hidden h-4 w-4 sm:block" /><Icon name="arrow-down" class="h-4 w-4 sm:hidden" />
                  </li>
                  <li class="step min-w-0">
                    <p class="flex items-center gap-1.5 text-xs font-medium text-ink-2"><Icon :name="info.icon" class="h-3.5 w-3.5" />Sink</p>
                    <p class="mt-1.5 [overflow-wrap:anywhere] font-mono text-sm font-medium">{{ f.sink }}</p>
                    <p class="mt-0.5 flex items-center gap-1 text-xs text-ink-2">
                      <Icon :name="sinkNote.icon" class="h-3.5 w-3.5 shrink-0" :class="sinkNote.cls" />{{ sinkNote.text }}
                    </p>
                  </li>
                </ol>
              </section>

              <section class="card p-5">
                <div class="flex items-center justify-between">
                  <h2 class="label">What reached the sink</h2>
                  <button type="button" class="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-ink-2 hover:bg-surface-2 hover:text-ink"
                    @click="copyText(f.sink_value, 'sink')">
                    <Icon :name="copied === 'sink' ? 'check' : 'copy'" class="h-3.5 w-3.5" />{{ copied === 'sink' ? 'Copied' : 'Copy' }}
                  </button>
                </div>
                <SinkValue class="mt-2" :text="f.sink_value" :needle="f.source_value" :exploit="isExploit" />
                <p v-if="hint" class="mt-2 text-xs text-ink-2">{{ hint }}</p>
              </section>

              <section class="card space-y-3 p-5">
                <div class="flex items-center justify-between gap-2">
                  <h2 class="label">How to fix</h2>
                  <div class="flex flex-wrap justify-end gap-1.5">
                    <span class="tag">{{ languageName(guide.language) }}</span>
                    <span class="tag">{{ guide.owasp }}</span>
                  </div>
                </div>
                <p class="text-sm leading-relaxed text-ink">{{ guide.summary }}</p>
                <div class="grid gap-3 xl:grid-cols-2">
                  <div class="min-w-0 overflow-hidden rounded-xl border border-line">
                    <p class="flex items-center gap-1.5 border-b border-line bg-surface-2 px-3 py-1.5 text-[11px] font-semibold text-critical">
                      <Icon name="x" class="h-3.5 w-3.5" />Vulnerable
                    </p>
                    <pre class="overflow-x-auto bg-[var(--code-bg)] p-3 font-mono text-xs leading-relaxed text-[var(--code-ink)] [tab-size:4]">{{ guide.vulnerable }}</pre>
                  </div>
                  <div class="min-w-0 overflow-hidden rounded-xl border border-line">
                    <p class="flex items-center gap-1.5 border-b border-line bg-surface-2 px-3 py-1.5 text-[11px] font-semibold text-good">
                      <Icon name="check" class="h-3.5 w-3.5" />Safe
                    </p>
                    <pre class="overflow-x-auto bg-[var(--code-bg)] p-3 font-mono text-xs leading-relaxed text-[var(--code-ink)] [tab-size:4]">{{ guide.safe }}</pre>
                  </div>
                </div>
                <ul class="space-y-1.5 text-xs text-ink-2">
                  <li v-for="(item, i) in guide.checklist" :key="i" class="flex items-start gap-2">
                    <Icon name="check-circle" class="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent-ink" /><span>{{ item }}</span>
                  </li>
                </ul>
              </section>
            </div>

            <aside class="min-w-0 space-y-4">
              <section class="card p-4">
                <div class="flex items-center justify-between gap-2">
                  <h2 class="label">Triage</h2>
                  <StatusPill :status="f.status" />
                </div>
                <div class="mt-2.5 grid grid-cols-2 gap-2">
                  <button
                    v-for="(label, value) in STATUSES"
                    :key="value"
                    type="button"
                    :disabled="busy || f.status === value"
                    class="rounded-lg border px-3 py-1.5 text-xs font-medium transition disabled:cursor-default"
                    :class="f.status === value ? 'border-accent bg-accent text-white' : 'border-line hover:bg-surface-2'"
                    @click="pickStatus(value)"
                  >{{ label }}</button>
                </div>
                <input v-model="statusReason" type="text" placeholder="Reason for the change (optional)…" class="input mt-2 h-8 w-full text-xs"
                  maxlength="300" aria-label="Optional reason for the status change" />
              </section>

              <!-- The attacks on this code: this finding's own attempts, or the attack records of the same spot -->
              <section v-if="isExploit || attacksHere.length" class="card p-4">
                <h2 class="label">Attacks on this code</h2>
                <ul class="mt-2 divide-y divide-line">
                  <li v-if="isExploit">
                    <button type="button" class="flex w-full items-start gap-2.5 py-2 text-left text-xs transition hover:text-accent-ink"
                      @click="emit('open', { id: f.id, variant: 'attack' })">
                      <Icon :name="attemptsOf(f).exploited ? 'bolt' : 'shield-check'" class="mt-0.5 h-4 w-4 shrink-0"
                        :class="attemptsOf(f).exploited ? 'text-critical' : 'text-good'" />
                      <span class="min-w-0 flex-1">
                        {{ plural(f.occurrences || 1, 'attempt') }} through {{ origin(f.source_origin).toLowerCase() }}
                        <code class="font-mono">{{ f.source_name }}</code>, {{ endedAs(f) }}, last {{ ago(f.last_seen, now) }}
                      </span>
                      <Icon name="chevron-right" class="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted" />
                    </button>
                  </li>
                  <li v-for="a in attacksHere" :key="a.id">
                    <button type="button" class="flex w-full items-start gap-2.5 py-2 text-left text-xs transition hover:text-accent-ink"
                      @click="emit('open', { id: a.id, variant: 'attack' })">
                      <Icon :name="attemptsOf(a).exploited ? 'bolt' : 'shield-check'" class="mt-0.5 h-4 w-4 shrink-0"
                        :class="attemptsOf(a).exploited ? 'text-critical' : 'text-good'" />
                      <span class="min-w-0 flex-1">
                        {{ plural(a.occurrences || 1, 'attempt') }} through {{ origin(a.source_origin).toLowerCase() }}
                        <code class="font-mono">{{ a.source_name }}</code>, {{ endedAs(a) }},
                        last {{ ago(a.last_seen, now) }}
                      </span>
                      <Icon name="chevron-right" class="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted" />
                    </button>
                  </li>
                </ul>
              </section>

              <section class="card p-4">
                <h2 class="label">Notes</h2>
                <form class="mt-2 flex gap-2" @submit.prevent="submitNote">
                  <input v-model="noteDraft" type="text" class="input h-8 min-w-0 flex-1 text-xs" maxlength="1000"
                    placeholder="Add a note…" aria-label="Add a note" />
                  <button type="submit" class="btn-sm shrink-0" :disabled="busy || !noteDraft.trim()">Add</button>
                </form>
                <ol v-if="notes.length" class="mt-3 space-y-2">
                  <li v-for="n in notes" :key="n.id" class="flex items-start gap-2 rounded-xl border border-line bg-surface-2 p-2.5 text-xs">
                    <Icon :name="n.kind === 'status' ? 'check-circle' : 'message-square'" class="mt-0.5 h-3.5 w-3.5 shrink-0"
                      :class="n.kind === 'status' ? 'text-accent-ink' : 'text-ink-2'" />
                    <div class="min-w-0 flex-1">
                      <p class="whitespace-pre-wrap break-words text-ink">{{ n.text }}</p>
                      <p class="mt-1 text-[11px] text-muted" :title="exactDate(n.created_at)">{{ ago(n.created_at, now) }}</p>
                    </div>
                    <button v-if="n.kind === 'note'" type="button" :disabled="busy"
                      class="grid h-6 w-6 shrink-0 place-items-center rounded text-muted hover:bg-surface-3 hover:text-critical disabled:cursor-not-allowed disabled:opacity-40"
                      title="Delete note" aria-label="Delete note" @click="emit('delete-note', n.id)">
                      <Icon name="trash" class="h-3.5 w-3.5" />
                    </button>
                  </li>
                </ol>
                <p v-else class="mt-2 text-xs text-ink-2">No notes yet.</p>
              </section>

              <details class="card group">
                <summary class="flex cursor-pointer list-none items-center gap-2 px-4 py-3 text-xs font-medium text-ink-2 hover:text-ink">
                  <Icon name="chevron-right" class="h-3.5 w-3.5 transition-transform group-open:rotate-90" />Technical details
                </summary>
                <div class="space-y-3 border-t border-line px-4 py-3">
                  <dl class="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-xs">
                    <dt class="text-ink-2">Finding</dt><dd class="font-mono">#{{ f.id }} · {{ f.rule }}</dd>
                    <template v-if="f.environment"><dt class="text-ink-2">Environment</dt><dd>{{ f.environment }}</dd></template>
                    <template v-if="f.release"><dt class="text-ink-2">Release</dt><dd class="font-mono">{{ f.release }}</dd></template>
                    <dt class="text-ink-2">Confidence</dt><dd>{{ f.confidence || '—' }}</dd>
                    <dt class="text-ink-2">Framework</dt><dd>{{ f.framework || '—' }}</dd>
                    <dt class="text-ink-2">Location</dt><dd class="break-all font-mono">{{ f.file }}:{{ f.line }}</dd>
                    <dt class="text-ink-2">Input value</dt><dd class="break-all font-mono">{{ f.source_value || '—' }}</dd>
                    <dt class="text-ink-2">First seen</dt><dd>{{ exactDate(f.first_seen) }}</dd>
                    <dt class="text-ink-2">Last seen</dt><dd>{{ exactDate(f.last_seen) }}</dd>
                    <dt class="text-ink-2">Reports</dt><dd class="tabular-nums">{{ f.occurrences }}</dd>
                  </dl>
                  <div v-if="f.stack?.length">
                    <div class="flex items-center justify-between">
                      <p class="text-xs font-medium text-ink-2">Call stack ({{ f.stack.length }} frames)</p>
                      <button type="button" class="inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs text-ink-2 hover:bg-surface-2 hover:text-ink"
                        @click="copyText(f.stack.join('\n'), 'stack')">
                        <Icon :name="copied === 'stack' ? 'check' : 'copy'" class="h-3.5 w-3.5" />{{ copied === 'stack' ? 'Copied' : 'Copy' }}
                      </button>
                    </div>
                    <ol class="mt-1.5 divide-y divide-line rounded-xl border border-line bg-[var(--code-bg)] font-mono text-xs text-[var(--code-ink)]">
                      <li v-for="(frame, i) in f.stack" :key="i" class="flex items-start gap-3 px-3 py-1.5">
                        <span class="w-4 shrink-0 text-right tabular-nums text-[var(--code-muted)]">{{ i + 1 }}</span>
                        <span class="break-all">{{ frame }}</span>
                      </li>
                    </ol>
                  </div>
                </div>
              </details>
            </aside>
          </template>
        </div>
      </div>
    </div>
  </section>
</template>
