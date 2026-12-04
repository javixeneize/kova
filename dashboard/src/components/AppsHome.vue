<script setup>
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import CountBoxes from './CountBoxes.vue'
import FilterMenu from './FilterMenu.vue'
import Icon from './Icon.vue'
import StatTile from './StatTile.vue'
import {
  attackBoxes,
  exploitedAttacks,
  severityBoxes,
  SEVERITIES,
  SEVERITY,
  ago,
  appAvatarClass,
  appInitials,
  compact,
  frameworkLabel,
  languageKeyOf,
  languageOf,
  rule,
} from '../format'

const props = defineProps({
  services: { type: Array, default: () => [] },
  loaded: { type: Boolean, default: false },
  now: { type: Number, default: () => Date.now() },
  live: { type: String, default: 'connecting' },
  command: { type: String, default: '' },
})
const emit = defineEmits([
  'open-app',
  'open-all-findings',
  'open-all-attacks',
  'delete-service',
])

const sortBy = ref('severity')
const copied = ref(false)

// The tiles add up the apps the filters leave, so they always describe the list below.
const sum = (key) => scopeApps.value.reduce((n, a) => n + (a[key] || 0), 0)
const totalOpen = computed(() => sum('open'))
const sevTotals = computed(() => Object.fromEntries(SEVERITIES.map((s) => [s, sum(s)])))
const vulnTone = computed(() => {
  const s = sevTotals.value
  if (!totalOpen.value) return 'good'
  if (s.critical) return 'critical'
  if (s.high) return 'serious'
  return 'warning'
})
const attackItems = computed(() =>
  attackBoxes({ exploits: sum('exploits'), blocked: sum('blocked'), attacks: sum('attacks') }),
)
const exploited = computed(() => attackItems.value.find((box) => box.key === 'exploited').value)

const enriched = computed(() =>
  props.services.map((s) => ({
    ...s,
    avatar: appAvatarClass(s.service),
    initials: appInitials(s.service),
    fw: frameworkLabel(s.framework),
    fwKey: String(s.framework || '').trim().toLowerCase(),
    segments: SEVERITIES.map((sev) => ({ sev, n: s[sev] || 0 })).filter((p) => p.n > 0),
    exploited: exploitedAttacks(s),
    // The worst way an attack on it ended: some got through, all were stopped, or none came.
    outcome: exploitedAttacks(s) ? 'exploited' : s.attacks ? 'blocked' : 'none',
  })),
)

// The filters stack: an app shows when it matches every one set. Framework offers the frameworks of
// the language picked (all of them while none is); severity is the worst one the app has open;
// attacks, the worst way an attack on it ended.
const filters = reactive({ environment: '', language: '', framework: '', severity: '', attacks: '' })
const activeFilters = computed(() => Object.values(filters).filter(Boolean).length)
const languageKey = (app) => languageKeyOf(app) || 'other'
const appEnvs = (app) => (Array.isArray(app.environments) && app.environments.length ? app.environments : app.environment ? [app.environment] : [])
// By name, with the apps of no known language last.
const byLabel = ([keyA, a], [keyB, b]) => (keyA === 'other') - (keyB === 'other') || a.localeCompare(b)

function clearFilters() {
  for (const key of Object.keys(filters)) filters[key] = ''
}

// Whether an app passes the filters; `skip` leaves one out, to count what each of its values leaves.
function matches(app, skip = '') {
  if (skip !== 'environment' && filters.environment && !appEnvs(app).includes(filters.environment)) return false
  if (skip !== 'language' && filters.language && languageKey(app) !== filters.language) return false
  if (skip !== 'framework' && filters.framework && app.fwKey !== filters.framework) return false
  if (skip !== 'severity' && filters.severity && (app.worst || 'none') !== filters.severity) return false
  if (skip !== 'attacks' && filters.attacks && app.outcome !== filters.attacks) return false
  return true
}

const environmentOptions = computed(() => {
  const pool = enriched.value.filter((a) => matches(a, 'environment'))
  const all = new Set()
  for (const app of enriched.value) for (const env of appEnvs(app)) all.add(env)
  return [...all]
    .sort((a, b) => a.localeCompare(b))
    .map((env) => ({ value: env, label: env, count: pool.filter((a) => appEnvs(a).includes(env)).length }))
})

const languageOptions = computed(() => {
  const pool = enriched.value.filter((a) => matches(a, 'language'))
  const labels = new Map(enriched.value.map((a) => [languageKey(a), languageOf(a) || 'Other']))
  return [...labels]
    .sort(byLabel)
    .map(([key, label]) => ({ value: key, label, count: pool.filter((a) => languageKey(a) === key).length }))
})
const languageLabel = computed(() => languageOptions.value.find((o) => o.value === filters.language)?.label || '')

// The frameworks of the language picked, or of every language while none is.
const frameworkOptions = computed(() => {
  const pool = enriched.value.filter((a) => matches(a, 'framework'))
  const labels = new Map(
    enriched.value
      .filter((a) => a.fwKey && (!filters.language || languageKey(a) === filters.language))
      .map((a) => [a.fwKey, a.fw]),
  )
  return [...labels]
    .sort(byLabel)
    .map(([key, label]) => ({ value: key, label, count: pool.filter((a) => a.fwKey === key).length }))
})

// Picking another language drops a framework that isn't one of its own.
watch(
  () => filters.language,
  () => {
    if (filters.framework && !frameworkOptions.value.some((o) => o.value === filters.framework)) filters.framework = ''
  },
)

const severityOptions = computed(() => {
  const pool = enriched.value.filter((a) => matches(a, 'severity'))
  const count = (key) => pool.filter((a) => (a.worst || 'none') === key).length
  return [
    ...SEVERITIES.map((s) => ({ value: s, label: SEVERITY[s].label, dot: `sev-fill sev-${s}`, count: count(s) })),
    { value: 'none', label: 'No open vulnerabilities', dot: 'bg-good', count: count('none') },
  ]
})

const OUTCOMES = [
  { value: 'exploited', label: 'Exploited', dot: 'bg-critical' },
  { value: 'blocked', label: 'All blocked', dot: 'bg-good' },
  { value: 'none', label: 'No attacks', dot: 'bg-muted' },
]
const attackOptions = computed(() => {
  const pool = enriched.value.filter((a) => matches(a, 'attacks'))
  return OUTCOMES.map((o) => ({ ...o, count: pool.filter((a) => a.outcome === o.value).length }))
})

const scopeApps = computed(() => enriched.value.filter((a) => matches(a)))

// A tile opens its table on the apps the filters leave (on all of them while none is set).
function openTable(event, patch = {}) {
  if (!activeFilters.value) return emit(event, patch)
  const extra = filters.environment ? { environment: filters.environment } : {}
  if (scopeApps.value.length) emit(event, { ...patch, ...extra, apps: scopeApps.value.map((a) => a.service).join(',') })
}

const filteredApps = computed(() => {
  const copy = [...scopeApps.value]
  if (sortBy.value === 'severity') {
    copy.sort((a, b) => b.critical - a.critical || b.high - a.high || b.medium - a.medium || b.open - a.open)
  } else if (sortBy.value === 'attacks') {
    copy.sort((a, b) => (b.attacks || 0) - (a.attacks || 0) || b.exploited - a.exploited || a.service.localeCompare(b.service))
  } else if (sortBy.value === 'recent') {
    copy.sort((a, b) => (b.last_seen || '').localeCompare(a.last_seen || ''))
  } else {
    copy.sort((a, b) => a.service.localeCompare(b.service))
  }
  return copy
})

let copyTimer = null

async function copyCommand() {
  try {
    await navigator.clipboard.writeText(props.command)
    copied.value = true
    clearTimeout(copyTimer)
    copyTimer = setTimeout(() => (copied.value = false), 1600)
  } catch {
    // no clipboard access
  }
}

onBeforeUnmount(() => clearTimeout(copyTimer))
</script>

<template>
  <div class="space-y-5">
    <!-- Filters that stack on the left, the order on the right; the tiles and the list both follow them -->
    <div v-if="services.length" class="flex flex-wrap items-center justify-between gap-3">
      <h1 class="sr-only">Applications</h1>
      <div class="flex flex-wrap items-center gap-2" role="group" aria-label="Filter applications">
        <FilterMenu v-if="environmentOptions.length" v-model="filters.environment" label="Environment" icon="server"
          heading="Environment" any-label="All environments" :options="environmentOptions" />
        <FilterMenu v-model="filters.language" label="Language" icon="code" heading="Language"
          any-label="All languages" :options="languageOptions" />
        <FilterMenu v-model="filters.framework" label="Framework" icon="layers"
          :heading="languageLabel ? `${languageLabel} frameworks` : 'Framework'"
          any-label="All frameworks" :options="frameworkOptions" />
        <FilterMenu v-model="filters.severity" label="Max severity" icon="shield" heading="Worst open vulnerability"
          any-label="Any severity" :options="severityOptions" />
        <FilterMenu v-model="filters.attacks" label="Attacks" icon="bolt" heading="Worst attack outcome"
          any-label="Any outcome" :options="attackOptions" />
        <button v-if="activeFilters > 1" type="button"
          class="rounded-lg px-2 py-1 text-xs font-medium text-ink-2 transition hover:text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
          @click="clearFilters">
          Clear all
        </button>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="segmented" role="group" aria-label="Sort applications">
          <button
            v-for="[k, label] in [['severity', 'Severity'], ['attacks', 'Most attacked'], ['recent', 'Recent'], ['name', 'A–Z']]"
            :key="k"
            type="button"
            :aria-pressed="sortBy === k"
            @click="sortBy = k"
          >
            {{ label }}
          </button>
        </div>
      </div>
    </div>

    <!-- The same tiles as on an app's page, for the apps the filters leave. The total opens their
         open vulnerabilities; a severity box, only the ones of that severity. -->
    <section v-if="services.length" class="grid gap-4 md:grid-cols-2">
      <StatTile label="Open vulnerabilities" icon="shield" :tone="vulnTone" numberless>
        <CountBoxes :items="severityBoxes(sevTotals, totalOpen)" clickable
          @pick="(key) => openTable('open-all-findings', key === 'total' ? {} : { severity: key })" />
      </StatTile>
      <StatTile label="Attacks" :icon="exploited ? 'bolt' : 'shield-check'" :tone="exploited ? 'critical' : 'good'"
        numberless clickable @click="openTable('open-all-attacks')">
        <CountBoxes :items="attackItems" />
      </StatTile>
    </section>

    <!-- Loading skeletons -->
    <section v-if="!loaded" class="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
      <div v-for="n in 3" :key="n" class="card space-y-4 p-6">
        <div class="flex items-center gap-3">
          <span class="skeleton h-11 w-11 rounded-2xl"></span>
          <div class="flex-1 space-y-2">
            <span class="skeleton block h-4 w-32"></span>
            <span class="skeleton block h-3 w-20"></span>
          </div>
          <span class="skeleton h-9 w-12 rounded-xl"></span>
        </div>
        <span class="skeleton block h-2 w-full rounded-full"></span>
        <div class="flex gap-2">
          <span class="skeleton h-6 w-16 rounded-lg"></span>
          <span class="skeleton h-6 w-16 rounded-lg"></span>
        </div>
      </div>
    </section>

    <!-- Empty onboarding state -->
    <section v-else-if="!services.length" class="card p-10 text-center">
      <img src="/kova-icon.png" alt="Kova" class="brand-logo mx-auto h-14 w-14 rounded-2xl" />
      <h2 class="mt-4 text-lg font-semibold">No applications yet</h2>
      <p class="mx-auto mt-1.5 max-w-md text-sm text-ink-2">
        Run your app with the Kova agent: its card shows up here as soon as requests arrive.
      </p>
      <div class="mx-auto mt-6 flex max-w-2xl items-center gap-2 rounded-2xl bg-[var(--code-bg)] py-2.5 pl-4 pr-2.5 text-left">
        <code class="min-w-0 flex-1 truncate font-mono text-xs text-[var(--code-ink)]">{{ command }}</code>
        <button type="button" class="btn-sm border-white/15 bg-white/10 text-white hover:bg-white/20" @click="copyCommand">
          <Icon :name="copied ? 'check' : 'copy'" class="h-3.5 w-3.5" />{{ copied ? 'Copied' : 'Copy' }}
        </button>
      </div>
    </section>

    <!-- Unified Application Cards Grid -->
    <section v-else class="grid gap-5 md:grid-cols-2 xl:grid-cols-3">
      <h2 class="sr-only">Your applications</h2>
      <article
        v-for="app in filteredApps"
        :key="app.service"
        class="app-card card group relative flex cursor-pointer flex-col overflow-hidden p-5"
        tabindex="0"
        @click="emit('open-app', app.service)"
        @keydown.enter.self.prevent="emit('open-app', app.service)"
      >
        <div class="absolute inset-x-0 top-0 h-1" :class="app.worst ? 'sev-fill sev-' + app.worst : 'bg-good'"></div>

        <div class="flex items-start gap-3.5 pt-1">
          <div class="grid h-11 w-11 shrink-0 place-items-center rounded-2xl text-sm font-bold tracking-tight text-white shadow-sm"
            :class="app.avatar">
            {{ app.initials }}
          </div>
          <div class="min-w-0 flex-1">
            <h3 class="truncate text-base font-semibold tracking-tight group-hover:text-accent-ink">
              {{ app.service }}
            </h3>
            <div class="mt-1 flex flex-wrap items-center gap-1.5 overflow-hidden text-xs text-ink-2">
              <span v-if="languageOf(app)" class="tag shrink-0">{{ languageOf(app) }}</span>
              <span v-if="app.fw" class="tag shrink-0">{{ app.fw }}</span>
              <span v-if="app.environment" class="tag shrink-0 font-medium text-accent-ink">{{ app.environment }}</span>
              <span v-if="app.release" class="tag shrink-0 font-mono" :title="`Release: ${app.release}`">{{ app.release }}</span>
              <span v-if="app.last_seen" class="truncate text-[11px] text-muted" :title="`Active ${ago(app.last_seen, now)}`">
                {{ ago(app.last_seen, now) }}
              </span>
            </div>
          </div>

          <div v-if="app.open > 0" class="shrink-0 text-right">
            <p class="text-2xl font-semibold leading-none tabular-nums">{{ compact(app.open) }}</p>
            <p class="mt-0.5 text-[11px] text-ink-2">open</p>
          </div>
          <span v-else class="tone-good tone-bg inline-flex shrink-0 items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold text-good">
            <Icon name="check-circle" class="tone-icon h-3.5 w-3.5" />Clean
          </span>
        </div>

        <div class="mt-4 flex items-center justify-between gap-2 text-xs text-ink-2">
          <span v-if="app.top_rule" class="flex items-center gap-1.5 truncate" :title="`Top issue: ${rule(app.top_rule).label}`">
            <Icon :name="rule(app.top_rule).icon" class="h-3.5 w-3.5 shrink-0 text-muted" />
            <span class="truncate">Top issue: <strong class="font-medium text-ink">{{ rule(app.top_rule).label }}</strong></span>
          </span>
          <span v-else class="flex items-center gap-1.5 font-medium text-good">
            <Icon name="check-circle" class="h-3.5 w-3.5" />No open vulnerabilities
          </span>
          <span v-if="app.total > 0" class="shrink-0 text-[11px] tabular-nums text-muted">{{ app.total }} total</span>
        </div>

        <div class="mt-3 flex h-2 gap-0.5 overflow-hidden rounded-full bg-surface-2">
          <span
            v-for="seg in app.segments"
            :key="seg.sev"
            class="sev-fill h-full basis-0"
            :class="'sev-' + seg.sev"
            :style="{ flexGrow: seg.n }"
            :title="`${SEVERITY[seg.sev].label}: ${seg.n}`"
          ></span>
          <span v-if="!app.segments.length" class="h-full w-full bg-good/70"></span>
        </div>

        <div class="mb-4 mt-3.5 grid grid-cols-4 gap-1.5">
          <div
            v-for="sev in SEVERITIES"
            :key="sev"
            class="flex flex-col items-center rounded-xl border border-line bg-surface-2 px-2 py-1.5 text-center"
            :class="{ 'opacity-45': !(app[sev] || 0) }"
          >
            <span class="text-[10px] font-medium uppercase tracking-wide text-ink-2">{{ SEVERITY[sev].label.slice(0, 4) }}</span>
            <span class="mt-0.5 flex items-center gap-1 text-sm font-semibold tabular-nums">
              <span v-if="app[sev]" class="sev-fill h-1.5 w-1.5 rounded-full" :class="'sev-' + sev"></span>
              {{ app[sev] || 0 }}
            </span>
          </div>
        </div>

        <div class="mt-auto flex items-center justify-between gap-2 border-t border-line pt-3">
          <!-- The attacks on it, as the Attacks tile counts them: the ones that got through, then the stopped ones -->
          <button
            v-if="app.attacks > 0 || app.blocked > 0"
            type="button"
            class="inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-xs font-medium tabular-nums transition hover:bg-surface-2"
            :title="`Open the attacks on ${app.service}`"
            @click.stop="emit('open-app', { service: app.service, view: 'attacks' })"
          >
            <Icon :name="app.exploited ? 'bolt' : 'shield-check'" class="h-3.5 w-3.5 shrink-0"
              :class="app.exploited ? 'text-critical' : 'text-good'" />
            <span v-if="app.exploited" class="text-critical">{{ compact(app.exploited) }} exploited</span>
            <span v-if="app.exploited && app.blocked" class="text-muted" aria-hidden="true">·</span>
            <span v-if="app.blocked" class="text-good">{{ compact(app.blocked) }} blocked</span>
          </button>
          <span v-else class="inline-flex items-center gap-1.5 text-xs text-muted">
            <Icon name="shield-check" class="h-3.5 w-3.5 text-good" />No runtime attacks
          </span>

          <div class="flex items-center gap-1.5">
            <button
              type="button"
              class="grid h-7 w-7 place-items-center rounded-lg text-muted opacity-0 transition hover:bg-surface-2 hover:text-critical focus-visible:opacity-100 group-hover:opacity-100"
              :title="`Delete all data for ${app.service}`"
              :aria-label="`Delete all data for ${app.service}`"
              @click.stop="emit('delete-service', app.service)"
            >
              <Icon name="trash" class="h-3.5 w-3.5" />
            </button>
            <span class="inline-flex items-center gap-1 text-xs font-semibold text-accent-ink">
              Open<Icon name="arrow-right" class="h-3.5 w-3.5 transition group-hover:translate-x-0.5" />
            </span>
          </div>
        </div>
      </article>

      <!-- No match card when searching -->
      <div v-if="!filteredApps.length" class="card col-span-full p-10 text-center">
        <p class="font-medium">No applications match these filters</p>
        <button type="button" class="btn mt-3" @click="clearFilters">Clear the filters</button>
      </div>
    </section>
  </div>
</template>
