<script setup>
import { computed, ref } from 'vue'
import Icon from './Icon.vue'
import { SEVERITIES, SEVERITY, ago, compact, endpointAttacks, exactDate, methodClass } from '../format'

// Every route of the app as a table: how often requests ran it, what is open on it and how it was
// attacked. A row with findings opens them in the Vulnerabilities table.
const props = defineProps({
  map: { type: Object, default: null },
  loading: { type: Boolean, default: false },
  now: { type: Number, default: () => Date.now() },
})
const emit = defineEmits(['filter-path'])

const STATUS = [['all', 'All'], ['attacked', 'Attacked'], ['vulnerable', 'Vulnerable'], ['clean', 'Clean']]
const RUN = [['all', 'All'], ['executed', 'Executed'], ['not-executed', 'Not executed']]
const DESCENDING = ['hits', 'open', 'attacks', 'last_exercised']
const SEV_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]))

const query = ref('')
const statusFilter = ref('all')
const runFilter = ref('all')
const sort = ref('endpoint')
const order = ref('asc')

// The agent sends the app's routes when it starts, and counts the requests each one serves. An app
// last run with an older agent has neither: its endpoints are only the ones with findings, so there
// is no coverage to show and no requests to count, and those columns stay out.
const endpoints = computed(() => props.map?.endpoints || [])
const tracked = computed(() => props.map?.stats?.executed != null && endpoints.value.some((ep) => ep.discovered))
const counted = computed(() => tracked.value || endpoints.value.some((ep) => ep.hits > 0 || ep.last_hit))
const COLUMNS = computed(() => [
  { key: 'endpoint', label: 'Endpoint' },
  ...(counted.value ? [{ key: 'hits', label: 'Requests', title: 'How many requests ran this endpoint' }] : []),
  { key: 'open', label: 'Vulnerabilities' },
  { key: 'attacks', label: 'Attacks' },
  { key: 'last_exercised', label: 'Last exercised', cls: 'hidden md:table-cell', title: 'When a request last ran this endpoint' },
])
const coverage = computed(() => {
  const s = props.map?.stats
  if (!tracked.value || !s?.endpoints) return null
  return { executed: s.executed, total: s.endpoints, pct: Math.round((s.executed / s.endpoints) * 100) }
})
const notRun = (ep) => tracked.value && !ep.executed
const attacksOn = endpointAttacks
const hasFindings = (ep) => (ep.findings?.length || 0) > 0
// Its last counted request or its last report, the later one (a collector from before sends only the first).
const lastExercised = (ep) => ep.last_exercised ?? ep.last_hit

// What each column sorts by: more requests, more open (the worst first among equals), more attacks.
const KEYS = {
  endpoint: (ep) => `${ep.path} ${ep.method}`,
  hits: (ep) => (notRun(ep) ? -1 : ep.hits || 0),
  open: (ep) => (ep.open || 0) * 10 + (ep.worst ? 4 - (SEV_RANK[ep.worst] ?? 4) : 0),
  attacks: (ep) => attacksOn(ep).total,
  last_exercised: (ep) => lastExercised(ep) || '',
}

function toggleSort(key) {
  if (sort.value === key) order.value = order.value === 'asc' ? 'desc' : 'asc'
  else {
    sort.value = key
    order.value = DESCENDING.includes(key) ? 'desc' : 'asc'
  }
}

function sortIcon(key) {
  if (sort.value !== key) return 'arrow-up-down'
  return order.value === 'desc' ? 'chevron-down' : 'chevron-up'
}

const rows = computed(() => {
  const q = query.value.trim().toLowerCase()
  const list = endpoints.value.filter((ep) => {
    if (statusFilter.value === 'attacked' && !attacksOn(ep).total) return false
    if (statusFilter.value === 'vulnerable' && !ep.open) return false
    // Clean means a request ran it and nothing was found, not that nothing ran it.
    if (statusFilter.value === 'clean' && (ep.open > 0 || notRun(ep))) return false
    if (runFilter.value === 'executed' && notRun(ep)) return false
    if (runFilter.value === 'not-executed' && !notRun(ep)) return false
    if (q) {
      const hay = `${ep.method} ${ep.path} ${(ep.sinks || []).join(' ')} ${(ep.rules || []).join(' ')}`
      if (!hay.toLowerCase().includes(q)) return false
    }
    return true
  })
  const key = KEYS[sort.value] || KEYS.endpoint
  const dir = order.value === 'asc' ? 1 : -1
  const compare = (x, y) => (x < y ? -1 : x > y ? 1 : 0)
  return list.sort((a, b) => dir * compare(key(a), key(b)) || compare(KEYS.endpoint(a), KEYS.endpoint(b)))
})

const filtered = computed(() => Boolean(query.value || statusFilter.value !== 'all' || runFilter.value !== 'all'))

function clear() {
  query.value = ''
  statusFilter.value = 'all'
  runFilter.value = 'all'
}

function open(ep) {
  if (hasFindings(ep)) emit('filter-path', { path: ep.search_path || ep.path, hasOpen: ep.open > 0 })
}
</script>

<template>
  <section class="card overflow-hidden">
    <div class="flex flex-wrap items-center gap-2 border-b border-line px-5 py-3.5">
      <label class="relative w-full sm:w-64">
        <Icon name="search" class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-2" />
        <input v-model="query" type="search" placeholder="Search path or sink…" class="input w-full pl-9"
          aria-label="Search endpoints" />
      </label>
      <div class="segmented" role="group" aria-label="Findings">
        <button v-for="[k, label] in STATUS" :key="k" type="button" :aria-pressed="statusFilter === k"
          @click="statusFilter = k">{{ label }}</button>
      </div>
      <div v-if="tracked" class="segmented" role="group" aria-label="Execution">
        <button v-for="[k, label] in RUN" :key="k" type="button" :aria-pressed="runFilter === k"
          @click="runFilter = k">{{ label }}</button>
      </div>
      <div class="ml-auto flex items-center gap-4 text-xs text-ink-2">
        <!-- How much of the app requests have run: the agent only checks code that a request reaches -->
        <span v-if="coverage" class="inline-flex items-center gap-2 tabular-nums" role="img"
          :aria-label="`${coverage.pct}% of the endpoints executed`">
          <span class="h-1.5 w-20 overflow-hidden rounded-full bg-surface-3">
            <span class="block h-full rounded-full bg-gradient-to-r from-[var(--accent)] to-[var(--accent-2)]"
              :style="{ width: `${coverage.pct}%` }"></span>
          </span>
          <span><strong class="text-ink">{{ compact(coverage.executed) }}</strong> of {{ compact(coverage.total) }} executed</span>
        </span>
        <span class="tabular-nums">{{ rows.length }} shown</span>
      </div>
    </div>

    <div v-if="loading && !map" class="space-y-2 p-4">
      <span v-for="n in 4" :key="n" class="skeleton block h-10 w-full rounded-xl"></span>
    </div>

    <div v-else-if="!rows.length" class="px-6 py-14 text-center">
      <span class="mx-auto grid h-10 w-10 place-items-center rounded-2xl bg-surface-2 text-ink-2">
        <Icon name="network" class="h-5 w-5" />
      </span>
      <p class="mt-3 text-sm font-medium">{{ filtered ? 'No endpoints match these filters' : 'No endpoints yet' }}</p>
      <button v-if="filtered" type="button" class="btn mt-4" @click="clear">Clear filters</button>
    </div>

    <div v-else class="overflow-x-auto">
      <table class="w-full text-left text-sm">
        <thead class="border-b border-line bg-surface-2 text-xs text-ink-2">
          <tr>
            <th v-for="(c, i) in COLUMNS" :key="c.key" class="whitespace-nowrap py-2.5 font-medium"
              :class="[c.cls, i === 0 ? 'pl-5 pr-3' : i === COLUMNS.length - 1 ? 'pl-3 pr-5' : 'px-3']">
              <button type="button" class="inline-flex items-center gap-1 hover:text-ink" :title="c.title"
                @click="toggleSort(c.key)">
                {{ c.label }}
                <Icon :name="sortIcon(c.key)" class="h-3.5 w-3.5" :class="sort === c.key ? 'text-accent-ink' : 'opacity-40'" />
              </button>
            </th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="ep in rows"
            :key="ep.method + ' ' + ep.path"
            class="border-b border-line outline-none transition last:border-0"
            :class="hasFindings(ep) ? 'cursor-pointer hover:bg-surface-2 focus-visible:bg-surface-2' : ''"
            :tabindex="hasFindings(ep) ? 0 : undefined"
            :title="hasFindings(ep) ? 'Show its vulnerabilities' : undefined"
            @click="open(ep)"
            @keydown.enter.prevent="open(ep)"
          >
            <td class="py-3 pl-5 pr-3">
              <span class="flex min-w-0 items-center gap-2">
                <span class="tag shrink-0 font-mono font-semibold" :class="methodClass(ep.method)">{{ ep.method }}</span>
                <span class="max-w-[20rem] truncate font-mono text-xs font-medium" :class="notRun(ep) ? 'text-ink-2' : 'text-ink'"
                  :title="`${ep.method} ${ep.path}`">{{ ep.path }}</span>
              </span>
            </td>
            <td v-if="counted" class="whitespace-nowrap px-3 py-3 text-xs tabular-nums">
              <span v-if="notRun(ep)" class="rounded-full border border-dashed border-line px-2 py-0.5 font-medium text-ink-2"
                title="No request has run this endpoint yet">Not executed</span>
              <span v-else-if="ep.hits" class="font-medium">{{ compact(ep.hits) }}</span>
              <span v-else class="text-muted">—</span>
            </td>
            <td class="whitespace-nowrap px-3 py-3 text-xs">
              <span v-if="ep.open" class="inline-flex items-center gap-1.5 font-medium tabular-nums"
                :title="`Most severe: ${SEVERITY[ep.worst]?.label || ep.worst}`">
                <span class="sev-fill h-2 w-2 rounded-full" :class="'sev-' + ep.worst"></span>{{ compact(ep.open) }}
              </span>
              <span v-else class="text-muted">—</span>
            </td>
            <td class="whitespace-nowrap px-3 py-3 text-xs font-medium tabular-nums">
              <template v-if="attacksOn(ep).total">
                <span v-if="attacksOn(ep).exploited" class="inline-flex items-center gap-1 text-critical">
                  <Icon name="bolt" class="h-3.5 w-3.5" />{{ compact(attacksOn(ep).exploited) }} exploited
                </span>
                <span v-if="attacksOn(ep).exploited && attacksOn(ep).blocked" class="mx-1.5 text-muted" aria-hidden="true">·</span>
                <span v-if="attacksOn(ep).blocked" class="inline-flex items-center gap-1 text-good">
                  <Icon name="shield-check" class="h-3.5 w-3.5" />{{ compact(attacksOn(ep).blocked) }} blocked
                </span>
              </template>
              <span v-else class="font-normal text-muted">—</span>
            </td>
            <td class="hidden whitespace-nowrap py-3 pl-3 pr-5 text-xs tabular-nums text-ink-2 md:table-cell"
              :title="lastExercised(ep) ? exactDate(lastExercised(ep)) : undefined">
              {{ lastExercised(ep) ? ago(lastExercised(ep), now) : '—' }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
  </section>
</template>
