<script setup>
import { computed, ref, watch } from 'vue'
import FindingsTable from './FindingsTable.vue'
import Icon from './Icon.vue'
import { SEVERITIES, attemptsOf, rule } from '../format'

// The attack history: every attack vector, as a table like the vulnerabilities one, read by when
// it was last tried. Filtered and sorted here, since the collector sends them all at once. There
// is no status: an attack happened; triage is its vulnerability's.
const props = defineProps({
  attacks: { type: Array, default: () => [] },
  apps: { type: String, default: '' }, // the apps the home's filters narrowed this to, if any
  selectedId: { type: Number, default: null },
  now: { type: Number, default: () => Date.now() },
  showService: { type: Boolean, default: true },
  loaded: { type: Boolean, default: false },
})
const emit = defineEmits(['open-finding', 'clear-apps', 'visible-rows'])

const query = ref('')
const outcome = ref('all') // all | blocked | exploited
// 30 days by default: what the Attacks tiles count.
const WINDOWS = [['24h', '24h', 86400], ['7d', '7d', 7 * 86400], ['30d', '30d', 30 * 86400], ['all', 'All', 0]]
const windowKey = ref('30d')
const sort = ref('last_seen')
const order = ref('desc')
const DESCENDING = ['attacks', 'last_seen', 'first_seen']
const SEV_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]))

// With older attacks out of the default 30 days, the empty table says so.
const emptyText = computed(() =>
  props.attacks.length && windowKey.value === '30d' ? 'No attacks in the last 30 days' : '')

const filtered = computed(() => Boolean(query.value || outcome.value !== 'all' || windowKey.value !== '30d'))

function clear() {
  query.value = ''
  outcome.value = 'all'
  windowKey.value = '30d'
}

function toggleSort(column) {
  if (sort.value === column) order.value = order.value === 'asc' ? 'desc' : 'asc'
  else {
    sort.value = column
    order.value = DESCENDING.includes(column) ? 'desc' : 'asc'
  }
}

// What each column sorts by; ties fall back to the most severe.
const KEYS = {
  severity: (a) => SEV_RANK[a.severity] ?? 9,
  service: (a) => a.service || '',
  rule: (a) => rule(a.rule).label,
  attacks: (a) => a.occurrences || 1,
  path: (a) => a.path || '',
  last_seen: (a) => a.last_seen || '',
  first_seen: (a) => a.first_seen || '',
}

const rows = computed(() => {
  const q = query.value.trim().toLowerCase()
  const span = (WINDOWS.find(([k]) => k === windowKey.value)?.[2] || 0) * 1000
  const list = props.attacks.filter((a) => {
    if (span && props.now - Date.parse(a.last_seen) > span) return false
    // An attack that went both ways shows under both.
    if (outcome.value === 'blocked' && !attemptsOf(a).blocked) return false
    if (outcome.value === 'exploited' && !attemptsOf(a).exploited) return false
    if (q) {
      const hay = `${a.service} ${a.method} ${a.path} ${a.rule} ${rule(a.rule).label} ${a.sink} ${a.source_name} ${a.source_value}`
      if (!hay.toLowerCase().includes(q)) return false
    }
    return true
  })
  const key = KEYS[sort.value] || KEYS.last_seen
  const dir = order.value === 'asc' ? 1 : -1
  const compare = (x, y) => (x < y ? -1 : x > y ? 1 : 0)
  return list.sort((a, b) => dir * compare(key(a), key(b)) || compare(KEYS.severity(a), KEYS.severity(b)))
})

watch(rows, (list) => emit('visible-rows', list), { immediate: true })
</script>

<template>
  <section class="card overflow-hidden">
    <div class="flex flex-wrap items-center gap-2 border-b border-line px-5 py-3.5">
      <label class="relative w-full sm:w-72">
        <Icon name="search" class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-2" />
        <input v-model="query" type="search" placeholder="Search path, rule, payload…" class="input w-full pl-9"
          aria-label="Search attacks" />
      </label>
      <div class="segmented" role="group" aria-label="Outcome">
        <button v-for="[k, label] in [['all', 'All'], ['blocked', 'Blocked'], ['exploited', 'Exploited']]" :key="k"
          type="button" :aria-pressed="outcome === k" @click="outcome = k">{{ label }}</button>
      </div>
      <div class="segmented" role="group" aria-label="Last tried">
        <button v-for="[k, label] in WINDOWS" :key="k" type="button" :aria-pressed="windowKey === k"
          @click="windowKey = k">{{ label }}</button>
      </div>
      <span class="ml-auto text-xs tabular-nums text-ink-2">{{ rows.length }} shown</span>
    </div>

    <div v-if="apps" class="flex flex-wrap items-center gap-2 border-b border-line bg-surface-2 px-5 py-2.5">
      <span class="chip">
        Apps: {{ apps.split(',').join(', ') }}
        <button type="button" class="rounded-full p-0.5 text-ink-2 hover:bg-surface-3 hover:text-ink"
          aria-label="Show every app" @click="emit('clear-apps')">
          <Icon name="x" class="h-3 w-3" />
        </button>
      </span>
    </div>

    <FindingsTable
      variant="attacks"
      :findings="rows"
      :show-service="showService"
      :selectable="false"
      :selected-id="selectedId"
      :sort="sort"
      :order="order"
      :now="now"
      :loaded="loaded || attacks.length > 0"
      :filtered="filtered"
      :empty-text="emptyText"
      @select="(a) => emit('open-finding', a)"
      @sort="toggleSort"
      @clear="clear"
    />
  </section>
</template>
