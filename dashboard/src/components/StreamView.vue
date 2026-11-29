<script setup>
import { computed, ref } from 'vue'
import Icon from './Icon.vue'
import { SEVERITY, ago, exactDate, methodClass, origin, rule } from '../format'

const props = defineProps({
  reports: { type: Array, default: () => [] },
  range: { type: String, default: 'live' },
  loading: { type: Boolean, default: false },
  paused: { type: Boolean, default: false },
  buffered: { type: Number, default: 0 },
  now: { type: Number, default: () => Date.now() },
  live: { type: String, default: 'connecting' },
  showService: { type: Boolean, default: true },
})
const emit = defineEmits(['open', 'toggle-pause', 'range', 'clear'])

const RANGES = [
  { key: 'live', label: 'From now' },
  { key: '15m', label: '15m' },
  { key: '1h', label: '1h' },
  { key: '24h', label: '24h' },
  { key: '7d', label: '7d' },
]

const filterKind = ref('all')
const search = ref('')

const STATE = { live: 'Listening', connecting: 'Connecting', reconnecting: 'Reconnecting' }
const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const exact = (iso) => {
  if (!iso) return ''
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? String(iso) : clock.format(d)
}

const rangeLabel = computed(() => RANGES.find((r) => r.key === props.range)?.label || props.range)

const visible = computed(() => {
  const q = search.value.trim().toLowerCase()
  return props.reports.filter((r) => {
    if (filterKind.value === 'exploit' && r.kind !== 'exploit') return false
    if (filterKind.value === 'blocked' && !r.blocked) return false
    if (filterKind.value === 'vulnerable' && r.kind !== 'vulnerable') return false
    if (q) {
      const hay = `${r.rule} ${rule(r.rule).label} ${r.method} ${r.path} ${r.service} ${r.source?.name || ''}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
})
</script>

<template>
  <section class="card overflow-hidden">
    <div class="flex flex-wrap items-center gap-3 border-b border-line px-5 py-4">
      <div class="flex items-center gap-2.5">
        <span class="live-dot" :class="{ waiting: live === 'connecting' || paused, lost: live === 'reconnecting' }" aria-hidden="true"></span>
        <h2 class="text-sm font-semibold">Live stream</h2>
        <span class="tag">{{ paused ? 'Paused' : STATE[live] || live }}</span>
      </div>

      <!-- Time window selector: defaults to 'From now' (live tail) -->
      <div class="segmented" role="group" aria-label="Time range">
        <button
          v-for="r in RANGES"
          :key="r.key"
          type="button"
          :aria-pressed="range === r.key"
          @click="emit('range', r.key)"
        >{{ r.label }}</button>
      </div>

      <label class="relative ml-auto w-full sm:w-56">
        <Icon name="search" class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-2" />
        <input v-model="search" type="search" placeholder="Filter by rule, path, param…" aria-label="Filter stream events" class="input h-8 w-full pl-9 text-xs" />
      </label>

      <div class="segmented" role="group" aria-label="Filter stream by kind">
        <button v-for="[k, label] in [['all', 'All'], ['exploit', 'Exploits'], ['blocked', 'Blocked'], ['vulnerable', 'Vulnerable']]"
          :key="k" type="button" :aria-pressed="filterKind === k" @click="filterKind = k">
          {{ label }}
        </button>
      </div>

      <div class="flex items-center gap-1.5">
        <button type="button" class="btn-sm" @click="emit('toggle-pause')">
          <Icon :name="paused ? 'play' : 'pause'" class="h-3.5 w-3.5" />
          {{ paused ? (buffered ? `Resume (${buffered})` : 'Resume') : 'Pause' }}
        </button>
        <button v-if="reports.length" type="button" class="btn-sm text-ink-2 hover:text-ink" title="Clear stream list"
          @click="emit('clear')">
          Clear
        </button>
      </div>
    </div>

    <div v-if="loading" class="space-y-3 p-5">
      <div v-for="n in 4" :key="n" class="flex items-center gap-3">
        <span class="skeleton h-4 w-4 rounded-full"></span>
        <span class="skeleton h-4 flex-1"></span>
        <span class="skeleton h-4 w-24"></span>
      </div>
    </div>

    <TransitionGroup v-else-if="visible.length" name="feed" tag="div" class="divide-y divide-line">
      <button
        v-for="r in visible"
        :key="r.id"
        type="button"
        class="flex w-full items-center gap-3 px-5 py-3 text-left text-sm transition hover:bg-surface-2 focus-visible:bg-surface-2 focus-visible:outline-none"
        @click="emit('open', r.finding_id)"
      >
        <Icon :name="SEVERITY[r.severity]?.icon || 'circle-alert'" class="sev-icon h-4 w-4 shrink-0" :class="'sev-' + r.severity" />
        <div class="min-w-0 flex-1">
          <div class="flex flex-wrap items-center gap-2">
            <span class="font-medium">{{ rule(r.rule).label }}</span>
            <span v-if="r.kind === 'exploit'" class="inline-flex items-center gap-1 text-xs font-medium text-critical">
              <Icon name="bolt" class="h-3.5 w-3.5" />Attack
            </span>
            <span v-else class="text-xs text-ink-2">Vulnerable</span>
            <span v-if="r.blocked" class="tone-good tone-bg inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-semibold">
              <Icon name="shield-check" class="tone-icon h-3 w-3" />Blocked
            </span>
          </div>
          <div class="mt-1 flex flex-wrap items-center gap-2 font-mono text-xs text-ink-2">
            <span class="tag font-semibold" :class="methodClass(r.method)">{{ r.method }}</span>
            <span class="truncate">{{ r.path }}</span>
            <span v-if="r.source?.name" class="text-[11px]">· {{ origin(r.source.origin) }} <code>{{ r.source.name }}</code></span>
            <span v-if="showService" class="text-[11px] text-muted">· {{ r.service }}</span>
          </div>
        </div>
        <time class="shrink-0 font-mono text-xs tabular-nums text-ink-2" :datetime="r.at" :title="exactDate(r.at)">
          {{ exact(r.at) }} · {{ ago(r.at, now) }}
        </time>
      </button>
    </TransitionGroup>

    <div v-else class="px-6 py-16 text-center">
      <span class="mx-auto grid h-12 w-12 place-items-center rounded-2xl bg-surface-2 text-accent-ink">
        <Icon name="radio" class="h-5 w-5" />
      </span>
      <template v-if="paused && !reports.length">
        <p class="mt-3.5 text-sm font-medium">Stream is paused</p>
        <p class="mx-auto mt-1 max-w-md text-xs text-ink-2">
          {{ buffered ? `${buffered} event${buffered === 1 ? '' : 's'} queued.` : 'New incoming reports are buffered until you resume.' }}
        </p>
        <button type="button" class="btn-sm mt-4" @click="emit('toggle-pause')">
          <Icon name="play" class="h-3.5 w-3.5" />{{ buffered ? `Resume (${buffered})` : 'Resume' }}
        </button>
      </template>
      <template v-else-if="range === 'live' && !reports.length">
        <p class="mt-3.5 text-sm font-medium">Listening for new events…</p>
        <p class="mx-auto mt-1 max-w-md text-xs text-ink-2">
          Incoming reports from active agents will appear here live starting from right now. Want to see past activity instead?
        </p>
        <div class="mt-4 flex flex-wrap items-center justify-center gap-2">
          <button type="button" class="btn-sm" @click="emit('range', '15m')">Last 15m</button>
          <button type="button" class="btn-sm" @click="emit('range', '1h')">Last 1h</button>
          <button type="button" class="btn-sm" @click="emit('range', '24h')">Last 24h</button>
          <button type="button" class="btn-sm" @click="emit('range', '7d')">Last 7d</button>
        </div>
      </template>
      <template v-else-if="reports.length">
        <p class="mt-3 text-sm font-medium">No events match your current filter</p>
        <button type="button" class="btn-sm mt-3" @click="filterKind = 'all'; search = ''">Clear stream filters</button>
      </template>
      <template v-else>
        <p class="mt-3 text-sm font-medium">No events in the last {{ rangeLabel }}</p>
      </template>
    </div>
  </section>
</template>
