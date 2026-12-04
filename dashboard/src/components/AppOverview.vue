<script setup>
import { computed } from 'vue'
import ActivityChart from './ActivityChart.vue'
import AttackCount from './AttackCount.vue'
import CountBoxes from './CountBoxes.vue'
import Icon from './Icon.vue'
import SeverityChip from './SeverityChip.vue'
import StatTile from './StatTile.vue'
import {
  attackBoxes,
  attacksOnVulnerability,
  severityBoxes,
  appAvatarClass,
  appInitials,
  compact,
  frameworkLabel,
  languageOf,
  methodClass,
  rule,
} from '../format'

// One app at a glance: how vulnerable it is, how it is being attacked and how much of it is
// exposed; then its attacks over time, beside the open vulnerabilities, most severe first.
const props = defineProps({
  service: { type: String, required: true },
  app: { type: Object, default: null }, // this app's row in /api/summary
  map: { type: Object, default: null }, // /api/map for this app
  activity: { type: Object, default: null },
  findings: { type: Array, default: () => [] }, // its most severe open vulnerabilities
  windowKey: { type: String, default: '30d' },
  now: { type: Number, default: () => Date.now() },
  selectedId: { type: Number, default: null },
})
const emit = defineEmits(['go', 'drill', 'window', 'open-finding'])

const appMap = computed(() => (props.map?.service === props.service ? props.map : null))

const vulnTone = computed(() => {
  const a = props.app
  if (!a?.open) return 'good'
  if (a.critical) return 'critical'
  if (a.high) return 'serious'
  return 'warning'
})
const attackItems = computed(() => attackBoxes(props.app || {}))
const exploited = computed(() => attackItems.value.find((box) => box.key === 'exploited').value)
// The endpoints no request has run are only worth a word when route discovery is active.
const tracked = computed(() => appMap.value?.stats?.executed != null
  && (appMap.value?.endpoints || []).some((ep) => ep.discovered))
const surfaceHint = computed(() => {
  const s = appMap.value?.stats
  if (!s) return 'Mapping exposed routes…'
  if (!tracked.value) return `${compact(s.vulnerable)} vulnerable · ${compact(s.exploited)} attacked`
  return s.not_executed ? `${compact(s.executed)} executed · ${compact(s.not_executed)} not executed`
    : `${compact(s.executed)} executed`
})
</script>

<template>
  <div class="space-y-4">
    <!-- What this app is -->
    <section class="flex min-w-0 items-center gap-3.5">
      <span
        class="grid h-12 w-12 shrink-0 place-items-center rounded-2xl text-sm font-bold text-white shadow-sm"
        :class="appAvatarClass(service)"
      >{{ appInitials(service) }}</span>
      <div class="flex min-w-0 flex-wrap items-center gap-2">
        <h1 class="truncate text-2xl font-semibold tracking-tight">{{ service }}</h1>
        <span v-if="languageOf(app)" class="tag shrink-0">{{ languageOf(app) }}</span>
        <span v-if="app?.framework" class="tag shrink-0">{{ frameworkLabel(app.framework) }}</span>
        <span v-if="app?.environment" class="tag shrink-0 font-medium text-accent-ink">{{ app.environment }}</span>
        <span v-if="app?.release" class="tag shrink-0 font-mono" :title="`Release: ${app.release}`">{{ app.release }}</span>
      </div>
    </section>

    <!-- How vulnerable, how attacked, how exposed. Each count sits in one row with its total; the
         total opens every open vulnerability, a severity only the ones of that severity. -->
    <section class="grid gap-4 md:grid-cols-2 lg:grid-cols-5">
      <StatTile label="Open vulnerabilities" icon="shield" :tone="vulnTone" numberless class="lg:col-span-2">
        <CountBoxes :items="severityBoxes(app, app?.open)" clickable
          @pick="(key) => emit('drill', key === 'total' ? { status: 'open' } : { severity: key, status: 'open' })" />
      </StatTile>
      <StatTile label="Attacks" :icon="exploited ? 'bolt' : 'shield-check'" :tone="exploited ? 'critical' : 'good'"
        numberless clickable class="lg:col-span-2" @click="emit('go', 'attacks')">
        <CountBoxes :items="attackItems" />
      </StatTile>
      <StatTile
        label="Endpoints"
        :value="appMap ? compact(appMap.stats.endpoints) : null"
        :hint="surfaceHint"
        icon="list"
        tone="accent"
        clickable
        class="md:col-span-2 lg:col-span-1"
        @click="emit('go', 'endpoints')"
      />
    </section>

    <!-- Attacks over time, beside what to fix first -->
    <section class="grid gap-4 lg:grid-cols-2">
      <div class="card min-w-0 p-4">
        <ActivityChart :activity="activity" :window-key="windowKey" @window="(w) => emit('window', w)" />
      </div>

      <section class="card min-w-0 overflow-hidden">
        <div class="flex items-center justify-between gap-2 px-4 pb-3 pt-4">
          <h2 class="text-sm font-semibold">Open vulnerabilities</h2>
          <button v-if="app?.open" type="button"
            class="inline-flex items-center gap-1 rounded-lg text-xs font-medium text-accent-ink hover:underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
            @click="emit('drill', { status: 'open' })">
            View all {{ compact(app.open) }}<Icon name="arrow-right" class="h-3.5 w-3.5" />
          </button>
        </div>
        <div v-if="findings.length" class="overflow-x-auto">
          <!-- Fixed columns, so a long finding or path shortens instead of pushing the table wider -->
          <table class="w-full table-fixed text-left text-sm">
            <thead class="border-y border-line bg-surface-2 text-xs text-ink-2">
              <tr>
                <th class="w-[6.75rem] py-2 pl-4 pr-2 font-medium">Severity</th>
                <th class="px-2 py-2 font-medium">Finding</th>
                <th class="w-[6.75rem] px-2 py-2 font-medium">Attacks</th>
                <th class="hidden py-2 pl-2 pr-4 font-medium xl:table-cell">Endpoint</th>
              </tr>
            </thead>
            <tbody>
              <tr
                v-for="f in findings"
                :key="f.id"
                tabindex="0"
                class="cursor-pointer border-b border-line outline-none transition last:border-0 focus-visible:bg-surface-2"
                :class="f.id === selectedId ? 'bg-accent-soft' : 'hover:bg-surface-2'"
                @click="emit('open-finding', f)"
                @keydown.enter.prevent="emit('open-finding', f)"
              >
                <td class="py-2.5 pl-4 pr-2"><SeverityChip :severity="f.severity" /></td>
                <td class="px-2 py-2.5">
                  <span class="flex min-w-0 items-center gap-2 font-medium">
                    <Icon :name="rule(f.rule).icon" class="h-4 w-4 shrink-0 text-ink-2" />
                    <span class="truncate">{{ rule(f.rule).label }}</span>
                  </span>
                </td>
                <td class="overflow-hidden whitespace-nowrap px-2 py-2.5">
                  <AttackCount :exploited="attacksOnVulnerability(f).exploited"
                    :blocked="attacksOnVulnerability(f).blocked" brief />
                </td>
                <td class="hidden py-2.5 pl-2 pr-4 xl:table-cell">
                  <span class="flex min-w-0 items-center gap-1.5">
                    <span class="tag shrink-0 font-mono font-semibold" :class="methodClass(f.method)">{{ f.method }}</span>
                    <span class="min-w-0 truncate font-mono text-xs" :title="`${f.method} ${f.path}`">{{ f.path }}</span>
                  </span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p v-else class="border-t border-line px-4 py-10 text-center text-sm text-ink-2">No open vulnerabilities</p>
      </section>
    </section>
  </div>
</template>
