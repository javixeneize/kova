<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import Icon from './Icon.vue'
import { bucketLabel, compact, niceTicks, windowLabel } from '../format'

// Attacks over time: each bar is the attempts in that bucket, the ones that got through and the
// ones the agent blocked.
const props = defineProps({
  activity: { type: Object, default: null }, // /api/activity: reports per bucket
  windowKey: { type: String, default: '30d' },
})
const emit = defineEmits(['window'])

const WINDOWS = [
  { key: 'auto', label: 'Auto' },
  { key: '1h', label: '1h' },
  { key: '24h', label: '24h' },
  { key: '7d', label: '7d' },
  { key: '30d', label: '30d' },
]

// Stacked columns, two series in categorical order. Thin marks, a 2px surface gap between
// segments, 4px rounded tops, hairline grid; each column is its own hover and focus target.
const HEIGHT = 216
const PAD = { top: 12, right: 24, bottom: 28, left: 36 }
const PLOT_H = HEIGHT - PAD.top - PAD.bottom
const SERIES = [
  { key: 'through', label: 'Exploited', color: 'var(--critical)' },
  { key: 'blocked', label: 'Blocked', color: 'var(--good)' },
]

const root = ref(null)
const width = ref(640)
const hover = ref(-1)
const view = ref('chart')
let observer = null

onMounted(() => {
  observer = new ResizeObserver(([entry]) => {
    if (entry.contentRect.width > 0) width.value = Math.max(280, Math.floor(entry.contentRect.width))
  })
  if (root.value) observer.observe(root.value)
})
onBeforeUnmount(() => observer?.disconnect())

const source = computed(() => props.activity)
// Every exploit is either blocked or got through; the collector counts exploits and blocked ones.
const buckets = computed(() => {
  const raw = source.value?.buckets ?? []
  return raw.map((b) => ({ start: b.start, blocked: b.blocked, through: Math.max(0, b.exploit - b.blocked) }))
})
const step = computed(() => source.value?.step ?? 86400)
const totalOf = (b) => SERIES.reduce((n, s) => n + b[s.key], 0)
const ticks = computed(() => niceTicks(Math.max(0, ...buckets.value.map(totalOf))))
const top = computed(() => ticks.value[ticks.value.length - 1] || 1)
const plotW = computed(() => width.value - PAD.left - PAD.right)
const band = computed(() => plotW.value / Math.max(1, buckets.value.length))
const barW = computed(() => Math.max(4, Math.min(24, band.value * 0.6)))
const y = (value) => PAD.top + PLOT_H - (value / top.value) * PLOT_H
const empty = computed(() => buckets.value.every((b) => totalOf(b) === 0))
const filled = computed(() => buckets.value.filter((b) => totalOf(b) > 0))
// The legend's counts: the window's totals.
const sums = computed(() => {
  return Object.fromEntries(SERIES.map((s) => [s.key, buckets.value.reduce((n, b) => n + b[s.key], 0)]))
})
const total = computed(() => Object.values(sums.value).reduce((a, b) => a + b, 0))

function roundedTop(x, yTop, w, h, r) {
  const radius = Math.min(r, h, w / 2)
  const yBottom = yTop + h
  return `M${x},${yBottom}V${yTop + radius}Q${x},${yTop} ${x + radius},${yTop}H${x + w - radius}` +
    `Q${x + w},${yTop} ${x + w},${yTop + radius}V${yBottom}Z`
}

const bars = computed(() =>
  buckets.value.map((bucket, i) => {
    const x = PAD.left + i * band.value + (band.value - barW.value) / 2
    const parts = SERIES.filter((s) => bucket[s.key] > 0)
    let base = 0
    const segments = parts.map((s, j) => {
      const rawBottom = y(base)
      const yTop = y(base + bucket[s.key])
      const gap = j > 0 ? Math.min(2, Math.max(0, rawBottom - yTop - 1)) : 0
      const yBottom = rawBottom - gap
      const h = Math.max(1, yBottom - yTop)
      base += bucket[s.key]
      const d = j === parts.length - 1
        ? roundedTop(x, yBottom - h, barW.value, h, 4)
        : `M${x},${yBottom - h}h${barW.value}v${h}h${-barW.value}Z`
      return { key: s.key, color: s.color, d }
    })
    return { i, x, bucket, segments }
  }),
)

const xLabels = computed(() => {
  const every = Math.max(1, Math.ceil(buckets.value.length / Math.max(1, Math.floor(plotW.value / 64))))
  return buckets.value
    .map((b, i) => ({ i, x: PAD.left + (i + 0.5) * band.value, text: bucketLabel(b.start, step.value) }))
    .filter((label) => label.i % every === 0)
})

const tip = computed(() => {
  const bar = bars.value[hover.value]
  if (!bar) return null
  const center = bar.x + barW.value / 2
  return { left: Math.min(Math.max(center, 100), width.value - 100), bucket: bar.bucket }
})

const range = (b) => `${bucketLabel(b.start, step.value)} – ${bucketLabel(b.start + step.value, step.value)}`
const describe = (b) => `${range(b)}: ${SERIES.map((s) => `${b[s.key]} ${s.label.toLowerCase()}`).join(', ')}`
</script>

<template>
  <div>
    <!-- The title with its legend under it; the window and the chart/table switch on the right -->
    <div class="flex flex-wrap items-start justify-between gap-3">
      <div>
        <slot name="title">
          <h2 class="text-sm font-semibold">Attacks</h2>
        </slot>
        <ul class="mt-1.5 flex items-center gap-4 text-xs text-ink-2">
          <li v-for="s in SERIES" :key="s.key" class="flex items-center gap-1.5">
            <span class="h-2.5 w-2.5 rounded-[3px]" :style="{ background: s.color }"></span>
            {{ s.label }}
            <span class="font-semibold tabular-nums text-ink">{{ compact(sums[s.key]) }}</span>
          </li>
        </ul>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="segmented" role="group" aria-label="Time window">
          <button
            v-for="w in WINDOWS"
            :key="w.key"
            type="button"
            :aria-pressed="windowKey === w.key"
            @click="emit('window', w.key)"
          >{{ w.label }}</button>
        </div>
        <div class="segmented" role="group" aria-label="View">
          <button type="button" title="Chart" aria-label="Chart" :aria-pressed="view === 'chart'" @click="view = 'chart'">
            <Icon name="chart" class="h-4 w-4" />
          </button>
          <button type="button" title="Table" aria-label="Table" :aria-pressed="view === 'table'" @click="view = 'table'">
            <Icon name="table" class="h-4 w-4" />
          </button>
        </div>
      </div>
    </div>

    <div v-show="view === 'chart'" ref="root" class="relative mt-4" @mouseleave="hover = -1">
      <svg :width="width" :height="HEIGHT" class="block" role="img"
        :aria-label="`Attacks, ${windowLabel(source?.window)}: ${compact(total)} attempts`">
        <line v-for="t in ticks" :key="'grid' + t" :x1="PAD.left" :x2="width - PAD.right" :y1="y(t) + 0.5" :y2="y(t) + 0.5"
          :stroke="t === 0 ? 'var(--axis)' : 'var(--grid)'" stroke-width="1" />
        <text v-for="t in ticks" :key="'tick' + t" :x="PAD.left - 8" :y="y(t)" dy="0.32em" text-anchor="end"
          class="fill-[var(--muted)] text-[11px] tabular-nums">{{ compact(t) }}</text>
        <rect v-if="tip" :x="PAD.left + hover * band" :y="PAD.top" :width="band" :height="PLOT_H" rx="6"
          fill="var(--surface-2)" />
        <g v-for="bar in bars" :key="bar.i">
          <path v-for="s in bar.segments" :key="s.key" :d="s.d" :fill="s.color" />
        </g>
        <text v-for="l in xLabels" :key="'x' + l.i" :x="l.x" :y="HEIGHT - 8" text-anchor="middle"
          class="fill-[var(--muted)] text-[11px] tabular-nums">{{ l.text }}</text>
        <rect v-for="bar in bars" :key="'hit' + bar.i" :x="PAD.left + bar.i * band" :y="PAD.top" :width="band"
          :height="PLOT_H" fill="transparent" tabindex="0" class="cursor-default outline-none"
          :aria-label="describe(bar.bucket)" @mouseenter="hover = bar.i" @focus="hover = bar.i" @blur="hover = -1" />
      </svg>
      <p v-if="empty" class="pointer-events-none absolute inset-x-0 top-1/3 text-center text-sm text-ink-2">
        No attacks in this period.
      </p>
      <div v-if="tip" class="tooltip" :style="{ left: tip.left + 'px' }">
        <p class="text-ink-2">{{ range(tip.bucket) }}</p>
        <ul class="mt-1.5 space-y-1">
          <li v-for="s in SERIES" :key="s.key" class="flex items-center gap-2">
            <span class="h-0.5 w-3 rounded-full" :style="{ background: s.color }"></span>
            <span class="font-semibold tabular-nums text-ink">{{ tip.bucket[s.key] }}</span>
            <span class="text-ink-2">{{ s.label }}</span>
          </li>
        </ul>
      </div>
    </div>

    <div v-if="view === 'table'" class="mt-4 max-h-[216px] overflow-y-auto">
      <table class="w-full text-sm">
        <thead class="glass-pop sticky top-0 text-left text-xs text-ink-2">
          <tr>
            <th class="py-2 font-medium">Time</th>
            <th v-for="s in SERIES" :key="s.key" class="py-2 text-right font-medium">{{ s.label }}</th>
          </tr>
        </thead>
        <tbody class="tabular-nums">
          <tr v-for="b in filled" :key="b.start" class="border-t border-line">
            <td class="py-1.5">{{ range(b) }}</td>
            <td v-for="s in SERIES" :key="s.key" class="py-1.5 text-right">{{ b[s.key] }}</td>
          </tr>
          <tr v-if="!filled.length">
            <td :colspan="SERIES.length + 1" class="py-8 text-center text-ink-2">No attacks in this period.</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
