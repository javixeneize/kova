<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import Icon from './Icon.vue'
import { attemptsOf, compact, methodClass, origin, rule } from '../format'

// The app's attack surface in one picture: every endpoint on the left, every sink its requests
// reached on the right (grouped by kind), and one line per rule that joined them, coloured by what
// the agent saw: an exploit that got through, an attack it blocked, or code nobody has attacked.
const props = defineProps({
  map: { type: Object, default: null },
  loading: { type: Boolean, default: false },
})
const emit = defineEmits(['open-finding', 'filter-path', 'filter-sink'])

const ROW = 34 // height of an endpoint row and of a sink box
const GROUP_HEAD = 26 // a sink group's label
const GROUP_GAP = 14
const PAD = 16
const CHAR = 7.25 // width of a 12px monospace character
const CATEGORIES = {
  database: ['Database', 'database'],
  ldap: ['LDAP', 'users'],
  xml: ['XML parsers', 'file-code'],
  command: ['OS commands', 'terminal'],
  code: ['Code evaluation', 'braces'],
  template: ['Templates', 'layers'],
  filesystem: ['Files', 'folder'],
  network: ['Network', 'globe'],
  crypto: ['Hashing', 'hash'],
  regex: ['Regular expressions', 'asterisk'],
  response: ['Responses', 'window'],
  other: ['Other', 'circle-alert'],
}
const LINK = {
  exploited: { label: 'Exploited', stroke: 'stroke-critical', order: 3 },
  blocked: { label: 'Attack blocked', stroke: 'stroke-serious', order: 2 },
  vulnerable: { label: 'Vulnerable, not attacked', stroke: 'stroke-warning', order: 1 },
  closed: { label: 'Fixed or triaged', stroke: 'stroke-muted', order: 0 },
}
const ENDPOINT = {
  exploited: { label: 'exploited', dot: 'fill-critical', order: 0 },
  blocked: { label: 'attacked, blocked', dot: 'fill-serious', order: 1 },
  vulnerable: { label: 'vulnerable', dot: 'fill-warning', order: 2 },
  clean: { label: 'ran, nothing found', dot: 'fill-good', order: 3 },
  'not-run': { label: 'not executed yet', dot: 'fill-transparent stroke-muted', order: 4 },
}
const RANK = { critical: 0, high: 1, medium: 2, low: 3 }

const query = ref('')
const statusFilter = ref('all') // all | exploits | vulnerable | clean
const showNotRun = ref(true)
const onlyOpen = ref(true)
const hover = ref(null) // { type: 'ep' | 'sink' | 'link', key }
const tip = ref(null) // { x, y, link } for the line under the pointer
const root = ref(null) // the card, always there: the drawing takes its width
const box = ref(null) // the scrolling area the drawing sits in
const svgEl = ref(null)
const width = ref(960)
let resizer = null

onMounted(() => {
  resizer = new ResizeObserver(([entry]) => {
    width.value = Math.max(640, Math.round(entry.contentRect.width))
  })
  if (root.value) resizer.observe(root.value)
})
onBeforeUnmount(() => resizer?.disconnect())

const epKey = (ep) => `${ep.method} ${ep.path}`
// Collectors that count requests per route say which endpoints ran; with older ones nobody knows.
const tracked = computed(() => props.map?.stats?.executed != null
  && (props.map?.endpoints || []).some((ep) => ep.discovered))

function epState(ep) {
  const open = (ep.findings || []).filter((f) => f.status === 'open')
  if (open.some((f) => f.kind === 'exploit' && attemptsOf(f).exploited)) return 'exploited'
  if (open.some((f) => f.kind === 'exploit')) return 'blocked'
  if (open.length) return 'vulnerable'
  if (tracked.value && !ep.executed) return 'not-run'
  return 'clean'
}

function linkState(edge) {
  if (edge.status !== 'open') return 'closed'
  if (edge.kind === 'exploit') return attemptsOf(edge).exploited ? 'exploited' : 'blocked'
  return 'vulnerable'
}

const endpoints = computed(() => {
  const q = query.value.trim().toLowerCase()
  return (props.map?.endpoints || []).filter((ep) => {
    const state = epState(ep)
    if (!showNotRun.value && state === 'not-run') return false
    if (statusFilter.value === 'exploits' && state !== 'exploited' && state !== 'blocked') return false
    if (statusFilter.value === 'vulnerable' && !ep.open) return false
    if (statusFilter.value === 'clean' && state !== 'clean') return false
    if (q) {
      const hay = `${ep.method} ${ep.path} ${ep.handler} ${(ep.sinks || []).join(' ')} ${(ep.rules || []).join(' ')}`
      if (!hay.toLowerCase().includes(q)) return false
    }
    return true
  })
})

const edges = computed(() => {
  const visible = new Set(endpoints.value.map(epKey))
  return (props.map?.edges || []).filter(
    (e) => visible.has(`${e.method} ${e.path}`) && (!onlyOpen.value || e.status === 'open'),
  )
})

const layout = computed(() => {
  const W = width.value
  const leftW = Math.round(Math.min(440, Math.max(280, W * 0.42)))
  const rightW = Math.round(Math.min(340, Math.max(220, W * 0.3)))
  const rightX = W - rightW

  // The sinks the visible lines reach, grouped by kind, worst first within a group.
  const known = new Map((props.map?.sinks || []).map((s) => [s.name, s]))
  const used = [...new Set(edges.value.map((e) => e.sink))].map(
    (name) => known.get(name) || { name, category: 'other', open: 0, exploits: 0, worst: null },
  )
  const sinks = []
  const groups = []
  let y = PAD
  for (const cat of Object.keys(CATEGORIES)) {
    const members = used
      .filter((s) => (CATEGORIES[s.category] ? s.category : 'other') === cat)
      .sort((a, b) => (RANK[a.worst] ?? 9) - (RANK[b.worst] ?? 9) || (b.exploits || 0) - (a.exploits || 0)
        || a.name.localeCompare(b.name))
    if (!members.length) continue
    groups.push({ cat, y })
    y += GROUP_HEAD
    for (const sink of members) {
      sinks.push({ sink, y })
      y += ROW + 6
    }
    y += GROUP_GAP
  }
  const sinkAt = new Map(sinks.map((s) => [s.sink.name, s]))

  // Endpoints sit next to the sinks they reach (the mean height of their lines), so lines cross as
  // little as they can; the ones with no line go last, worst state first.
  const reach = new Map()
  for (const e of edges.value) {
    const target = sinkAt.get(e.sink)
    if (!target) continue
    const key = `${e.method} ${e.path}`
    reach.set(key, [...(reach.get(key) || []), target.y])
  }
  const rows = endpoints.value
    .map((ep) => {
      const ys = reach.get(epKey(ep)) || []
      return { ep, key: epKey(ep), state: epState(ep), center: ys.length ? ys.reduce((a, b) => a + b, 0) / ys.length : Infinity }
    })
    .sort((a, b) => a.center - b.center || ENDPOINT[a.state].order - ENDPOINT[b.state].order
      || a.ep.path.localeCompare(b.ep.path))
  let ey = PAD
  for (const row of rows) {
    row.y = ey
    ey += ROW + 4
  }
  const rowAt = new Map(rows.map((r) => [r.key, r]))

  const x1 = leftW + 6
  const x2 = rightX - 6
  const bend = (x2 - x1) * 0.5
  const links = edges.value
    .map((e, i) => {
      const from = rowAt.get(`${e.method} ${e.path}`)
      const to = sinkAt.get(e.sink)
      if (!from || !to) return null
      const y1 = from.y + ROW / 2
      const y2 = to.y + ROW / 2
      return {
        key: `${from.key} ${e.sink} ${e.rule} ${i}`,
        edge: e,
        state: linkState(e),
        epKey: from.key,
        sink: e.sink,
        d: `M ${x1} ${y1} C ${x1 + bend} ${y1}, ${x2 - bend} ${y2}, ${x2} ${y2}`,
        width: Math.min(6, 1.6 + Math.log2(Math.max(1, e.occurrences || 1))),
      }
    })
    .filter(Boolean)
    .sort((a, b) => LINK[a.state].order - LINK[b.state].order) // attacks drawn on top

  return { W, leftW, rightW, rightX, height: Math.max(y, ey) + PAD, rows, groups, sinks, links }
})

// What the pointer is on, and everything joined to it.
const lit = computed(() => {
  const h = hover.value
  if (!h) return null
  const chosen = layout.value.links.filter((l) =>
    h.type === 'ep' ? l.epKey === h.key : h.type === 'sink' ? l.sink === h.key : l.key === h.key,
  )
  return {
    links: new Set(chosen.map((l) => l.key)),
    eps: new Set([...chosen.map((l) => l.epKey), ...(h.type === 'ep' ? [h.key] : [])]),
    sinks: new Set([...chosen.map((l) => l.sink), ...(h.type === 'sink' ? [h.key] : [])]),
  }
})

// The map shows what reaches what; the counts live in the Vulnerabilities and Attacks tabs.
const pathChars = computed(() => Math.max(8, Math.floor((layout.value.leftW - 90) / CHAR)))
const sinkChars = computed(() => Math.max(8, Math.floor((layout.value.rightW - 28) / CHAR)))
const cut = (text, max) => (text.length <= max ? text : `${text.slice(0, max - 1)}…`)
const cutStart = (text, max) => (text.length <= max ? text : `…${text.slice(text.length - max + 1)}`)
const methodWidth = (method) => 12 + method.length * 6.6

const sinkState = computed(() => {
  const best = new Map()
  for (const l of layout.value.links) {
    const prev = best.get(l.sink)
    if (!prev || LINK[l.state].order > LINK[prev].order) best.set(l.sink, l.state)
  }
  return best
})

const sinkBar = (sink) => {
  const st = sinkState.value.get(sink.name)
  if (st === 'exploited') return 'fill-critical'
  if (st === 'blocked') return 'fill-serious'
  if (st === 'vulnerable') return 'fill-warning'
  return 'fill-muted'
}

const tipStyle = computed(() => {
  if (!tip.value) return {}
  const left = Math.max(8, Math.min(tip.value.x + 14, layout.value.W - 270))
  const nearBottom = tip.value.y > layout.value.height - 175
  const top = nearBottom ? Math.max(8, tip.value.y - 165) : tip.value.y + 14
  return { left: `${left}px`, top: `${top}px` }
}
)

function showTip(event, link) {
  const rect = box.value?.getBoundingClientRect()
  if (!rect) return
  hover.value = { type: 'link', key: link.key }
  tip.value = { x: event.clientX - rect.left + box.value.scrollLeft, y: event.clientY - rect.top, link }
}

function hideTip() {
  hover.value = null
  tip.value = null
}

function pickEndpoint(ep) {
  emit('filter-path', { path: ep.path, hasOpen: ep.open > 0 })
}

function pickSink(sink) {
  emit('filter-sink', { sink: sink.name, hasOpen: sink.open > 0 })
}

// The picture as a file: the colours come from the theme's variables, so each element takes the
// values it is drawn with, and a background goes behind it.
const STYLE_PROPS = ['fill', 'fill-opacity', 'stroke', 'stroke-width', 'stroke-dasharray', 'stroke-opacity', 'opacity',
  'font-family', 'font-size', 'font-weight', 'letter-spacing', 'text-transform', 'color']

function toRgbColor(value) {
  return String(value || '').replace(
    /color\(srgb\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)(?:\s*\/\s*([\d.]+%?))?\)/g,
    (_, r, g, b, a) => {
      const rr = Math.round(Math.min(1, Math.max(0, Number(r))) * 255)
      const gg = Math.round(Math.min(1, Math.max(0, Number(g))) * 255)
      const bb = Math.round(Math.min(1, Math.max(0, Number(b))) * 255)
      if (a == null) return `rgb(${rr}, ${gg}, ${bb})`
      const alpha = a.endsWith('%') ? Number(a.slice(0, -1)) / 100 : Number(a)
      return `rgba(${rr}, ${gg}, ${bb}, ${alpha})`
    },
  )
}

function downloadSvg() {
  const source = svgEl.value
  if (!source) return
  const copy = source.cloneNode(true)
  const from = [source, ...source.querySelectorAll('*')]
  const to = [copy, ...copy.querySelectorAll('*')]
  from.forEach((node, i) => {
    const computedStyle = getComputedStyle(node)
    to[i].setAttribute('style', STYLE_PROPS.map((p) => `${p}:${toRgbColor(computedStyle.getPropertyValue(p))}`).join(';'))
    to[i].removeAttribute('class')
    to[i].removeAttribute('tabindex')
  })
  copy.querySelectorAll('[data-hit]').forEach((node) => node.remove())
  const background = document.createElementNS('http://www.w3.org/2000/svg', 'rect')
  background.setAttribute('width', '100%')
  background.setAttribute('height', '100%')
  background.setAttribute('fill', toRgbColor(getComputedStyle(document.body).backgroundColor))
  copy.insertBefore(background, copy.firstChild)
  copy.setAttribute('xmlns', 'http://www.w3.org/2000/svg')
  const blob = new Blob([new XMLSerializer().serializeToString(copy)], { type: 'image/svg+xml;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${(props.map?.service || 'app').replace(/[^a-zA-Z0-9._-]+/g, '_')}-map.svg`
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
</script>

<template>
  <section ref="root" class="card overflow-hidden">
    <div class="flex flex-wrap items-center gap-2.5 border-b border-line px-4 py-2.5">
      <label class="relative w-full sm:w-56">
        <Icon name="search" class="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-2" />
        <input v-model="query" type="search" placeholder="Filter endpoints or sinks…" class="input h-8 w-full pl-8 text-xs"
          aria-label="Filter endpoints or sinks" />
      </label>
      <div class="segmented" role="group" aria-label="Show endpoints">
        <button v-for="[k, label] in [['all', 'All'], ['exploits', 'Attacked'], ['vulnerable', 'Vulnerable'], ['clean', 'Clean']]"
          :key="k" type="button" :aria-pressed="statusFilter === k" @click="statusFilter = k">
          {{ label }}
        </button>
      </div>
      <label v-if="tracked" class="inline-flex cursor-pointer items-center gap-1.5 text-xs text-ink-2">
        <input v-model="showNotRun" type="checkbox" class="accent-[var(--accent)]" />Not executed
      </label>
      <label class="inline-flex cursor-pointer items-center gap-1.5 text-xs text-ink-2">
        <input v-model="onlyOpen" type="checkbox" class="accent-[var(--accent)]" />Open only
      </label>
      <div class="ml-auto flex items-center gap-3">
        <span v-if="map" class="hidden text-xs tabular-nums text-ink-2 md:inline">
          <strong class="text-ink">{{ compact(layout.rows.length) }}</strong> endpoints ·
          <strong class="text-ink">{{ compact(layout.sinks.length) }}</strong> sinks
        </span>
        <button type="button" class="btn-sm" :disabled="!layout.rows.length" @click="downloadSvg">
          <Icon name="download" class="h-3.5 w-3.5" />SVG
        </button>
      </div>
    </div>

    <!-- Legend -->
    <div class="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-b border-line px-4 py-2 text-[11px] text-ink-2">
      <span v-for="(meta, state) in LINK" :key="state" class="inline-flex items-center gap-1.5">
        <svg width="22" height="8" aria-hidden="true"><path d="M1 4 H21" stroke-width="3" stroke-linecap="round" :class="meta.stroke" /></svg>
        {{ meta.label }}
      </span>
      <span class="inline-flex items-center gap-1.5">
        <svg width="10" height="10" aria-hidden="true"><circle cx="5" cy="5" r="4" class="fill-good" /></svg>Ran, nothing found
      </span>
      <span v-if="tracked" class="inline-flex items-center gap-1.5">
        <svg width="10" height="10" aria-hidden="true"><circle cx="5" cy="5" r="4" class="fill-transparent stroke-muted" stroke-dasharray="2 2" /></svg>
        Not executed
      </span>
      <span class="ml-auto hidden lg:inline">Line width: how often · hover to follow a path · click to open</span>
    </div>

    <div v-if="loading && !map" class="space-y-2 p-4" aria-hidden="true">
      <span v-for="i in 4" :key="i" class="skeleton block h-9 w-full"></span>
    </div>
    <div v-else-if="!layout.rows.length" class="px-6 py-14 text-center">
      <span class="mx-auto grid h-10 w-10 place-items-center rounded-2xl bg-surface-2 text-ink-2">
        <Icon name="network" class="h-5 w-5" />
      </span>
      <p class="mt-3 text-sm font-medium">No endpoints to draw</p>
    </div>

    <div v-else ref="box" class="relative overflow-x-auto" @mouseleave="hideTip">
      <svg ref="svgEl" :width="layout.W" :height="layout.height" :viewBox="`0 0 ${layout.W} ${layout.height}`"
        class="block font-sans" role="group" :aria-label="`Attack surface of ${map?.service}`">
        <!-- Lines first, so the boxes sit on top of their ends -->
        <g fill="none">
          <g v-for="l in layout.links" :key="l.key">
            <path :d="l.d" :stroke-width="l.width" stroke-linecap="round" class="transition-opacity duration-150"
              :class="[LINK[l.state].stroke, lit ? (lit.links.has(l.key) ? 'opacity-100' : 'opacity-10') : (l.state === 'closed' ? 'opacity-40' : 'opacity-80')]" />
            <path data-hit :d="l.d" stroke-width="14" stroke="transparent" class="cursor-pointer" tabindex="0" role="button"
              :aria-label="`${rule(l.edge.rule).label}: ${l.edge.method} ${l.edge.path} to ${l.edge.sink}, ${LINK[l.state].label}`"
              @mousemove="showTip($event, l)" @mouseleave="hideTip" @focus="hover = { type: 'link', key: l.key }" @blur="hideTip"
              @click="emit('open-finding', l.edge.finding_id)" @keydown.enter.prevent="emit('open-finding', l.edge.finding_id)" />
          </g>
        </g>

        <!-- Endpoints -->
        <g v-for="row in layout.rows" :key="row.key" :transform="`translate(0 ${row.y})`"
          class="cursor-pointer outline-none transition-opacity duration-150" :class="{ 'opacity-30': lit && !lit.eps.has(row.key) }"
          tabindex="0" role="button" :aria-label="`${row.ep.method} ${row.ep.path}, ${ENDPOINT[row.state].label}: show its vulnerabilities`"
          @mouseenter="hover = { type: 'ep', key: row.key }" @mouseleave="hideTip" @focus="hover = { type: 'ep', key: row.key }"
          @blur="hideTip" @click="pickEndpoint(row.ep)" @keydown.enter.prevent="pickEndpoint(row.ep)">
          <title>{{ row.ep.method }} {{ row.ep.path }} · {{ ENDPOINT[row.state].label }}</title>
          <rect :width="layout.leftW" :height="ROW" rx="10" class="stroke-line"
            :class="hover?.key === row.key ? 'fill-surface-3' : 'fill-surface-2'"
            :stroke-dasharray="row.state === 'not-run' ? '4 3' : null" />
          <circle cx="14" :cy="ROW / 2" r="4.5" :class="ENDPOINT[row.state].dot"
            :stroke-dasharray="row.state === 'not-run' ? '2 2' : null" />
          <g :class="methodClass(row.ep.method)">
            <rect x="26" :y="(ROW - 18) / 2" :width="methodWidth(row.ep.method)" height="18" rx="5" fill="currentColor" fill-opacity="0.16" />
            <text :x="26 + methodWidth(row.ep.method) / 2" :y="ROW / 2" text-anchor="middle" dominant-baseline="central"
              fill="currentColor" class="font-mono text-[10px] font-semibold">{{ row.ep.method }}</text>
          </g>
          <text :x="34 + methodWidth(row.ep.method)" :y="ROW / 2" dominant-baseline="central" class="font-mono text-[12px]"
            :class="row.state === 'not-run' ? 'fill-ink-2' : 'fill-ink'">{{ cut(row.ep.path, pathChars) }}</text>
        </g>

        <!-- Sinks, grouped by kind -->
        <g v-for="g in layout.groups" :key="g.cat" :transform="`translate(${layout.rightX} ${g.y})`" class="text-ink-2" aria-hidden="true">
          <Icon :name="CATEGORIES[g.cat][1]" x="2" y="4" width="13" height="13" />
          <text x="22" y="11" dominant-baseline="central" class="fill-ink-2 text-[10px] font-semibold uppercase tracking-wider">
            {{ CATEGORIES[g.cat][0] }}
          </text>
        </g>
        <g v-for="s in layout.sinks" :key="s.sink.name" :transform="`translate(${layout.rightX} ${s.y})`"
          class="cursor-pointer outline-none transition-opacity duration-150" :class="{ 'opacity-30': lit && !lit.sinks.has(s.sink.name) }"
          tabindex="0" role="button" :aria-label="`${s.sink.name}: show its vulnerabilities`"
          @mouseenter="hover = { type: 'sink', key: s.sink.name }" @mouseleave="hideTip"
          @focus="hover = { type: 'sink', key: s.sink.name }" @blur="hideTip"
          @click="pickSink(s.sink)" @keydown.enter.prevent="pickSink(s.sink)">
          <title>{{ s.sink.name }}</title>
          <rect :width="layout.rightW" :height="ROW" rx="10" class="stroke-line"
            :class="hover?.key === s.sink.name ? 'fill-surface-3' : 'fill-surface-2'" />
          <rect x="0" y="6" width="3" :height="ROW - 12" rx="1.5" :class="sinkBar(s.sink)" />
          <text x="14" :y="ROW / 2" dominant-baseline="central" class="fill-ink font-mono text-[12px]">
            {{ cutStart(s.sink.name, sinkChars) }}
          </text>
        </g>
      </svg>

      <!-- The line under the pointer -->
      <div v-if="tip" class="glass-pop pointer-events-none absolute z-10 w-64 rounded-xl border border-line px-3 py-2.5 text-xs shadow-pop"
        :style="tipStyle">
        <p class="font-semibold">{{ rule(tip.link.edge.rule).label }}</p>
        <p class="mt-1 break-all font-mono text-[11px] text-ink-2">{{ tip.link.edge.method }} {{ tip.link.edge.path }}</p>
        <p class="break-all font-mono text-[11px] text-ink-2">→ {{ tip.link.edge.sink }}</p>
        <p class="mt-1.5 flex items-center gap-1.5">
          <svg width="16" height="6" aria-hidden="true"><path d="M1 3 H15" stroke-width="3" stroke-linecap="round" :class="LINK[tip.link.state].stroke" /></svg>
          {{ LINK[tip.link.state].label }}
        </p>
        <p v-if="tip.link.edge.source_origin" class="mt-0.5 text-ink-2">
          Through {{ origin(tip.link.edge.source_origin).toLowerCase() }}
          <code class="font-mono">{{ tip.link.edge.source_name }}</code> ·
          {{ compact(tip.link.edge.occurrences || 1) }} {{ (tip.link.edge.occurrences || 1) === 1 ? 'time' : 'times' }}
        </p>
        <p class="mt-1.5 font-medium text-accent-ink">Click to open the finding</p>
      </div>
    </div>
  </section>
</template>
