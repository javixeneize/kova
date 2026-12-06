<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import {
  addNote,
  bulkSetStatus,
  deleteNote,
  deleteService,
  exportUrl,
  getActivity,
  getAuthStatus,
  getEvents,
  getFinding,
  getFindings,
  getMap,
  getSummary,
  listen,
  logout,
  onUnauthorized,
  setCsrfToken,
  setStatus,
} from './api'
import { SEVERITIES, SEVERITY, STATUSES, exploitedAttacks, rule } from './format'
import { applyTheme, savedTheme } from './theme'
import { readUrlState, writeUrlState } from './urlState'
import AppOverview from './components/AppOverview.vue'
import AlertsView from './components/AlertsView.vue'
import AppsHome from './components/AppsHome.vue'
import AttacksView from './components/AttacksView.vue'
import ConfirmModal from './components/ConfirmModal.vue'
import CryptoView from './components/CryptoView.vue'
import EndpointMap from './components/EndpointMap.vue'
import EndpointsView from './components/EndpointsView.vue'
import FindingDrawer from './components/FindingDrawer.vue'
import FindingsTable from './components/FindingsTable.vue'
import Icon from './components/Icon.vue'
import LoginView from './components/LoginView.vue'
import PolicyView from './components/PolicyView.vue'
import SectionNav from './components/SectionNav.vue'
import StreamView from './components/StreamView.vue'
import ThemeSwitch from './components/ThemeSwitch.vue'
import Toasts from './components/Toasts.vue'
import TopBar from './components/TopBar.vue'

// `apps` narrows the all-apps tabs to some apps (a comma list), as the home's filters pick them.
const DEFAULT_FILTERS = { environment: '', severity: '', rule: '', status: 'open', q: '', path: '', sink: '', sort: 'severity', order: '', apps: '' }
const STREAM_MAX = 200
const RANGE_SECONDS = { '15m': 900, '1h': 3600, '24h': 86400, '7d': 7 * 86400 }
const VIEW_LABELS = {
  apps: 'Applications',
  overview: 'Overview',
  findings: 'Vulnerabilities',
  attacks: 'Attacks',
  endpoints: 'Endpoints',
  map: 'Map',
  crypto: 'Crypto / CBOM',
  policy: 'Protection',
  alerts: 'Alerts',
  stream: 'Live',
}

const initial = readUrlState(DEFAULT_FILTERS)
// 'apps' is the home; every other view is a tab: overview | findings | attacks | stream | endpoints
// | map. The tabs show one app when filters.service is set and every app otherwise (overview,
// endpoints and map exist per app only).
const view = ref(initial.view)
const windowKey = ref(initial.windowKey)
const filters = reactive({ ...initial.filters })
// The data a tab reads: runtime exploits (RASP) on the attack tabs, findings (IAST) elsewhere.
const mode = computed(() => (view.value === 'attacks' || view.value === 'stream' ? 'rasp' : 'iast'))
const inApp = computed(() => Boolean(filters.service) && view.value !== 'apps')

const summary = ref(null)
const activity = ref(null)
const findings = ref([])
const overviewFindings = ref([]) // an app's most severe open vulnerabilities, for its overview
const attacks = ref([])
const attackRows = ref([]) // filtered & sorted rows visible in AttacksView, for drawer Prev/Next
const appMap = ref(null)
const mapLoading = ref(false)
const selected = ref(null)
const drawerVariant = ref(null) // set when a link asks for one telling of the finding
const drawerMode = computed(() => drawerVariant.value || (mode.value === 'rasp' ? 'attack' : 'vulnerability'))
const checkedIds = ref([])
const bulkNote = ref('')
const mainEl = ref(null)
const dense = ref(false)
const exportOpen = ref(false)
const confirmDeleteService = ref(null)

const error = ref('')
const busy = ref(false)
const loaded = ref(false)
const theme = ref(savedTheme())
const live = ref('connecting')

// Optional built-in dashboard auth state (enabled when kova-server runs with --password / IAST_SERVER_PASSWORD)
const authReady = ref(false)
const authEnabled = ref(false)
const authenticated = ref(false)
const authUser = ref('')
const canAccessDashboard = computed(() => authReady.value && (!authEnabled.value || authenticated.value))

// Live Stream (Attacks mode): starts empty ("From now") by default, with selectable history window
const streamRange = ref('live')
const streamEvents = ref([])
const streamLoading = ref(false)
const streamPaused = ref(false)
const pausedBuffer = ref([])

const toasts = ref([])
const now = ref(Date.now())

let refreshTimer = null
let refreshSoonTimer = null
let searchTimer = null
let clockTimer = null
let stopListening = null
let loadSeq = 0
let streamSeq = 0
let findingSeq = 0
let lastLoad = 0
let refreshQueued = false
let lastReport = 0
let toastSeq = 0
let syncingFromUrl = false

const services = computed(() => summary.value?.services ?? [])
const rules = computed(() => summary.value?.rules ?? [])
const environments = computed(() => summary.value?.environments ?? [])
const totalOpen = computed(() => services.value.reduce((n, s) => n + (s.open || 0), 0))
// Attack attempts, blocked or not: the same count as the Attacks tiles, not the distinct vectors.
const totalAttacks = computed(() => services.value.reduce((n, s) => n + (s.attacks || 0), 0))
const currentApp = computed(() => services.value.find((s) => s.service === filters.service) || null)
const filtered = computed(() =>
  Boolean(filters.environment || filters.severity || filters.rule || filters.apps || filters.q || filters.path || filters.sink || filters.status !== 'open'),
)
const activeChips = computed(() => {
  const chips = []
  if (filters.environment) chips.push({ key: 'environment', label: `Env: ${filters.environment}` })
  if (filters.severity) chips.push({ key: 'severity', label: `Severity: ${SEVERITY[filters.severity]?.label || filters.severity}` })
  if (filters.rule) chips.push({ key: 'rule', label: `Rule: ${rule(filters.rule).label}` })
  if (filters.apps) chips.push({ key: 'apps', label: `Apps: ${filters.apps.split(',').join(', ')}` })
  if (filters.path) chips.push({ key: 'path', label: `Endpoint: ${filters.path}` })
  if (filters.sink) chips.push({ key: 'sink', label: `Sink: ${filters.sink}` })
  if (filters.status !== 'open') chips.push({ key: 'status', label: `Status: ${STATUSES[filters.status] || 'Any'}` })
  if (filters.q) chips.push({ key: 'q', label: `Search: "${filters.q}"` })
  return chips
})
const command = computed(() => `kova --collector ${window.location.origin} -- python app.py`)

// Live is a different kind of page (requests as they arrive), so it sits apart at the right end.
const tabs = computed(() => {
  const liveTab = { id: 'stream', label: 'Live', icon: 'radio', live: live.value, end: true }
  if (inApp.value) {
    const app = currentApp.value
    const map = appMap.value?.service === filters.service ? appMap.value : null
    return [
      { id: 'overview', label: 'Overview', icon: 'layout-dashboard' },
      { id: 'findings', label: 'Vulnerabilities', icon: 'shield', count: app ? app.open : null },
      { id: 'attacks', label: 'Attacks', icon: 'bolt', count: app ? app.attacks : null, alert: exploitedAttacks(app || {}) > 0 },
      { id: 'endpoints', label: 'Endpoints', icon: 'list', count: map ? map.stats.endpoints : null },
      { id: 'map', label: 'Map', icon: 'network' },
      { id: 'crypto', label: 'Crypto', icon: 'key' },
      { id: 'policy', label: 'Protection', icon: 'sliders' },
      { id: 'alerts', label: 'Alerts', icon: 'bell' },
      liveTab,
    ]
  }
  return [
    { id: 'apps', label: 'Applications', icon: 'grid', count: services.value.length },
    { id: 'findings', label: 'Vulnerabilities', icon: 'shield', count: totalOpen.value },
    {
      id: 'attacks', label: 'Attacks', icon: 'bolt', count: totalAttacks.value,
      alert: services.value.some((s) => exploitedAttacks(s) > 0),
    },
    { id: 'crypto', label: 'Crypto', icon: 'key' },
    { id: 'policy', label: 'Protection', icon: 'sliders' },
    { id: 'alerts', label: 'Alerts', icon: 'bell' },
    liveTab,
  ]
})
const showExport = computed(() => inApp.value || view.value === 'findings' || view.value === 'attacks')
const exportLabel = computed(() => {
  const what = mode.value === 'rasp' ? 'Export attacks' : 'Export vulnerabilities'
  return filters.service ? `${what} of ${filters.service}` : `${what} of all apps`
})
// Exploit pop-ups belong where attacks are the subject: not over the triage table, and not over
// the live feed, which already shows each one.
const showToasts = computed(() => view.value === 'overview' || view.value === 'attacks')

const drawerList = computed(() => {
  if (view.value === 'overview') return overviewFindings.value
  if (view.value === 'findings') return findings.value
  if (view.value === 'attacks') return attackRows.value
  return []
})
const drawerBackLabel = computed(() => VIEW_LABELS[view.value] || (drawerMode.value === 'attack' ? 'Attacks' : 'Vulnerabilities'))
const selectedIndex = computed(() =>
  selected.value ? drawerList.value.findIndex((f) => f.id === selected.value.id) : -1,
)
const drawerPosition = computed(() =>
  selectedIndex.value >= 0 ? `${selectedIndex.value + 1} / ${drawerList.value.length}` : '',
)

const exportFilters = computed(() => {
  const scopeService = inApp.value ? filters.service : ''
  const someApps = scopeService ? '' : filters.apps
  if (mode.value === 'rasp') {
    return { service: scopeService, services: someApps, kind: 'exploit', status: '', exclude_fp: '1' }
  }
  if (view.value === 'findings') {
    return { ...filters, apps: '', service: scopeService, services: someApps, view: 'vulnerabilities' }
  }
  return { service: scopeService, services: someApps, view: 'vulnerabilities' }
})

function syncUrl(push = false) {
  if (syncingFromUrl) return
  writeUrlState(
    { view: view.value, filters, windowKey: windowKey.value, findingId: selected.value?.id ?? null },
    DEFAULT_FILTERS,
    push,
  )
}

async function load() {
  if (!canAccessDashboard.value) return
  clearTimeout(searchTimer)
  const seq = ++loadSeq
  lastLoad = Date.now()
  const scopeService = inApp.value ? filters.service : ''
  // The map also feeds the Endpoints count on every tab of an app, so it loads with the app.
  const needMap = Boolean(scopeService)
  const needActivity = view.value === 'overview'
  const needOverview = view.value === 'overview'
  const needFindings = view.value === 'findings'
  const needAttacks = view.value === 'attacks'
  const someApps = scopeService ? '' : filters.apps

  if (!scopeService) {
    appMap.value = null
    mapLoading.value = false
  } else if (needMap && appMap.value?.service !== scopeService) {
    appMap.value = null
    mapLoading.value = true
  }

  try {
    const [s, a, list, m, atk, top] = await Promise.all([
      getSummary(scopeService),
      needActivity ? getActivity(scopeService, windowKey.value) : Promise.resolve(undefined),
      needFindings
        ? getFindings({ ...filters, apps: '', service: scopeService, services: someApps, view: 'vulnerabilities' })
        : Promise.resolve(undefined),
      needMap ? getMap(scopeService) : Promise.resolve(undefined),
      needAttacks
        ? getFindings({ service: scopeService, services: someApps, kind: 'exploit', status: '', sort: 'last_seen', order: 'desc' })
        : Promise.resolve(undefined),
      needOverview
        ? getFindings({ service: scopeService, status: 'open', view: 'vulnerabilities', sort: 'severity', limit: 8 })
        : Promise.resolve(undefined),
    ])
    if (seq !== loadSeq) return
    summary.value = s
    if (a !== undefined) activity.value = a
    if (Array.isArray(top)) overviewFindings.value = top
    if (m !== undefined) appMap.value = m
    // The attack history: a report on code marked a false positive was never an attack.
    if (Array.isArray(atk)) attacks.value = atk.filter((a) => a.status !== 'false_positive')
    if (Array.isArray(list)) {
      findings.value = list
      const visibleIds = new Set(list.map((f) => f.id))
      checkedIds.value = checkedIds.value.filter((id) => visibleIds.has(id))
    }
    if (selected.value) {
      const updatedRow = drawerList.value.find((f) => f.id === selected.value.id)
      if (updatedRow) {
        selected.value = { ...selected.value, ...updatedRow, notes: selected.value.notes }
      }
    }
    error.value = ''
  } catch (e) {
    if (seq === loadSeq) error.value = `Cannot reach the collector (${e.message}). Trying again every 5 seconds.`
  } finally {
    loaded.value = true
    if (seq === loadSeq) mapLoading.value = false
  }
}

function refreshSoon() {
  if (refreshQueued) return
  refreshQueued = true
  refreshSoonTimer = setTimeout(() => {
    refreshSoonTimer = null
    refreshQueued = false
    load()
  }, Math.max(0, 500 - (Date.now() - lastLoad)))
}

function inScope(report) {
  if (view.value === 'apps') return true
  if (filters.service) return report.service === filters.service
  if ((view.value === 'findings' || view.value === 'attacks') && filters.apps) {
    return filters.apps.split(',').includes(report.service)
  }
  return true
}

async function loadStreamRange(rangeKey) {
  streamRange.value = rangeKey
  pausedBuffer.value = []
  const seq = ++streamSeq
  if (rangeKey === 'live') {
    streamEvents.value = []
    streamLoading.value = false
    return
  }
  const seconds = RANGE_SECONDS[rangeKey] || 3600
  const since = Date.now() / 1000 - seconds
  const scopeService = inApp.value ? filters.service : ''
  streamLoading.value = true
  try {
    const list = await getEvents(scopeService, STREAM_MAX, since)
    if (seq !== streamSeq) return
    streamEvents.value = list
    if (list.length && list[0].id > lastReport) lastReport = list[0].id
  } catch {
    if (seq === streamSeq) streamEvents.value = []
  } finally {
    if (seq === streamSeq) streamLoading.value = false
  }
}

function resetStream() {
  ++streamSeq
  streamRange.value = 'live'
  streamEvents.value = []
  pausedBuffer.value = []
  streamLoading.value = false
  streamPaused.value = false
}

function clearStream() {
  ++streamSeq
  streamEvents.value = []
  pausedBuffer.value = []
  streamLoading.value = false
}

function onReports(reports) {
  const fresh = reports.filter((r) => r.id > lastReport)
  if (!fresh.length) return
  lastReport = Math.max(lastReport, ...fresh.map((r) => r.id))
  const scoped = fresh.filter(inScope).reverse()
  if (scoped.length) {
    if (streamPaused.value) {
      pausedBuffer.value = [...scoped, ...pausedBuffer.value].slice(0, STREAM_MAX)
    } else {
      const existingStream = new Set(streamEvents.value.map((r) => r.id))
      const streamNew = scoped.filter((r) => !existingStream.has(r.id))
      if (streamNew.length) streamEvents.value = [...streamNew, ...streamEvents.value].slice(0, STREAM_MAX)
    }
  }
  if (showToasts.value) {
    for (const report of fresh) if (report.kind === 'exploit' && inScope(report)) notify(report)
  }
  refreshSoon()
}

function toggleStreamPause() {
  streamPaused.value = !streamPaused.value
  if (!streamPaused.value && pausedBuffer.value.length) {
    const existing = new Set(streamEvents.value.map((r) => r.id))
    const merged = pausedBuffer.value.filter((r) => !existing.has(r.id))
    streamEvents.value = [...merged, ...streamEvents.value].slice(0, STREAM_MAX)
    pausedBuffer.value = []
  }
}

function notify(report) {
  const same = toasts.value.find((t) => t.report.finding_id === report.finding_id && t.blocked === report.blocked)
  if (same) {
    same.count += 1
    same.report = report
    return
  }
  toasts.value = [...toasts.value, { id: ++toastSeq, report, blocked: report.blocked, count: 1 }].slice(-3)
}

function dismissToast(id) {
  toasts.value = toasts.value.filter((t) => t.id !== id)
}

// `variant` says how the drawer tells the finding ('vulnerability' or 'attack'); without one the
// page decides: attacks on the Attacks and Live tabs, vulnerabilities everywhere else.
async function openFinding(id, preview = null, variant = null) {
  const seq = ++findingSeq
  if (preview) {
    drawerVariant.value = variant
    selected.value = { notes: [], ...preview }
    syncUrl(false)
  }
  try {
    const full = await getFinding(id)
    if (seq !== findingSeq) return
    drawerVariant.value = variant
    selected.value = full
    syncUrl(false)
  } catch (e) {
    if (seq === findingSeq) error.value = `Could not open the finding (${e.message}).`
  }
}

function closeDrawer() {
  ++findingSeq
  selected.value = null
  drawerVariant.value = null
  syncUrl(false)
}

function stepFinding(delta) {
  const idx = selectedIndex.value
  if (idx < 0) return
  const target = drawerList.value[idx + delta]
  if (target) openFinding(target.id, target)
}

function setLive(state) {
  const back = state === 'live' && live.value === 'reconnecting'
  live.value = state
  clearInterval(refreshTimer)
  refreshTimer = setInterval(load, state === 'live' ? 60000 : 5000)
  if (back) load()
}

async function changeStatus({ status, note }) {
  const targetId = selected.value?.id
  if (!targetId) return
  busy.value = true
  try {
    const updated = await setStatus(targetId, status, note || '')
    if (selected.value?.id === targetId) selected.value = updated
    await load()
  } catch (e) {
    error.value = `Could not change the status (${e.message}).`
  } finally {
    busy.value = false
  }
}

async function applyBulkStatus(status) {
  if (!checkedIds.value.length) return
  busy.value = true
  try {
    await bulkSetStatus(checkedIds.value, status, bulkNote.value.trim())
    checkedIds.value = []
    bulkNote.value = ''
    await load()
    if (selected.value) {
      selected.value = await getFinding(selected.value.id)
    }
  } catch (e) {
    error.value = `Bulk update failed (${e.message}).`
  } finally {
    busy.value = false
  }
}

async function handleAddNote(text) {
  const targetId = selected.value?.id
  if (!targetId) return
  busy.value = true
  try {
    const created = await addNote(targetId, text)
    if (selected.value?.id === targetId) {
      selected.value = {
        ...selected.value,
        notes: [created, ...(selected.value.notes || [])],
        notes_count: (selected.value.notes_count || 0) + 1,
      }
    }
    await load()
  } catch (e) {
    error.value = `Could not add note (${e.message}).`
  } finally {
    busy.value = false
  }
}

async function handleDeleteNote(noteId) {
  const targetId = selected.value?.id
  if (!targetId) return
  busy.value = true
  try {
    await deleteNote(targetId, noteId)
    if (selected.value?.id === targetId) {
      const remaining = (selected.value.notes || []).filter((n) => n.id !== noteId)
      selected.value = { ...selected.value, notes: remaining, notes_count: remaining.length }
    }
    await load()
  } catch (e) {
    error.value = `Could not delete note (${e.message}).`
  } finally {
    busy.value = false
  }
}

async function confirmPurgeService() {
  const target = confirmDeleteService.value
  if (!target) return
  busy.value = true
  try {
    await deleteService(target)
    confirmDeleteService.value = null
    lastReport = 0
    streamEvents.value = streamEvents.value.filter((r) => r.service !== target)
    pausedBuffer.value = pausedBuffer.value.filter((r) => r.service !== target)
    toasts.value = toasts.value.filter((t) => t.report.service !== target)
    if (filters.service === target) {
      filters.service = ''
      activity.value = null
      overviewFindings.value = []
      findings.value = []
      attacks.value = []
      attackRows.value = []
      appMap.value = null
      view.value = 'apps'
    }
    if (selected.value?.service === target) {
      ++findingSeq
      selected.value = null
      drawerVariant.value = null
    }
    await load()
  } catch (e) {
    error.value = `Could not delete service (${e.message}).`
  } finally {
    busy.value = false
  }
}

function setTheme(value) {
  theme.value = value
  applyTheme(value)
}

function clearFilters() {
  Object.assign(filters, { ...DEFAULT_FILTERS, sort: filters.sort, order: filters.order })
}

function removeChip(key) {
  filters[key] = DEFAULT_FILTERS[key]
}

function goApps() {
  filters.service = ''
  checkedIds.value = []
  activity.value = null
  overviewFindings.value = []
  appMap.value = null
  view.value = 'apps'
  syncUrl(true)
}

// Opens an app on the tab you are on, so switching apps keeps the same view of the new one; from
// the home it starts on the overview. `target` is an app name or { service, view }.
function openApp(target) {
  const serviceName = typeof target === 'string' ? target : target?.service
  if (!serviceName) return
  const wanted = typeof target === 'object' ? target?.view : ''
  const next = wanted || (view.value === 'apps' ? 'overview' : view.value)

  if (filters.service !== serviceName) {
    filters.service = serviceName
    Object.assign(filters, DEFAULT_FILTERS)
    checkedIds.value = []
    ++findingSeq
    selected.value = null
    drawerVariant.value = null
    activity.value = null
    overviewFindings.value = []
    findings.value = []
    attacks.value = []
    attackRows.value = []
  }
  if (next === 'stream') resetStream()
  view.value = next
  syncUrl(true)
}

// The tabs across every app: findings, attacks or stream.
function goGlobal(next, patch = {}) {
  filters.service = ''
  if (next === 'findings' || next === 'attacks') Object.assign(filters, DEFAULT_FILTERS, patch)
  if (next === 'stream') resetStream()
  checkedIds.value = []
  view.value = next
  syncUrl(true)
}

const goGlobalFindings = (patch = {}) => goGlobal('findings', patch)
const goGlobalAttacks = (patch = {}) => goGlobal('attacks', patch)

function drillIntoFindings(patch) {
  Object.assign(filters, DEFAULT_FILTERS, patch)
  view.value = 'findings'
  syncUrl(true)
}

function setView(next) {
  if (next === 'stream' && view.value !== 'stream') {
    resetStream()
  }
  view.value = next
  syncUrl(true)
}

function selectTab(id) {
  if (id === view.value) return
  if (!inApp.value) {
    if (id === 'apps') goApps()
    else goGlobal(id)
    return
  }
  setView(id)
}

// The columns that sort most first: counts and dates.
const DESCENDING = ['attacks', 'occurrences', 'last_seen', 'first_seen']

function toggleSort(column) {
  if (filters.sort === column) {
    const current = filters.order || (DESCENDING.includes(column) ? 'desc' : 'asc')
    filters.order = current === 'asc' ? 'desc' : 'asc'
  } else {
    filters.sort = column
    filters.order = DESCENDING.includes(column) ? 'desc' : 'asc'
  }
}

function toggleCheck(id) {
  if (checkedIds.value.includes(id)) {
    checkedIds.value = checkedIds.value.filter((x) => x !== id)
  } else {
    checkedIds.value = [...checkedIds.value, id]
  }
}

function toggleCheckAll() {
  const all = findings.value.map((f) => f.id)
  if (all.length && all.every((id) => checkedIds.value.includes(id))) {
    checkedIds.value = []
  } else {
    checkedIds.value = all
  }
}

async function onPopState() {
  syncingFromUrl = true
  const state = readUrlState(DEFAULT_FILTERS)
  view.value = state.view
  windowKey.value = state.windowKey
  Object.assign(filters, state.filters)
  if (state.findingId && selected.value?.id !== state.findingId) {
    openFinding(state.findingId)
  } else if (!state.findingId) {
    ++findingSeq
    selected.value = null
    drawerVariant.value = null
  }
  await nextTick()
  syncingFromUrl = false
}

function onKey(event) {
  if (event.key !== 'Escape') return
  if (exportOpen.value) { exportOpen.value = false; return }
  if (confirmDeleteService.value) { if (!busy.value) confirmDeleteService.value = null; return }
  if (selected.value) { closeDrawer(); return }
  if (checkedIds.value.length) checkedIds.value = []
}

function closeMenusOnOutsideClick() {
  exportOpen.value = false
}

watch(
  () => [view.value, filters.service, filters.apps, filters.environment, filters.severity, filters.rule, filters.status, filters.path, filters.sink, filters.sort, filters.order, windowKey.value],
  () => {
    syncUrl(false)
    load()
  },
)
watch(
  () => [view.value, filters.service],
  ([nextView, nextSvc], [, prevSvc]) => {
    if (nextSvc !== prevSvc) {
      if (nextView === 'stream' && streamRange.value !== 'live') {
        loadStreamRange(streamRange.value)
      } else {
        streamEvents.value = []
        pausedBuffer.value = []
      }
    }
  },
)
watch(
  () => filters.q,
  () => {
    syncUrl(false)
    clearTimeout(searchTimer)
    searchTimer = setTimeout(load, 250)
  },
)
watch(showToasts, (on) => {
  if (!on) toasts.value = []
})
// A new tab or app starts at the top, not where the previous one was scrolled to.
watch(
  () => [view.value, filters.service],
  () => mainEl.value?.scrollTo?.({ top: 0 }),
)

function stopSessionLoops() {
  stopListening?.()
  stopListening = null
  clearInterval(refreshTimer)
  refreshTimer = null
  clearTimeout(refreshSoonTimer)
  refreshSoonTimer = null
}

function startDashboard() {
  stopSessionLoops()
  load()
  if (initial.findingId && !selected.value) openFinding(initial.findingId)
  refreshTimer = setInterval(load, 5000)
  stopListening = listen({ onReports, onState: setLive })
}

function clearDashboardData() {
  summary.value = null
  activity.value = null
  findings.value = []
  overviewFindings.value = []
  attacks.value = []
  attackRows.value = []
  appMap.value = null
  selected.value = null
  drawerVariant.value = null
  checkedIds.value = []
  streamEvents.value = []
  pausedBuffer.value = []
  toasts.value = []
  loaded.value = false
  error.value = ''
}

function handleSessionExpired() {
  if (!authEnabled.value || !authenticated.value) return
  stopSessionLoops()
  setCsrfToken('')
  authenticated.value = false
  authUser.value = ''
  clearDashboardData()
}

function handleLoggedIn(status) {
  authEnabled.value = Boolean(status?.auth_enabled ?? true)
  authenticated.value = true
  authUser.value = status?.username || ''
  setCsrfToken(status?.csrf_token || '')
  startDashboard()
}

async function handleLogout() {
  try {
    await logout()
  } catch {
    // ignore network errors on sign-out and clear local state anyway
  }
  stopSessionLoops()
  setCsrfToken('')
  authenticated.value = false
  authUser.value = ''
  clearDashboardData()
}

onMounted(async () => {
  onUnauthorized(handleSessionExpired)
  clockTimer = setInterval(() => (now.value = Date.now()), 5000)
  window.addEventListener('keydown', onKey)
  window.addEventListener('popstate', onPopState)
  window.addEventListener('click', closeMenusOnOutsideClick)
  try {
    const status = await getAuthStatus()
    authEnabled.value = Boolean(status.auth_enabled)
    authenticated.value = Boolean(status.authenticated)
    authUser.value = status.username || ''
    setCsrfToken(status.csrf_token || '')
  } catch {
    // If collector is temporarily unreachable, fall through so the standard error banner retries.
    authEnabled.value = false
    authenticated.value = true
  } finally {
    authReady.value = true
  }
  if (canAccessDashboard.value) {
    startDashboard()
  }
})
onBeforeUnmount(() => {
  onUnauthorized(null)
  stopSessionLoops()
  clearInterval(clockTimer)
  clearTimeout(searchTimer)
  window.removeEventListener('keydown', onKey)
  window.removeEventListener('popstate', onPopState)
  window.removeEventListener('click', closeMenusOnOutsideClick)
})
</script>

<template>
  <div v-if="!authReady" class="flex min-h-screen items-center justify-center text-ink">
    <div class="flex items-center gap-3 text-sm text-ink-2">
      <img src="/kova-icon.png" alt="Kova" class="brand-logo h-8 w-8 rounded-xl" />
      <span>Loading Kova…</span>
    </div>
  </div>
  <LoginView
    v-else-if="authEnabled && !authenticated"
    :theme="theme"
    @logged-in="handleLoggedIn"
    @theme="setTheme"
  />
  <div v-else class="flex h-screen flex-col text-ink">
    <TopBar
      :services="services"
      :service="inApp ? filters.service : ''"
      :auth-user="authEnabled ? authUser : ''"
      @home="goApps"
      @open-app="openApp"
      @logout="handleLogout"
    >
      <div class="flex items-center gap-2">
        <SectionNav
          :items="tabs"
          :current="view"
          :label="inApp ? `${filters.service} sections` : 'Sections for all applications'"
          @select="selectTab"
        />
        <div v-if="showExport" class="flex shrink-0 items-center gap-1.5 py-2">
          <div class="relative" @click.stop>
            <button type="button" class="btn-sm" :aria-expanded="exportOpen" :title="exportLabel" @click="exportOpen = !exportOpen">
              <Icon name="download" class="h-3.5 w-3.5" /><span class="hidden sm:inline">Export</span>
              <Icon name="chevron-down" class="hidden h-3.5 w-3.5 text-ink-2 sm:block" />
            </button>
            <div v-if="exportOpen"
              class="glass-pop absolute right-0 top-full z-30 mt-1.5 w-60 rounded-xl border border-line p-1 shadow-pop">
              <p class="truncate px-2.5 pb-1 pt-1.5 text-[11px] font-medium text-ink-2">{{ exportLabel }}</p>
              <a :href="exportUrl('sarif', exportFilters)" class="side-item whitespace-nowrap text-xs" @click="exportOpen = false">
                <Icon name="file-code" class="h-3.5 w-3.5 shrink-0" />SARIF 2.1.0 (.sarif)
              </a>
              <a :href="exportUrl('csv', exportFilters)" class="side-item whitespace-nowrap text-xs" @click="exportOpen = false">
                <Icon name="table" class="h-3.5 w-3.5 shrink-0" />CSV spreadsheet (.csv)
              </a>
              <a :href="exportUrl('json', exportFilters)" class="side-item whitespace-nowrap text-xs" @click="exportOpen = false">
                <Icon name="braces" class="h-3.5 w-3.5 shrink-0" />Raw JSON (.json)
              </a>
            </div>
          </div>
          <button
            v-if="inApp"
            type="button"
            class="btn-sm text-ink-2 hover:text-critical"
            :title="`Delete all data for ${filters.service}`"
            :aria-label="`Delete all data for ${filters.service}`"
            @click="confirmDeleteService = filters.service"
          >
            <Icon name="trash" class="h-3.5 w-3.5" />
          </button>
        </div>
      </div>
    </TopBar>

    <main ref="mainEl" class="min-h-0 flex-1 overflow-y-auto">
      <div class="mx-auto flex min-h-full max-w-7xl flex-col space-y-4 px-4 py-5 sm:px-6 lg:px-7">
        <p v-if="error" class="flex items-center gap-2 rounded-2xl border border-critical/30 bg-surface px-4 py-3 text-sm" role="alert">
          <Icon name="triangle-alert" class="h-4 w-4 shrink-0 text-critical" />{{ error }}
        </p>

        <!-- Home: every application -->
        <AppsHome
          v-if="view === 'apps'"
          :services="services"
          :loaded="loaded"
          :now="now"
          :live="live"
          :command="command"
          @open-app="openApp"
          @open-all-findings="(patch) => goGlobalFindings(patch)"
          @open-all-attacks="goGlobalAttacks"
          @delete-service="(s) => (confirmDeleteService = s)"
        />

        <!-- One app at a glance: vulnerabilities, attacks and exposure together -->
        <AppOverview
          v-else-if="view === 'overview'"
          :service="filters.service"
          :app="currentApp"
          :map="appMap"
          :activity="activity"
          :findings="overviewFindings"
          :window-key="windowKey"
          :now="now"
          :selected-id="selected ? selected.id : null"
          @go="selectTab"
          @drill="drillIntoFindings"
          @window="(w) => (windowKey = w)"
          @open-finding="(f) => openFinding(f.id, f)"
        />

        <!-- Vulnerabilities: the triage table, for one app or for all of them -->
        <section v-else-if="view === 'findings'" class="card overflow-hidden">
          <div class="flex flex-wrap items-center gap-2 border-b border-line px-5 py-3.5">
            <label class="relative w-full sm:w-72">
              <Icon name="search" class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-2" />
              <input v-model="filters.q" type="search" placeholder="Search path, file, param, SQL…"
                class="input w-full pl-9" aria-label="Search vulnerabilities" />
            </label>
            <select v-if="environments.length" v-model="filters.environment" class="input" aria-label="Environment">
              <option value="">Any environment</option>
              <option v-for="env in environments" :key="env" :value="env">{{ env }}</option>
            </select>
            <select v-model="filters.severity" class="input" aria-label="Severity">
              <option value="">Any severity</option>
              <option v-for="s in SEVERITIES" :key="s" :value="s">{{ SEVERITY[s].label }}</option>
            </select>
            <select v-model="filters.rule" class="input" aria-label="Rule">
              <option value="">Any rule</option>
              <option v-for="r in rules" :key="r" :value="r">{{ rule(r).label }}</option>
            </select>
            <select v-model="filters.status" class="input" aria-label="Status">
              <option value="">Any status</option>
              <option v-for="(label, value) in STATUSES" :key="value" :value="value">{{ label }}</option>
            </select>

            <div class="ml-auto flex items-center gap-2">
              <button type="button" class="btn-sm" :title="dense ? 'Comfortable rows' : 'Compact rows'"
                @click="dense = !dense">
                <Icon name="sliders" class="h-3.5 w-3.5" />{{ dense ? 'Compact' : 'Comfortable' }}
              </button>
              <span class="text-xs tabular-nums text-ink-2">{{ findings.length }} shown</span>
            </div>
          </div>

          <div v-if="activeChips.length" class="flex flex-wrap items-center gap-2 border-b border-line bg-surface-2 px-5 py-2.5">
            <span v-for="c in activeChips" :key="c.key" class="chip">
              {{ c.label }}
              <button type="button" class="rounded-full p-0.5 text-ink-2 hover:bg-surface-3 hover:text-ink"
                :aria-label="`Remove ${c.label}`" @click="removeChip(c.key)">
                <Icon name="x" class="h-3 w-3" />
              </button>
            </span>
            <button type="button" class="ml-1 text-xs font-medium text-accent-ink hover:underline" @click="clearFilters">
              Clear all
            </button>
          </div>

          <FindingsTable
            :findings="findings"
            :show-service="!filters.service"
            :selected-id="selected ? selected.id : null"
            :checked-ids="checkedIds"
            :sort="filters.sort"
            :order="filters.order"
            :dense="dense"
            :now="now"
            :loaded="loaded"
            :filtered="filtered"
            :empty-text="filters.status === 'open' ? 'No open vulnerabilities' : ''"
            @select="(f) => openFinding(f.id, f)"
            @sort="toggleSort"
            @toggle-check="toggleCheck"
            @toggle-all="toggleCheckAll"
            @clear="clearFilters"
          />
        </section>

        <!-- Attacks: the attack log -->
        <AttacksView
          v-else-if="view === 'attacks'"
          :attacks="attacks"
          :apps="filters.service ? '' : filters.apps"
          :selected-id="selected ? selected.id : null"
          :now="now"
          :show-service="!filters.service"
          :loaded="loaded"
          @open-finding="(f) => openFinding(f.id, f)"
          @clear-apps="filters.apps = ''"
          @visible-rows="(list) => (attackRows = list)"
        />

        <!-- Live: requests as they arrive (starts empty, "from now") -->
        <StreamView
          v-else-if="view === 'stream'"
          :reports="streamEvents"
          :range="streamRange"
          :loading="streamLoading"
          :paused="streamPaused"
          :buffered="pausedBuffer.length"
          :now="now"
          :live="live"
          :show-service="!filters.service"
          @open="(id) => openFinding(id)"
          @toggle-pause="toggleStreamPause"
          @range="loadStreamRange"
          @clear="clearStream"
        />

        <!-- Endpoints: every route, run by a request or not yet -->
        <EndpointsView
          v-else-if="view === 'endpoints'"
          :map="appMap"
          :loading="mapLoading"
          :now="now"
          @filter-path="({ path, hasOpen }) => drillIntoFindings({ path, status: hasOpen ? 'open' : '' })"
        />

        <!-- Protection: live hot-reload runtime policy (global or per-app) -->
        <PolicyView
          v-else-if="view === 'policy'"
          :service="inApp ? filters.service : ''"
          :now="now"
          @open-app="openApp"
        />

        <!-- Crypto / CBOM: runtime cryptography inventory & CycloneDX 1.6 export -->
        <CryptoView
          v-else-if="view === 'crypto'"
          :service="inApp ? filters.service : ''"
          :now="now"
        />

        <!-- Alerts: real-time webhooks (Slack, Discord, Teams, HMAC-SHA256 generic) -->
        <AlertsView
          v-else-if="view === 'alerts'"
          :service="inApp ? filters.service : ''"
          :services="services"
          :environments="environments"
          :now="now"
        />

        <!-- Map: the routes, the sinks they reach and the attacks on them -->
        <EndpointMap
          v-else
          :map="appMap"
          :loading="mapLoading"
          @open-finding="(id) => openFinding(id)"
          @filter-path="({ path, hasOpen }) => drillIntoFindings({ path, status: hasOpen ? 'open' : '' })"
          @filter-sink="({ sink, hasOpen }) => drillIntoFindings({ sink, status: hasOpen ? 'open' : '' })"
        />

        <!-- At the bottom of every page: the theme, out of the way -->
        <footer class="!mt-auto flex flex-wrap items-center justify-between gap-3 border-t border-line pt-4 text-xs text-ink-2">
          <span class="inline-flex items-center gap-2">
            <img src="/kova-icon.png" alt="" class="h-4 w-4 rounded" />Kova · Find the flaws. Stop the attacks.
          </span>
          <span class="inline-flex items-center gap-2">Theme<ThemeSwitch :theme="theme" @change="setTheme" /></span>
        </footer>
      </div>
    </main>

    <!-- Floating bulk triage bar (vulnerabilities table only) -->
    <Transition name="toast">
      <div v-if="view === 'findings' && checkedIds.length"
        class="fixed bottom-5 left-1/2 z-30 flex w-[calc(100%-2rem)] max-w-3xl -translate-x-1/2 flex-wrap items-center gap-2 rounded-2xl border border-line glass-pop px-4 py-3 shadow-pop">
        <span class="text-xs font-semibold tabular-nums">{{ checkedIds.length }} selected</span>
        <input
          v-model="bulkNote"
          type="text"
          placeholder="Optional triage note…"
          class="input h-8 min-w-[10rem] flex-1 text-xs"
          maxlength="300"
          aria-label="Bulk triage note"
        />
        <div class="flex flex-wrap items-center gap-1.5">
          <button
            v-for="(label, value) in STATUSES"
            :key="value"
            type="button"
            class="btn-sm"
            :disabled="busy"
            @click="applyBulkStatus(value)"
          >{{ label }}</button>
          <button type="button" class="grid h-8 w-8 place-items-center rounded-lg text-ink-2 hover:bg-surface-2 hover:text-ink"
            title="Clear selection" aria-label="Clear selection" @click="checkedIds = []">
            <Icon name="x" class="h-4 w-4" />
          </button>
        </div>
      </div>
    </Transition>

    <!-- A finding's detail, over the whole window -->
    <Transition name="sheet">
      <FindingDrawer
        v-if="selected"
        :finding="selected"
        :variant="drawerMode"
        :back-label="drawerBackLabel"
        :position="drawerPosition"
        :can-prev="selectedIndex > 0"
        :can-next="selectedIndex >= 0 && selectedIndex < drawerList.length - 1"
        :now="now"
        :busy="busy"
        class="fixed inset-0 z-40"
        @close="closeDrawer"
        @prev="stepFinding(-1)"
        @next="stepFinding(1)"
        @status="changeStatus"
        @add-note="handleAddNote"
        @delete-note="handleDeleteNote"
        @open="({ id, variant }) => openFinding(id, null, variant)"
      />
    </Transition>

    <!-- Delete service confirmation modal -->
    <ConfirmModal
      v-if="confirmDeleteService"
      title="Delete application data?"
      :message="`This permanently deletes all findings, routes, triage notes, and activity events for '${confirmDeleteService}'. Agents can still report new data later.`"
      confirm-label="Delete application"
      danger
      :busy="busy"
      @confirm="confirmPurgeService"
      @cancel="confirmDeleteService = null"
    />

    <Toasts v-if="showToasts" :toasts="toasts" @dismiss="dismissToast"
      @open="(t) => { dismissToast(t.id); openFinding(t.report.finding_id, null, 'attack') }" />
  </div>
</template>
