<script setup>
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { deletePolicy, getPolicies, getPolicyDetail, savePolicy } from '../api'
import { ago, appAvatarClass, appInitials, exactDate, rule } from '../format'
import Icon from './Icon.vue'
import SeverityChip from './SeverityChip.vue'

const props = defineProps({
  service: { type: String, default: '' }, // '' edits global defaults ('*')
  now: { type: Number, default: () => Date.now() },
})
const emit = defineEmits(['open-app'])

const PRESET_PATHS = ['/health', '/healthz', '/ready', '/metrics', '/static/*', '/assets/*', '/favicon.ico']

const isGlobal = computed(() => !props.service)
const target = computed(() => props.service || '*')

const loading = ref(true)
const saving = ref(false)
const loadError = ref('')
const saveError = ref('')
const savedNotice = ref('')
const detail = ref(null)
const allPolicies = ref([])
const pathInput = ref('')
const pathError = ref('')
const ruleQuery = ref('')

const draft = reactive({
  enabled: null,
  mode: null,
  block_rules: null,
  unblock_rules: null,
  disabled_rules: null,
  exclude_paths: null,
})

let reqSeq = 0
let noticeTimer = null

function cloneList(list) {
  return Array.isArray(list) ? [...list] : null
}

function hydrateFromDetail(data) {
  detail.value = data
  const p = data?.policy
  draft.enabled = p ? p.enabled : null
  draft.mode = p ? p.mode : null
  draft.block_rules = cloneList(p?.block_rules)
  draft.unblock_rules = cloneList(p?.unblock_rules)
  draft.disabled_rules = cloneList(p?.disabled_rules)
  draft.exclude_paths = cloneList(p?.exclude_paths)
}

async function fetchPolicy() {
  const seq = ++reqSeq
  loading.value = true
  loadError.value = ''
  saveError.value = ''
  try {
    const [data, list] = await Promise.all([
      getPolicyDetail(target.value),
      isGlobal.value ? getPolicies() : Promise.resolve(null),
    ])
    if (seq !== reqSeq) return
    hydrateFromDetail(data)
    allPolicies.value = list?.policies ?? []
  } catch (e) {
    if (seq === reqSeq) loadError.value = `Could not load policy (${e.message}).`
  } finally {
    if (seq === reqSeq) loading.value = false
  }
}

watch(target, () => {
  savedNotice.value = ''
  pathInput.value = ''
  pathError.value = ''
  fetchPolicy()
}, { immediate: true })

onBeforeUnmount(() => clearTimeout(noticeTimer))

const globalPolicy = computed(() => (isGlobal.value ? null : detail.value?.global || null))
const hasOverride = computed(() => Boolean(detail.value?.policy))
const effective = computed(() => detail.value?.effective || null)

const previewEnabled = computed(() => (draft.enabled !== null ? draft.enabled : (globalPolicy.value?.enabled ?? null)))
const previewMode = computed(() => (draft.mode !== null ? draft.mode : (globalPolicy.value?.mode ?? null)))
const previewBlockRules = computed(() => (draft.block_rules !== null ? draft.block_rules : (globalPolicy.value?.block_rules ?? [])))
const previewUnblockRules = computed(() => (draft.unblock_rules !== null ? draft.unblock_rules : (globalPolicy.value?.unblock_rules ?? [])))
const previewDisabledRules = computed(() => (draft.disabled_rules !== null ? draft.disabled_rules : (globalPolicy.value?.disabled_rules ?? [])))
const previewExcludePaths = computed(() => (draft.exclude_paths !== null ? draft.exclude_paths : (globalPolicy.value?.exclude_paths ?? [])))

const rulesList = computed(() => detail.value?.rules || [])
const blockableRules = computed(() => rulesList.value.filter((r) => r.blockable))
const postureRules = computed(() => rulesList.value.filter((r) => !r.blockable))

const filteredBlockable = computed(() => {
  const q = ruleQuery.value.trim().toLowerCase()
  if (!q) return blockableRules.value
  return blockableRules.value.filter((r) => r.id.includes(q) || rule(r.id).label.toLowerCase().includes(q) || r.category.includes(q))
})
const filteredPosture = computed(() => {
  const q = ruleQuery.value.trim().toLowerCase()
  if (!q) return postureRules.value
  return postureRules.value.filter((r) => r.id.includes(q) || rule(r.id).label.toLowerCase().includes(q) || r.category.includes(q))
})

function isRuleDisabled(ruleId) {
  return previewDisabledRules.value.includes(ruleId)
}

function isRuleBlocked(ruleId) {
  if (isRuleDisabled(ruleId)) return false
  if (previewUnblockRules.value.includes(ruleId)) return false
  if (previewBlockRules.value.length > 0) return previewBlockRules.value.includes(ruleId)
  return true
}

const blockedCount = computed(() => blockableRules.value.filter((r) => isRuleBlocked(r.id)).length)
const usingAllowlist = computed(() => previewBlockRules.value.length > 0)

function snapshot(p) {
  return JSON.stringify({
    enabled: p?.enabled ?? null,
    mode: p?.mode ?? null,
    block_rules: p?.block_rules ?? null,
    unblock_rules: p?.unblock_rules ?? null,
    disabled_rules: p?.disabled_rules ?? null,
    exclude_paths: p?.exclude_paths ?? null,
  })
}

const isDirty = computed(() => snapshot(draft) !== snapshot(detail.value?.policy))

const appOverrides = computed(() => allPolicies.value.filter((p) => p.service !== '*'))

function toggleBlock(ruleId) {
  if (isRuleDisabled(ruleId)) return
  if (usingAllowlist.value) {
    const allowed = new Set(previewBlockRules.value)
    const unblocked = new Set(previewUnblockRules.value)
    if (isRuleBlocked(ruleId)) {
      allowed.delete(ruleId)
      unblocked.add(ruleId)
    } else {
      allowed.add(ruleId)
      unblocked.delete(ruleId)
    }
    draft.block_rules = [...allowed]
    draft.unblock_rules = [...unblocked]
    return
  }
  const unblocked = new Set(previewUnblockRules.value)
  if (unblocked.has(ruleId)) unblocked.delete(ruleId)
  else unblocked.add(ruleId)
  draft.block_rules = []
  draft.unblock_rules = [...unblocked]
}

function toggleDetect(ruleId) {
  const disabled = new Set(previewDisabledRules.value)
  if (disabled.has(ruleId)) disabled.delete(ruleId)
  else disabled.add(ruleId)
  draft.disabled_rules = [...disabled]
}

function blockAllRules() {
  draft.block_rules = []
  draft.unblock_rules = []
}

function unblockAllRules() {
  draft.block_rules = []
  draft.unblock_rules = blockableRules.value.map((r) => r.id)
}

function switchToBlockAllDefault() {
  const allowed = new Set(previewBlockRules.value)
  const unblocked = new Set(previewUnblockRules.value)
  for (const r of blockableRules.value) {
    if (!allowed.has(r.id)) unblocked.add(r.id)
  }
  draft.block_rules = []
  draft.unblock_rules = [...unblocked]
}

function addPath(raw) {
  const cleaned = String(raw || '').trim()
  if (!cleaned) return
  if (!cleaned.startsWith('/')) {
    pathError.value = 'Path patterns must start with "/" (e.g. /health or /static/*).'
    return
  }
  if (cleaned.length > 200) {
    pathError.value = 'Path pattern must be 200 characters or fewer.'
    return
  }
  pathError.value = ''
  const next = [...previewExcludePaths.value]
  if (!next.includes(cleaned)) next.push(cleaned)
  draft.exclude_paths = next
  pathInput.value = ''
}

function addPathsFromInput() {
  const parts = pathInput.value.split(',').map((s) => s.trim()).filter(Boolean)
  if (!parts.length) return
  for (const p of parts) {
    if (!p.startsWith('/')) {
      pathError.value = `Pattern "${p}" must start with "/".`
      return
    }
  }
  pathError.value = ''
  const next = [...previewExcludePaths.value]
  for (const p of parts) {
    if (!next.includes(p)) next.push(p)
  }
  draft.exclude_paths = next
  pathInput.value = ''
}

function removePath(pat) {
  draft.exclude_paths = previewExcludePaths.value.filter((p) => p !== pat)
}

function showSaved(msg) {
  savedNotice.value = msg
  clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => (savedNotice.value = ''), 3500)
}

async function handleSave() {
  saving.value = true
  saveError.value = ''
  try {
    const payload = {
      enabled: draft.enabled,
      mode: draft.mode,
      block_rules: draft.block_rules,
      unblock_rules: draft.unblock_rules,
      disabled_rules: draft.disabled_rules,
      exclude_paths: draft.exclude_paths,
    }
    const updated = await savePolicy(target.value, payload)
    hydrateFromDetail(updated)
    if (isGlobal.value) {
      const list = await getPolicies()
      allPolicies.value = list?.policies ?? []
    }
    showSaved(`Policy v${updated.effective.version} saved — agents will pick it up on their next poll.`)
  } catch (e) {
    saveError.value = e.message
  } finally {
    saving.value = false
  }
}

async function handleReset() {
  saving.value = true
  saveError.value = ''
  try {
    const updated = await deletePolicy(target.value)
    hydrateFromDetail(updated)
    if (isGlobal.value) {
      const list = await getPolicies()
      allPolicies.value = list?.policies ?? []
    }
    showSaved(isGlobal.value ? 'Global policy cleared — agents use their local environment.' : `Cleared override for ${props.service}.`)
  } catch (e) {
    saveError.value = e.message
  } finally {
    saving.value = false
  }
}

const statusSummary = computed(() => {
  if (!effective.value) return ''
  if (hasOverride.value) {
    return `Custom policy · v${detail.value.policy.version}${detail.value.policy.updated_at ? ` · updated ${ago(detail.value.policy.updated_at, props.now)}` : ''}`
  }
  if (!isGlobal.value && globalPolicy.value) {
    return `Inheriting global default · v${globalPolicy.value.version}`
  }
  return 'Using agent environment defaults'
})
</script>

<template>
  <div class="space-y-5">
    <!-- Header & primary actions -->
    <section class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex min-w-0 items-center gap-3.5">
        <span
          v-if="!isGlobal"
          class="grid h-12 w-12 shrink-0 place-items-center rounded-2xl text-sm font-bold text-white shadow-sm"
          :class="appAvatarClass(service)"
        >{{ appInitials(service) }}</span>
        <span v-else class="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-accent-soft text-accent-ink">
          <Icon name="sliders" class="h-6 w-6" />
        </span>
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <h1 class="truncate text-2xl font-semibold tracking-tight">
              {{ isGlobal ? 'Global protection policy' : `${service} · Protection` }}
            </h1>
            <span class="tag shrink-0" :title="effective?.updated_at ? exactDate(effective.updated_at) : ''">
              {{ statusSummary }}
            </span>
          </div>
          <p class="mt-0.5 text-sm text-ink-2">
            <template v-if="isGlobal">
              Default runtime policy inherited by every connected app unless overridden per application.
            </template>
            <template v-else>
              Live runtime overrides for <strong class="font-medium text-ink">{{ service }}</strong> — hot-reloaded by connected agents without restarting.
            </template>
          </p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <button
          v-if="hasOverride"
          type="button"
          class="btn"
          :disabled="saving || loading"
          @click="handleReset"
        >
          <Icon name="trash" class="h-4 w-4 text-ink-2" />
          {{ isGlobal ? 'Clear global policy' : 'Reset to defaults' }}
        </button>
        <button
          type="button"
          class="btn-primary"
          :disabled="saving || loading || !isDirty"
          @click="handleSave"
        >
          <Icon name="check" class="h-4 w-4" />
          {{ saving ? 'Saving…' : 'Save policy' }}
        </button>
      </div>
    </section>

    <p v-if="loadError" class="flex items-center gap-2 rounded-2xl border border-critical/30 bg-surface px-4 py-3 text-sm" role="alert">
      <Icon name="triangle-alert" class="h-4 w-4 shrink-0 text-critical" />{{ loadError }}
    </p>
    <p v-if="saveError" class="flex items-center gap-2 rounded-2xl border border-critical/30 bg-surface px-4 py-3 text-sm" role="alert">
      <Icon name="triangle-alert" class="h-4 w-4 shrink-0 text-critical" />{{ saveError }}
    </p>
    <p v-if="savedNotice" class="tone-good tone-bg flex items-center gap-2 rounded-2xl border border-good/25 px-4 py-3 text-sm text-good" role="status">
      <Icon name="check-circle" class="h-4 w-4 shrink-0" />{{ savedNotice }}
    </p>

    <!-- Loading skeleton -->
    <section v-if="loading" class="grid gap-4 md:grid-cols-2">
      <div v-for="n in 2" :key="n" class="card space-y-3 p-5">
        <span class="skeleton block h-4 w-40"></span>
        <span class="skeleton block h-9 w-64"></span>
        <span class="skeleton block h-3 w-full"></span>
      </div>
    </section>

    <template v-else-if="detail">
      <!-- Top controls: Kill-switch + Enforcement mode -->
      <section class="grid gap-4 md:grid-cols-2">
        <div class="card space-y-3 p-5">
          <div class="flex items-center justify-between gap-2">
            <div>
              <h2 class="text-sm font-semibold">Agent inspection</h2>
              <p class="text-xs text-ink-2">Emergency kill-switch to pause instrumentation live.</p>
            </div>
            <span class="tag">{{ draft.enabled === null ? 'Inherited' : 'Custom' }}</span>
          </div>
          <div class="segmented" role="group" aria-label="Agent status">
            <button type="button" :aria-pressed="draft.enabled === null" @click="draft.enabled = null">
              {{ isGlobal ? 'Inherit env' : 'Inherit' }}
            </button>
            <button type="button" :aria-pressed="draft.enabled === true" @click="draft.enabled = true">
              Active
            </button>
            <button type="button" :aria-pressed="draft.enabled === false" @click="draft.enabled = false">
              Paused
            </button>
          </div>
          <p v-if="previewEnabled === false" class="flex items-center gap-1.5 text-xs font-medium text-critical">
            <Icon name="triangle-alert" class="h-3.5 w-3.5 shrink-0" />
            Kill-switch active: requests are not inspected or blocked while paused.
          </p>
          <p v-else class="text-xs text-ink-2">
            Effective state: <strong class="font-medium text-ink">{{ previewEnabled === true ? 'Active' : 'Agent local IAST_ENABLED' }}</strong>.
          </p>
        </div>

        <div class="card space-y-3 p-5">
          <div class="flex items-center justify-between gap-2">
            <div>
              <h2 class="text-sm font-semibold">Enforcement mode</h2>
              <p class="text-xs text-ink-2">Report observes silently; Block stops exploits with HTTP 403.</p>
            </div>
            <span class="tag">{{ draft.mode === null ? 'Inherited' : 'Custom' }}</span>
          </div>
          <div class="segmented" role="group" aria-label="Enforcement mode">
            <button type="button" :aria-pressed="draft.mode === null" @click="draft.mode = null">
              {{ isGlobal ? 'Inherit env' : 'Inherit' }}
            </button>
            <button type="button" :aria-pressed="draft.mode === 'report'" @click="draft.mode = 'report'">
              Report (IAST)
            </button>
            <button type="button" :aria-pressed="draft.mode === 'block'" @click="draft.mode = 'block'">
              Block (RASP)
            </button>
          </div>
          <p class="text-xs text-ink-2">
            Effective mode:
            <strong class="font-medium text-ink">
              {{ previewMode === 'block' ? 'Block (RASP)' : previewMode === 'report' ? 'Report (IAST)' : 'Agent local IAST_MODE' }}
            </strong>.
            In Block mode, all blockable rules below are blocked by default unless toggled off.
          </p>
        </div>
      </section>

      <!-- Per-rule RASP blocking & detection matrix -->
      <section class="card overflow-hidden">
        <div class="flex flex-wrap items-center justify-between gap-3 border-b border-line px-5 py-4">
          <div>
            <div class="flex items-center gap-2">
              <h2 class="text-sm font-semibold">Per-rule blocking &amp; detection</h2>
              <span class="tag tabular-nums">{{ blockedCount }} / {{ blockableRules.length }} blocking</span>
            </div>
            <p class="mt-0.5 text-xs text-ink-2">
              All blockable exploit rules default to <strong>Block</strong>. Toggle any rule off to keep detecting and reporting it without blocking requests.
            </p>
          </div>
          <div class="flex flex-wrap items-center gap-2">
            <label class="relative w-44 sm:w-52">
              <Icon name="search" class="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-2" />
              <input v-model="ruleQuery" type="search" placeholder="Filter rules…" class="input h-8 w-full pl-8 text-xs" aria-label="Filter rules" />
            </label>
            <button type="button" class="btn-sm" @click="blockAllRules">
              <Icon name="shield-check" class="h-3.5 w-3.5 text-good" />Block all
            </button>
            <button type="button" class="btn-sm" @click="unblockAllRules">
              <Icon name="shield" class="h-3.5 w-3.5 text-warning" />Unblock all
            </button>
          </div>
        </div>

        <div v-if="usingAllowlist" class="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-surface-2 px-5 py-2.5 text-xs text-ink-2">
          <span class="flex items-center gap-1.5">
            <Icon name="info" class="h-3.5 w-3.5 shrink-0 text-accent-ink" />
            Allowlist mode (<code class="font-mono text-ink">block_rules</code>) is active: only {{ previewBlockRules.length }} listed rule(s) will block.
          </span>
          <button type="button" class="font-medium text-accent-ink hover:underline" @click="switchToBlockAllDefault">
            Convert to block-all with exclusions
          </button>
        </div>

        <div class="overflow-x-auto">
          <table class="w-full text-left text-sm">
            <thead class="border-b border-line bg-surface-2 text-xs text-ink-2">
              <tr>
                <th class="py-2.5 pl-5 pr-3 font-medium">Rule</th>
                <th class="w-28 px-3 py-2.5 font-medium">Severity</th>
                <th class="w-44 px-3 py-2.5 font-medium">Effective behavior</th>
                <th class="w-32 px-3 py-2.5 text-center font-medium">Block (RASP)</th>
                <th class="w-28 py-2.5 pl-3 pr-5 text-center font-medium">Detect</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-line">
              <tr v-for="r in filteredBlockable" :key="r.id" class="transition hover:bg-surface-2/60">
                <td class="py-3 pl-5 pr-3">
                  <div class="flex items-center gap-2.5">
                    <Icon :name="rule(r.id).icon" class="h-4 w-4 shrink-0 text-ink-2" />
                    <div class="min-w-0">
                      <p class="font-medium leading-tight">{{ rule(r.id).label }}</p>
                      <p class="font-mono text-[11px] text-muted">{{ r.id }}</p>
                    </div>
                  </div>
                </td>
                <td class="px-3 py-3"><SeverityChip :severity="r.severity" /></td>
                <td class="px-3 py-3">
                  <span v-if="isRuleDisabled(r.id)" class="inline-flex items-center gap-1 rounded-full bg-surface-3 px-2.5 py-0.5 text-xs font-medium text-muted">
                    Silenced
                  </span>
                  <span
                    v-else-if="isRuleBlocked(r.id)"
                    class="tone-bg inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold"
                    :class="previewMode === 'report' ? 'tone-accent text-accent-ink' : 'tone-good text-good'"
                  >
                    <Icon name="shield-check" class="tone-icon h-3.5 w-3.5" />
                    {{ previewMode === 'report' ? 'Report (mode=report)' : 'Blocking' }}
                  </span>
                  <span v-else class="tone-warning tone-bg inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold text-warning">
                    <Icon name="circle-alert" class="tone-icon h-3.5 w-3.5" />
                    Report only
                  </span>
                </td>
                <td class="px-3 py-3 text-center">
                  <button
                    type="button"
                    role="switch"
                    :aria-checked="isRuleBlocked(r.id)"
                    :aria-label="`Block ${rule(r.id).label}`"
                    :disabled="isRuleDisabled(r.id)"
                    class="relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent disabled:cursor-not-allowed disabled:opacity-40"
                    :class="isRuleBlocked(r.id) ? 'bg-good' : 'bg-surface-3 border-line'"
                    @click="toggleBlock(r.id)"
                  >
                    <span
                      class="pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-sm transition-transform"
                      :class="isRuleBlocked(r.id) ? 'translate-x-5' : 'translate-x-1'"
                    ></span>
                  </button>
                </td>
                <td class="py-3 pl-3 pr-5 text-center">
                  <button
                    type="button"
                    role="switch"
                    :aria-checked="!isRuleDisabled(r.id)"
                    :aria-label="`Detect ${rule(r.id).label}`"
                    class="relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                    :class="!isRuleDisabled(r.id) ? 'bg-accent' : 'bg-surface-3 border-line'"
                    @click="toggleDetect(r.id)"
                  >
                    <span
                      class="pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-sm transition-transform"
                      :class="!isRuleDisabled(r.id) ? 'translate-x-5' : 'translate-x-1'"
                    ></span>
                  </button>
                </td>
              </tr>

              <!-- Posture-only rules -->
              <tr v-for="r in filteredPosture" :key="r.id" class="bg-surface-2/30 transition hover:bg-surface-2/60">
                <td class="py-3 pl-5 pr-3">
                  <div class="flex items-center gap-2.5">
                    <Icon :name="rule(r.id).icon" class="h-4 w-4 shrink-0 text-ink-2" />
                    <div class="min-w-0">
                      <p class="font-medium leading-tight">{{ rule(r.id).label }}</p>
                      <p class="font-mono text-[11px] text-muted">{{ r.id }} · posture</p>
                    </div>
                  </div>
                </td>
                <td class="px-3 py-3"><SeverityChip :severity="r.severity" /></td>
                <td class="px-3 py-3">
                  <span v-if="isRuleDisabled(r.id)" class="inline-flex items-center gap-1 rounded-full bg-surface-3 px-2.5 py-0.5 text-xs font-medium text-muted">
                    Silenced
                  </span>
                  <span v-else class="tag">Report only (posture)</span>
                </td>
                <td class="px-3 py-3 text-center text-xs text-muted">—</td>
                <td class="py-3 pl-3 pr-5 text-center">
                  <button
                    type="button"
                    role="switch"
                    :aria-checked="!isRuleDisabled(r.id)"
                    :aria-label="`Detect ${rule(r.id).label}`"
                    class="relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
                    :class="!isRuleDisabled(r.id) ? 'bg-accent' : 'bg-surface-3 border-line'"
                    @click="toggleDetect(r.id)"
                  >
                    <span
                      class="pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-sm transition-transform"
                      :class="!isRuleDisabled(r.id) ? 'translate-x-5' : 'translate-x-1'"
                    ></span>
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      <!-- Excluded paths -->
      <section class="card space-y-3 p-5">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 class="text-sm font-semibold">Excluded paths</h2>
            <p class="text-xs text-ink-2">
              Skip instrumentation completely on noisy or latency-critical endpoints. Supports <code class="font-mono text-ink">*</code> wildcards.
            </p>
          </div>
          <span class="tag">{{ draft.exclude_paths === null ? 'Inherited' : 'Custom' }}</span>
        </div>

        <form class="flex flex-wrap gap-2" @submit.prevent="addPathsFromInput">
          <input
            v-model="pathInput"
            type="text"
            placeholder="/health, /metrics, /static/*"
            class="input min-w-[14rem] flex-1 font-mono text-xs"
            aria-label="Add excluded path pattern"
          />
          <button type="submit" class="btn">
            <Icon name="plus" class="h-4 w-4" />Add pattern
          </button>
        </form>
        <p v-if="pathError" class="text-xs text-critical">{{ pathError }}</p>

        <div class="flex flex-wrap items-center gap-1.5 text-xs">
          <span class="text-ink-2">Quick add:</span>
          <button
            v-for="preset in PRESET_PATHS"
            :key="preset"
            type="button"
            class="rounded-lg border border-line bg-surface-2 px-2 py-0.5 font-mono text-[11px] text-ink-2 transition hover:border-accent/40 hover:text-ink disabled:opacity-40"
            :disabled="previewExcludePaths.includes(preset)"
            @click="addPath(preset)"
          >+ {{ preset }}</button>
        </div>

        <div v-if="previewExcludePaths.length" class="flex flex-wrap gap-2 pt-1">
          <span v-for="pat in previewExcludePaths" :key="pat" class="chip font-mono">
            {{ pat }}
            <button
              type="button"
              class="rounded-full p-0.5 text-ink-2 hover:bg-surface-3 hover:text-ink"
              :aria-label="`Remove ${pat}`"
              @click="removePath(pat)"
            >
              <Icon name="x" class="h-3 w-3" />
            </button>
          </span>
        </div>
        <p v-else class="text-xs text-muted">
          No path exclusions set in policy (agents still honor their local <code class="font-mono">IAST_EXCLUDE_PATHS</code> env var when inherited).
        </p>
      </section>

      <!-- Per-app overrides summary when viewing Global policy -->
      <section v-if="isGlobal && appOverrides.length" class="card space-y-3 p-5">
        <div>
          <h2 class="text-sm font-semibold">Application overrides</h2>
          <p class="text-xs text-ink-2">Apps with their own policy overriding global defaults.</p>
        </div>
        <div class="flex flex-wrap gap-2">
          <button
            v-for="p in appOverrides"
            :key="p.service"
            type="button"
            class="btn-sm"
            @click="emit('open-app', { service: p.service, view: 'policy' })"
          >
            <span class="grid h-4 w-4 place-items-center rounded text-[9px] font-bold text-white" :class="appAvatarClass(p.service)">
              {{ appInitials(p.service) }}
            </span>
            <span>{{ p.service }}</span>
            <span class="text-muted">v{{ p.version }}</span>
            <Icon name="arrow-right" class="h-3 w-3 text-ink-2" />
          </button>
        </div>
      </section>
    </template>
  </div>
</template>
