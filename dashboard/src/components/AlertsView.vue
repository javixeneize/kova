<script setup>
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import {
  createWebhook,
  deleteWebhook,
  getWebhookDeliveries,
  getWebhooks,
  testWebhook,
  updateWebhook,
} from '../api'
import { SEVERITY, ago, appAvatarClass, appInitials, exactDate } from '../format'
import ConfirmModal from './ConfirmModal.vue'
import Icon from './Icon.vue'

const props = defineProps({
  service: { type: String, default: '' },
  services: { type: Array, default: () => [] },
  environments: { type: Array, default: () => [] },
  now: { type: Number, default: () => Date.now() },
})

const PROVIDERS = [
  {
    id: 'slack',
    label: 'Slack',
    hint: 'Incoming Webhook (Block Kit)',
    placeholder: 'https://hooks.slack.com/services/<workspace>/<channel>/<token>',
  },
  {
    id: 'discord',
    label: 'Discord',
    hint: 'Channel Webhook (Rich Embeds)',
    placeholder: 'https://discord.com/api/webhooks/<id>/<token>',
  },
  {
    id: 'teams',
    label: 'Microsoft Teams',
    hint: 'Workflows / Incoming Webhook (Adaptive Card)',
    placeholder: 'https://example.webhook.office.com/webhookb2/...',
  },
  {
    id: 'generic',
    label: 'Generic JSON',
    hint: 'Custom HTTP POST with HMAC-SHA256 signing',
    placeholder: 'https://ops.example.com/webhooks/kova',
  },
]

const EVENT_OPTIONS = [
  {
    id: 'finding.new',
    label: 'New vulnerabilities',
    desc: 'Fires when a new flaw is discovered or a previously fixed finding reopens.',
  },
  {
    id: 'attack.exploited',
    label: 'Exploited attacks',
    desc: 'Fires when a live exploit reaches a sink without being blocked.',
  },
  {
    id: 'attack.blocked',
    label: 'Blocked attacks',
    desc: 'Fires when RASP blocks an exploit attempt with HTTP 403.',
  },
]

const SEVERITY_OPTIONS = [
  { id: 'critical', label: 'Critical only' },
  { id: 'high', label: 'High & Critical' },
  { id: 'medium', label: 'Medium+' },
  { id: 'low', label: 'All severities' },
]

const COOLDOWN_PRESETS = [
  { seconds: 0, label: 'Off (0s)' },
  { seconds: 60, label: '1 min' },
  { seconds: 300, label: '5 min' },
  { seconds: 900, label: '15 min' },
  { seconds: 3600, label: '1 hour' },
]

const loading = ref(true)
const loadError = ref('')
const notice = ref('')
const webhooks = ref([])
const allowPrivate = ref(false)
const publicUrl = ref('')
const showAllInApp = ref(false)

// Editor state
const editorOpen = ref(false)
const editingId = ref(null)
const editingMeta = ref(null)
const saving = ref(false)
const formError = ref('')
const copiedSecret = ref(false)
const clearSecretFlag = ref(false)
const customEnvInput = ref('')

const form = reactive({
  name: '',
  kind: 'slack',
  url: '',
  secret: '',
  enabled: true,
  events: ['finding.new', 'attack.exploited'],
  min_severity: 'high',
  services: [],
  environments: [],
  cooldown_seconds: 300,
})

// Per-card async action states
const testingId = ref(null)
const testResults = reactive({})
const togglingId = ref(null)
const expandedDeliveries = reactive({})
const deliveriesMap = reactive({})
const loadingDeliveries = reactive({})
const confirmDeleteHook = ref(null)
const deleting = ref(false)

let noticeTimer = null
let copyTimer = null

const isAppScope = computed(() => Boolean(props.service))
const knownServiceNames = computed(() => {
  const names = new Set((props.services || []).map((s) => s.service).filter(Boolean))
  if (props.service) names.add(props.service)
  for (const s of form.services) names.add(s)
  return [...names].sort()
})
const knownEnvs = computed(() => {
  const envs = new Set((props.environments || []).filter(Boolean))
  for (const e of form.environments) envs.add(e)
  return [...envs].sort()
})

const visibleWebhooks = computed(() => {
  if (!isAppScope.value || showAllInApp.value) return webhooks.value
  return webhooks.value.filter((h) => !h.services.length || h.services.includes(props.service))
})

const hiddenCount = computed(() => webhooks.value.length - visibleWebhooks.value.length)

const activeProvider = computed(() => PROVIDERS.find((p) => p.id === form.kind) || PROVIDERS[3])

function providerLabel(kind) {
  return PROVIDERS.find((p) => p.id === kind)?.label || 'Webhook'
}

function eventLabel(ev) {
  if (ev === 'webhook.test') return 'Test ping'
  return EVENT_OPTIONS.find((e) => e.id === ev)?.label || ev
}

function cooldownLabel(sec) {
  if (!sec) return 'No cooldown'
  if (sec < 60) return `${sec}s cooldown`
  if (sec % 3600 === 0) return `${sec / 3600}h cooldown`
  if (sec % 60 === 0) return `${sec / 60}m cooldown`
  return `${sec}s cooldown`
}

function showNotice(msg) {
  notice.value = msg
  clearTimeout(noticeTimer)
  noticeTimer = setTimeout(() => (notice.value = ''), 4000)
}

async function fetchList() {
  loading.value = true
  loadError.value = ''
  try {
    const data = await getWebhooks()
    webhooks.value = data.webhooks || []
    allowPrivate.value = Boolean(data.allow_private_webhooks)
    publicUrl.value = data.public_url || ''
  } catch (e) {
    loadError.value = `Could not load webhooks (${e.message}).`
  } finally {
    loading.value = false
  }
}

watch(() => props.service, () => {
  showAllInApp.value = false
  fetchList()
}, { immediate: true })

onBeforeUnmount(() => {
  clearTimeout(noticeTimer)
  clearTimeout(copyTimer)
})

function detectProviderFromUrl(rawUrl) {
  const lower = String(rawUrl || '').trim().toLowerCase()
  if (!lower) return null
  if (lower.includes('hooks.slack.com') || lower.includes('hooks.slack-gov.com')) return 'slack'
  if ((lower.includes('discord.com/api/webhooks/') || lower.includes('discordapp.com/api/webhooks/'))) return 'discord'
  if (lower.includes('.webhook.office.com') || lower.includes('.logic.azure.com') || lower.includes('.powerplatform.com/')) {
    return 'teams'
  }
  return null
}

function onUrlInput() {
  const detected = detectProviderFromUrl(form.url)
  if (detected && !editingId.value) {
    form.kind = detected
  }
}

function openCreate(presetKind = 'slack') {
  editingId.value = null
  editingMeta.value = null
  formError.value = ''
  clearSecretFlag.value = false
  copiedSecret.value = false
  customEnvInput.value = ''
  form.name = ''
  form.kind = presetKind
  form.url = ''
  form.secret = ''
  form.enabled = true
  form.events = ['finding.new', 'attack.exploited']
  form.min_severity = 'high'
  form.services = props.service ? [props.service] : []
  form.environments = []
  form.cooldown_seconds = 300
  editorOpen.value = true
}

function openEdit(hook) {
  editingId.value = hook.id
  editingMeta.value = hook
  formError.value = ''
  clearSecretFlag.value = false
  copiedSecret.value = false
  customEnvInput.value = ''
  form.name = hook.name
  form.kind = hook.kind
  form.url = ''
  form.secret = ''
  form.enabled = hook.enabled
  form.events = [...(hook.events || ['finding.new', 'attack.exploited'])]
  form.min_severity = hook.min_severity || 'high'
  form.services = [...(hook.services || [])]
  form.environments = [...(hook.environments || [])]
  form.cooldown_seconds = Number(hook.cooldown_seconds ?? 300)
  editorOpen.value = true
}

function closeEditor() {
  if (saving.value) return
  editorOpen.value = false
  editingId.value = null
  editingMeta.value = null
  formError.value = ''
}

function toggleFormEvent(eventId) {
  if (form.events.includes(eventId)) {
    if (form.events.length === 1) return // require at least one trigger
    form.events = form.events.filter((e) => e !== eventId)
  } else {
    form.events = [...form.events, eventId]
  }
}

function toggleFormService(svc) {
  if (form.services.includes(svc)) form.services = form.services.filter((s) => s !== svc)
  else form.services = [...form.services, svc]
}

function toggleFormEnv(env) {
  if (form.environments.includes(env)) form.environments = form.environments.filter((e) => e !== env)
  else form.environments = [...form.environments, env]
}

function addCustomEnvs() {
  const parts = customEnvInput.value
    .split(',')
    .map((s) => s.trim().toLowerCase().replace(/[^a-z0-9._-]/g, ''))
    .filter(Boolean)
  if (!parts.length) return
  const next = new Set(form.environments)
  for (const p of parts) next.add(p)
  form.environments = [...next]
  customEnvInput.value = ''
}

function generateSecret() {
  const bytes = new Uint8Array(24)
  if (window.crypto?.getRandomValues) {
    window.crypto.getRandomValues(bytes)
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256)
  }
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  form.secret = `kova_whsec_${hex}`
  clearSecretFlag.value = false
}

function onClearSecretChange() {
  if (clearSecretFlag.value) form.secret = ''
}

function dismissTestResult(hookId) {
  delete testResults[hookId]
}

async function copySecret() {
  if (!form.secret || !navigator.clipboard) return
  try {
    await navigator.clipboard.writeText(form.secret)
    copiedSecret.value = true
    clearTimeout(copyTimer)
    copyTimer = setTimeout(() => (copiedSecret.value = false), 2000)
  } catch {
    // ignore clipboard errors
  }
}

async function handleSubmit() {
  if (!editingId.value && !form.url.trim()) {
    formError.value = 'Webhook URL is required.'
    return
  }
  if (!form.events.length) {
    formError.value = 'Select at least one trigger event.'
    return
  }
  saving.value = true
  formError.value = ''
  try {
    const payload = {
      name: form.name.trim() || undefined,
      kind: form.kind,
      enabled: form.enabled,
      events: form.events,
      min_severity: form.min_severity,
      services: form.services,
      environments: form.environments,
      cooldown_seconds: Number(form.cooldown_seconds) || 0,
    }
    if (form.url.trim()) payload.url = form.url.trim()
    if (clearSecretFlag.value) payload.secret = ''
    else if (form.secret.trim()) payload.secret = form.secret.trim()

    if (editingId.value) {
      await updateWebhook(editingId.value, payload)
      showNotice('Webhook updated.')
    } else {
      await createWebhook(payload)
      showNotice('Webhook added — send a test ping to verify delivery.')
    }
    editorOpen.value = false
    editingId.value = null
    editingMeta.value = null
    await fetchList()
  } catch (e) {
    formError.value = e.message
  } finally {
    saving.value = false
  }
}

async function handleToggleEnabled(hook) {
  togglingId.value = hook.id
  try {
    const updated = await updateWebhook(hook.id, { enabled: !hook.enabled })
    webhooks.value = webhooks.value.map((h) => (h.id === hook.id ? updated : h))
  } catch (e) {
    loadError.value = `Could not update webhook (${e.message}).`
  } finally {
    togglingId.value = null
  }
}

async function handleTest(hook) {
  testingId.value = hook.id
  delete testResults[hook.id]
  try {
    const res = await testWebhook(hook.id)
    testResults[hook.id] = res
    await fetchList()
    if (expandedDeliveries[hook.id]) {
      await loadDeliveries(hook.id)
    }
  } catch (e) {
    testResults[hook.id] = { ok: false, error: e.message, status_code: null, duration_ms: 0 }
  } finally {
    testingId.value = null
  }
}

async function loadDeliveries(hookId) {
  loadingDeliveries[hookId] = true
  try {
    const data = await getWebhookDeliveries(hookId, 20)
    deliveriesMap[hookId] = data.deliveries || []
  } catch {
    deliveriesMap[hookId] = []
  } finally {
    loadingDeliveries[hookId] = false
  }
}

async function toggleDeliveries(hookId) {
  expandedDeliveries[hookId] = !expandedDeliveries[hookId]
  if (expandedDeliveries[hookId]) {
    await loadDeliveries(hookId)
  }
}

async function confirmRemove() {
  const target = confirmDeleteHook.value
  if (!target) return
  deleting.value = true
  try {
    await deleteWebhook(target.id)
    confirmDeleteHook.value = null
    delete testResults[target.id]
    delete expandedDeliveries[target.id]
    delete deliveriesMap[target.id]
    showNotice(`Deleted webhook "${target.name}".`)
    await fetchList()
  } catch (e) {
    loadError.value = `Could not delete webhook (${e.message}).`
  } finally {
    deleting.value = false
  }
}
</script>

<template>
  <div class="space-y-5">
    <!-- Header -->
    <section class="flex flex-wrap items-start justify-between gap-4">
      <div class="flex min-w-0 items-center gap-3.5">
        <span
          v-if="isAppScope"
          class="grid h-12 w-12 shrink-0 place-items-center rounded-2xl text-sm font-bold text-white shadow-sm"
          :class="appAvatarClass(service)"
        >{{ appInitials(service) }}</span>
        <span v-else class="grid h-12 w-12 shrink-0 place-items-center rounded-2xl bg-accent-soft text-accent-ink">
          <Icon name="bell" class="h-6 w-6" />
        </span>
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <h1 class="truncate text-2xl font-semibold tracking-tight">
              {{ isAppScope ? `${service} · Alerts` : 'Webhook alerts' }}
            </h1>
            <span class="tag tabular-nums">{{ visibleWebhooks.length }} configured</span>
          </div>
          <p class="mt-0.5 text-sm text-ink-2">
            Real-time notifications to Slack, Discord, Microsoft Teams, or HMAC-SHA256 webhooks with built-in anti-spam cooldowns.
          </p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <button
          v-if="isAppScope && hiddenCount > 0 && !showAllInApp"
          type="button"
          class="btn"
          @click="showAllInApp = true"
        >
          Show {{ hiddenCount }} other webhook{{ hiddenCount === 1 ? '' : 's' }}
        </button>
        <button
          v-else-if="isAppScope && showAllInApp"
          type="button"
          class="btn"
          @click="showAllInApp = false"
        >
          Filter to {{ service }}
        </button>
        <button type="button" class="btn-primary" @click="openCreate('slack')">
          <Icon name="plus" class="h-4 w-4" />Add webhook
        </button>
      </div>
    </section>

    <p v-if="loadError" class="flex items-center gap-2 rounded-2xl border border-critical/30 bg-surface px-4 py-3 text-sm" role="alert">
      <Icon name="triangle-alert" class="h-4 w-4 shrink-0 text-critical" />{{ loadError }}
    </p>
    <p v-if="notice" class="tone-good tone-bg flex items-center gap-2 rounded-2xl border border-good/25 px-4 py-3 text-sm text-good" role="status">
      <Icon name="check-circle" class="h-4 w-4 shrink-0" />{{ notice }}
    </p>

    <!-- Create / Edit Form Card -->
    <section v-if="editorOpen" class="card space-y-5 p-5">
      <div class="flex items-center justify-between gap-2 border-b border-line pb-3">
        <div>
          <h2 class="text-base font-semibold">
            {{ editingId ? `Edit webhook · ${editingMeta?.name || ''}` : 'Add webhook' }}
          </h2>
          <p class="text-xs text-ink-2">
            Paste a Slack, Discord, Teams, or custom HTTPS endpoint. Secrets and URL tokens are never exposed back in API responses.
          </p>
        </div>
        <button
          type="button"
          class="grid h-8 w-8 place-items-center rounded-lg text-ink-2 hover:bg-surface-2 hover:text-ink"
          aria-label="Close form"
          @click="closeEditor"
        >
          <Icon name="x" class="h-4 w-4" />
        </button>
      </div>

      <form class="space-y-5" @submit.prevent="handleSubmit">
        <!-- Provider selector -->
        <div class="space-y-2">
          <label class="block text-xs font-medium text-ink-2">Provider format</label>
          <div class="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            <button
              v-for="p in PROVIDERS"
              :key="p.id"
              type="button"
              class="rounded-xl border px-3 py-2.5 text-left transition"
              :class="form.kind === p.id
                ? 'border-accent bg-accent-soft text-ink shadow-sm'
                : 'border-line bg-surface-2/60 text-ink-2 hover:border-accent/40 hover:text-ink'"
              @click="form.kind = p.id"
            >
              <p class="text-xs font-semibold" :class="form.kind === p.id ? 'text-accent-ink' : 'text-ink'">{{ p.label }}</p>
              <p class="mt-0.5 text-[11px] leading-snug text-ink-2">{{ p.hint }}</p>
            </button>
          </div>
        </div>

        <!-- Name & URL -->
        <div class="grid gap-4 md:grid-cols-3">
          <label class="space-y-1.5">
            <span class="block text-xs font-medium text-ink-2">Display name</span>
            <input
              v-model="form.name"
              type="text"
              maxlength="80"
              :placeholder="`${activeProvider.label} #security-alerts`"
              class="input w-full"
            />
          </label>
          <label class="space-y-1.5 md:col-span-2">
            <span class="block text-xs font-medium text-ink-2">
              Webhook URL
              <span v-if="editingId" class="font-normal text-muted">
                (leave blank to keep {{ editingMeta?.url_masked }})
              </span>
            </span>
            <input
              v-model="form.url"
              type="url"
              maxlength="2048"
              :required="!editingId"
              :placeholder="editingId ? `Keep current (${editingMeta?.url_masked})` : activeProvider.placeholder"
              class="input w-full font-mono text-xs"
              @input="onUrlInput"
            />
          </label>
        </div>

        <!-- HMAC-SHA256 Signing Secret -->
        <div class="space-y-2 rounded-xl border border-line bg-surface-2/50 p-4">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2">
              <Icon name="lock" class="h-4 w-4 text-accent-ink" />
              <span class="text-xs font-semibold">HMAC-SHA256 signing secret</span>
              <span class="tag">{{ form.kind === 'generic' ? 'Recommended' : 'Optional' }}</span>
            </div>
            <div class="flex items-center gap-1.5">
              <button type="button" class="btn-sm" @click="generateSecret">
                <Icon name="sparkles" class="h-3.5 w-3.5" />Generate secret
              </button>
              <button v-if="form.secret" type="button" class="btn-sm" @click="copySecret">
                <Icon :name="copiedSecret ? 'check' : 'copy'" class="h-3.5 w-3.5" />
                {{ copiedSecret ? 'Copied' : 'Copy' }}
              </button>
            </div>
          </div>
          <input
            v-model="form.secret"
            type="text"
            autocomplete="off"
            maxlength="256"
            :placeholder="editingMeta?.has_secret && !clearSecretFlag
              ? 'Secret configured — enter a new value to rotate it'
              : 'Optional secret sent as X-Kova-Signature-256: sha256=…'"
            class="input w-full font-mono text-xs"
            @input="clearSecretFlag = false"
          />
          <div class="flex flex-wrap items-center justify-between gap-2 text-[11px] text-ink-2">
            <span>
              Sent in header <code class="font-mono text-ink">X-Kova-Signature-256: sha256=&lt;hmac_hex&gt;</code> computed over the raw JSON body.
            </span>
            <label v-if="editingMeta?.has_secret" class="inline-flex cursor-pointer items-center gap-1.5 text-xs text-critical">
              <input v-model="clearSecretFlag" type="checkbox" class="rounded" @change="onClearSecretChange" />
              Remove existing secret
            </label>
          </div>
        </div>

        <!-- Trigger events & Min severity -->
        <div class="grid gap-4 md:grid-cols-2">
          <div class="space-y-2">
            <span class="block text-xs font-medium text-ink-2">Trigger events</span>
            <div class="space-y-2">
              <label
                v-for="ev in EVENT_OPTIONS"
                :key="ev.id"
                class="flex cursor-pointer items-start gap-2.5 rounded-xl border border-line bg-surface-2/40 p-3 transition hover:border-accent/40"
              >
                <input
                  type="checkbox"
                  :checked="form.events.includes(ev.id)"
                  class="mt-0.5 rounded"
                  @change="toggleFormEvent(ev.id)"
                />
                <div class="min-w-0">
                  <p class="text-xs font-semibold text-ink">{{ ev.label }}</p>
                  <p class="text-[11px] text-ink-2">{{ ev.desc }}</p>
                </div>
              </label>
            </div>
          </div>

          <div class="space-y-4">
            <div class="space-y-2">
              <span class="block text-xs font-medium text-ink-2">Minimum severity</span>
              <div class="segmented flex-wrap" role="group" aria-label="Minimum severity">
                <button
                  v-for="opt in SEVERITY_OPTIONS"
                  :key="opt.id"
                  type="button"
                  :aria-pressed="form.min_severity === opt.id"
                  @click="form.min_severity = opt.id"
                >{{ opt.label }}</button>
              </div>
              <p class="text-[11px] text-ink-2">
                Findings below this severity are ignored by this webhook.
              </p>
            </div>

            <div class="space-y-2">
              <span class="block text-xs font-medium text-ink-2">Anti-spam cooldown (per finding &amp; event)</span>
              <div class="flex flex-wrap items-center gap-1.5">
                <button
                  v-for="preset in COOLDOWN_PRESETS"
                  :key="preset.seconds"
                  type="button"
                  class="rounded-lg border px-2.5 py-1 text-xs transition"
                  :class="Number(form.cooldown_seconds) === preset.seconds
                    ? 'border-accent bg-accent-soft font-medium text-accent-ink'
                    : 'border-line bg-surface-2 text-ink-2 hover:text-ink'"
                  @click="form.cooldown_seconds = preset.seconds"
                >{{ preset.label }}</button>
                <input
                  v-model.number="form.cooldown_seconds"
                  type="number"
                  min="0"
                  max="86400"
                  class="input h-7 w-24 font-mono text-xs"
                  aria-label="Cooldown seconds"
                />
                <span class="text-xs text-muted">sec</span>
              </div>
            </div>
          </div>
        </div>

        <!-- Scope: Applications & Environments -->
        <div class="grid gap-4 md:grid-cols-2">
          <div class="space-y-2">
            <div class="flex items-center justify-between">
              <span class="text-xs font-medium text-ink-2">Applications filter</span>
              <span class="text-[11px] text-muted">{{ form.services.length ? `${form.services.length} selected` : 'All applications' }}</span>
            </div>
            <div v-if="knownServiceNames.length" class="flex flex-wrap gap-1.5">
              <button
                v-for="svc in knownServiceNames"
                :key="svc"
                type="button"
                class="rounded-lg border px-2.5 py-1 text-xs transition"
                :class="form.services.includes(svc)
                  ? 'border-accent bg-accent-soft font-medium text-accent-ink'
                  : 'border-line bg-surface-2 text-ink-2 hover:text-ink'"
                @click="toggleFormService(svc)"
              >{{ svc }}</button>
            </div>
            <p v-else class="text-xs text-muted">Leave empty to alert across every connected application.</p>
          </div>

          <div class="space-y-2">
            <div class="flex items-center justify-between">
              <span class="text-xs font-medium text-ink-2">Environments filter (<code class="font-mono">IAST_ENV</code>)</span>
              <span class="text-[11px] text-muted">{{ form.environments.length ? `${form.environments.length} selected` : 'All environments' }}</span>
            </div>
            <div v-if="knownEnvs.length" class="flex flex-wrap gap-1.5">
              <button
                v-for="env in knownEnvs"
                :key="env"
                type="button"
                class="rounded-lg border px-2.5 py-1 text-xs transition"
                :class="form.environments.includes(env)
                  ? 'border-accent bg-accent-soft font-medium text-accent-ink'
                  : 'border-line bg-surface-2 text-ink-2 hover:text-ink'"
                @click="toggleFormEnv(env)"
              >{{ env }}</button>
            </div>
            <div class="flex gap-1.5">
              <input
                v-model="customEnvInput"
                type="text"
                placeholder="production, staging"
                class="input h-8 flex-1 text-xs"
                aria-label="Add environment filter"
                @keydown.enter.prevent="addCustomEnvs"
              />
              <button type="button" class="btn-sm" @click="addCustomEnvs">Add</button>
            </div>
          </div>
        </div>

        <p v-if="formError" class="flex items-center gap-2 rounded-xl border border-critical/30 bg-surface-2 px-3 py-2 text-xs text-critical" role="alert">
          <Icon name="triangle-alert" class="h-4 w-4 shrink-0" />{{ formError }}
        </p>

        <div class="flex flex-wrap items-center justify-end gap-2 border-t border-line pt-4">
          <button type="button" class="btn" :disabled="saving" @click="closeEditor">Cancel</button>
          <button type="submit" class="btn-primary" :disabled="saving">
            <Icon name="check" class="h-4 w-4" />
            {{ saving ? 'Saving…' : (editingId ? 'Save changes' : 'Create webhook') }}
          </button>
        </div>
      </form>
    </section>

    <!-- Loading skeleton -->
    <section v-if="loading" class="space-y-3">
      <div v-for="n in 2" :key="n" class="card space-y-3 p-5">
        <span class="skeleton block h-4 w-48"></span>
        <span class="skeleton block h-3 w-80"></span>
      </div>
    </section>

    <!-- Empty state -->
    <section v-else-if="!visibleWebhooks.length && !editorOpen" class="card space-y-4 p-8 text-center">
      <span class="mx-auto grid h-12 w-12 place-items-center rounded-2xl bg-accent-soft text-accent-ink">
        <Icon name="bell" class="h-6 w-6" />
      </span>
      <div class="mx-auto max-w-lg space-y-1">
        <h2 class="text-base font-semibold">No webhooks configured yet</h2>
        <p class="text-sm text-ink-2">
          Connect Slack, Discord, Microsoft Teams, or any custom endpoint to get notified the moment a critical vulnerability or live attack hits your app.
        </p>
      </div>
      <div class="flex flex-wrap items-center justify-center gap-2 pt-1">
        <button
          v-for="p in PROVIDERS"
          :key="p.id"
          type="button"
          class="btn"
          @click="openCreate(p.id)"
        >
          <Icon name="plus" class="h-3.5 w-3.5" />Add {{ p.label }}
        </button>
      </div>
    </section>

    <!-- Configured webhooks list -->
    <section v-else-if="visibleWebhooks.length" class="space-y-3">
      <article v-for="hook in visibleWebhooks" :key="hook.id" class="card overflow-hidden">
        <div class="flex flex-wrap items-start justify-between gap-4 p-5">
          <div class="min-w-0 flex-1 space-y-2">
            <div class="flex flex-wrap items-center gap-2">
              <span class="rounded-lg bg-accent-soft px-2 py-0.5 text-[11px] font-semibold text-accent-ink">
                {{ providerLabel(hook.kind) }}
              </span>
              <h3 class="truncate text-sm font-semibold">{{ hook.name }}</h3>
              <span v-if="hook.from_env" class="tag" title="Synced from IAST_SERVER_WEBHOOK_URL">Env</span>
              <span v-if="hook.has_secret" class="tag inline-flex items-center gap-1" title="Signed with X-Kova-Signature-256">
                <Icon name="lock" class="h-3 w-3 text-good" />HMAC-SHA256
              </span>
              <span v-if="!hook.enabled" class="rounded-full bg-surface-3 px-2 py-0.5 text-[11px] font-medium text-muted">
                Paused
              </span>
            </div>

            <p class="truncate font-mono text-xs text-ink-2" :title="hook.url_masked">{{ hook.url_masked }}</p>

            <!-- Active filter chips -->
            <div class="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span v-for="ev in hook.events" :key="ev" class="tag">{{ eventLabel(ev) }}</span>
              <span class="tag">Min: {{ SEVERITY[hook.min_severity]?.label || hook.min_severity }}</span>
              <span class="tag">{{ cooldownLabel(hook.cooldown_seconds) }}</span>
              <span v-if="hook.services.length" class="tag">Apps: {{ hook.services.join(', ') }}</span>
              <span v-else class="tag">All apps</span>
              <span v-if="hook.environments.length" class="tag">Env: {{ hook.environments.join(', ') }}</span>
            </div>

            <!-- Last delivery health -->
            <div class="flex flex-wrap items-center gap-3 pt-0.5 text-xs">
              <template v-if="hook.last_sent_at">
                <span
                  v-if="hook.last_status >= 200 && hook.last_status < 300 && !hook.last_error"
                  class="inline-flex items-center gap-1 font-medium text-good"
                  :title="exactDate(hook.last_sent_at)"
                >
                  <Icon name="check-circle" class="h-3.5 w-3.5" />
                  Last delivery HTTP {{ hook.last_status }} · {{ ago(hook.last_sent_at, now) }}
                </span>
                <span
                  v-else
                  class="inline-flex items-center gap-1 font-medium text-critical"
                  :title="hook.last_error || exactDate(hook.last_sent_at)"
                >
                  <Icon name="triangle-alert" class="h-3.5 w-3.5" />
                  Failed{{ hook.last_status ? ` (HTTP ${hook.last_status})` : '' }} · {{ ago(hook.last_sent_at, now) }}
                  <span v-if="hook.last_error" class="font-normal text-ink-2">— {{ hook.last_error }}</span>
                </span>
              </template>
              <span v-else class="text-muted">No alerts sent yet</span>

              <button
                type="button"
                class="font-medium text-accent-ink hover:underline"
                @click="toggleDeliveries(hook.id)"
              >
                {{ expandedDeliveries[hook.id] ? 'Hide history' : 'Delivery history' }}
              </button>
            </div>
          </div>

          <!-- Controls -->
          <div class="flex shrink-0 flex-wrap items-center gap-2">
            <button
              type="button"
              role="switch"
              :aria-checked="hook.enabled"
              :aria-label="`${hook.enabled ? 'Disable' : 'Enable'} ${hook.name}`"
              :disabled="togglingId === hook.id"
              class="relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border border-transparent transition focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent disabled:opacity-50"
              :class="hook.enabled ? 'bg-good' : 'bg-surface-3 border-line'"
              @click="handleToggleEnabled(hook)"
            >
              <span
                class="pointer-events-none inline-block h-4 w-4 rounded-full bg-white shadow-sm transition-transform"
                :class="hook.enabled ? 'translate-x-5' : 'translate-x-1'"
              ></span>
            </button>
            <button
              type="button"
              class="btn-sm"
              :disabled="testingId === hook.id"
              @click="handleTest(hook)"
            >
              <Icon name="send" class="h-3.5 w-3.5" />
              {{ testingId === hook.id ? 'Sending…' : 'Test' }}
            </button>
            <button type="button" class="btn-sm" @click="openEdit(hook)">
              <Icon name="edit" class="h-3.5 w-3.5" />Edit
            </button>
            <button
              type="button"
              class="btn-sm text-ink-2 hover:text-critical"
              :aria-label="`Delete ${hook.name}`"
              @click="confirmDeleteHook = hook"
            >
              <Icon name="trash" class="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <!-- Inline test result banner -->
        <div
          v-if="testResults[hook.id]"
          class="flex flex-wrap items-center justify-between gap-2 border-t border-line px-5 py-2.5 text-xs"
          :class="testResults[hook.id].ok ? 'tone-good tone-bg text-good' : 'bg-surface-2 text-critical'"
        >
          <span class="flex items-center gap-1.5">
            <Icon :name="testResults[hook.id].ok ? 'check-circle' : 'triangle-alert'" class="h-3.5 w-3.5 shrink-0" />
            <template v-if="testResults[hook.id].ok">
              Test alert delivered (HTTP {{ testResults[hook.id].status_code }}, {{ testResults[hook.id].duration_ms }} ms).
            </template>
            <template v-else>
              Test alert failed: {{ testResults[hook.id].error || 'delivery error' }}
            </template>
          </span>
          <button type="button" class="text-ink-2 hover:text-ink" @click="dismissTestResult(hook.id)">Dismiss</button>
        </div>

        <!-- Expandable delivery history -->
        <div v-if="expandedDeliveries[hook.id]" class="border-t border-line bg-surface-2/40 px-5 py-3">
          <p v-if="loadingDeliveries[hook.id]" class="text-xs text-ink-2">Loading delivery log…</p>
          <p v-else-if="!(deliveriesMap[hook.id] || []).length" class="text-xs text-muted">
            No delivery attempts recorded for this webhook yet.
          </p>
          <div v-else class="overflow-x-auto">
            <table class="w-full text-left text-xs">
              <thead class="border-b border-line text-ink-2">
                <tr>
                  <th class="py-1.5 pr-3 font-medium">Status</th>
                  <th class="px-3 py-1.5 font-medium">Event</th>
                  <th class="px-3 py-1.5 font-medium">Service</th>
                  <th class="px-3 py-1.5 font-medium">Latency</th>
                  <th class="px-3 py-1.5 font-medium">Sent</th>
                  <th class="py-1.5 pl-3 font-medium">Detail</th>
                </tr>
              </thead>
              <tbody class="divide-y divide-line">
                <tr v-for="d in deliveriesMap[hook.id]" :key="d.id">
                  <td class="py-1.5 pr-3 font-mono font-semibold" :class="d.ok ? 'text-good' : 'text-critical'">
                    {{ d.status_code ?? 'ERR' }}
                  </td>
                  <td class="px-3 py-1.5">{{ eventLabel(d.event) }}</td>
                  <td class="px-3 py-1.5 font-mono">{{ d.service || '—' }}</td>
                  <td class="px-3 py-1.5 tabular-nums text-ink-2">{{ d.duration_ms }} ms</td>
                  <td class="px-3 py-1.5 text-ink-2" :title="exactDate(d.sent_at)">{{ ago(d.sent_at, now) }}</td>
                  <td class="max-w-xs truncate py-1.5 pl-3 text-ink-2" :title="d.error || 'OK'">{{ d.error || 'OK' }}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </article>
    </section>

    <!-- Operational hints footer card -->
    <section class="card flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 text-xs text-ink-2">
      <div class="flex flex-wrap items-center gap-4">
        <span class="inline-flex items-center gap-1.5">
          <Icon name="shield-check" class="h-3.5 w-3.5 text-good" />
          SSRF guard:
          <strong class="font-medium text-ink">
            {{ allowPrivate ? 'Private/local targets enabled' : 'Public HTTPS/HTTP targets only' }}
          </strong>
        </span>
        <span class="inline-flex items-center gap-1.5">
          <Icon name="link" class="h-3.5 w-3.5 text-accent-ink" />
          Deep links:
          <strong class="font-medium text-ink">
            {{ publicUrl || 'Set IAST_SERVER_PUBLIC_URL to include clickable finding links' }}
          </strong>
        </span>
      </div>
    </section>

    <ConfirmModal
      v-if="confirmDeleteHook"
      title="Delete webhook?"
      :message="`Stop sending alerts to '${confirmDeleteHook.name}' and remove its delivery log?`"
      confirm-label="Delete webhook"
      danger
      :busy="deleting"
      @confirm="confirmRemove"
      @cancel="confirmDeleteHook = null"
    />
  </div>
</template>
