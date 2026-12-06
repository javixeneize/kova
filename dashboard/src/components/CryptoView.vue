<script setup>
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { cbomExportUrl, getCrypto } from '../api'
import { ago, appAvatarClass, appInitials, compact, exactDate } from '../format'
import Icon from './Icon.vue'

const props = defineProps({
  service: { type: String, default: '' },
  now: { type: Number, default: () => Date.now() },
})

const RISK_META = {
  weak: {
    label: 'Broken / Weak',
    short: 'Weak',
    chipClass: 'tone-critical tone-bg text-critical',
    icon: 'octagon-alert',
  },
  'quantum-vulnerable': {
    label: 'Quantum-vulnerable',
    short: 'PQC migrate',
    chipClass: 'tone-warning tone-bg text-warning',
    icon: 'triangle-alert',
  },
  'quantum-safe': {
    label: 'Quantum-safe',
    short: 'Quantum-safe',
    chipClass: 'tone-good tone-bg text-good',
    icon: 'shield-check',
  },
}

const PRIMITIVE_LABELS = {
  hash: 'Hash',
  'block-cipher': 'Block cipher',
  'stream-cipher': 'Stream cipher',
  ae: 'AEAD cipher',
  mac: 'MAC / HMAC',
  kdf: 'KDF / Password',
  pke: 'Public-key',
  signature: 'Signature',
  'key-agree': 'Key exchange',
  tls: 'TLS protocol',
  other: 'Other',
}

const loading = ref(true)
const loadError = ref('')
const assets = ref([])
const summary = ref({
  total: 0,
  weak: 0,
  quantum_vulnerable: 0,
  quantum_safe: 0,
  pqc_ready_pct: 100,
  by_primitive: {},
})
const environments = ref([])
const expandedId = ref(null)

const filters = reactive({
  q: '',
  risk: '',
  primitive: '',
  environment: '',
})

let reqSeq = 0
let searchTimer = null

const isAppScope = computed(() => Boolean(props.service))
const hasFilters = computed(() => Boolean(filters.q || filters.risk || filters.primitive || filters.environment))
const availablePrimitives = computed(() =>
  Object.keys(summary.value?.by_primitive || {}).sort((a, b) => a.localeCompare(b)),
)

const exportHref = computed(() =>
  cbomExportUrl({
    service: props.service,
    environment: filters.environment,
    risk: filters.risk,
    primitive: filters.primitive,
    q: filters.q,
  }),
)

const barSegments = computed(() => {
  const total = summary.value.total || 0
  if (!total) return { safe: 0, migrate: 0, weak: 0 }
  return {
    safe: (summary.value.quantum_safe / total) * 100,
    migrate: (summary.value.quantum_vulnerable / total) * 100,
    weak: (summary.value.weak / total) * 100,
  }
})

async function fetchCrypto() {
  const seq = ++reqSeq
  loading.value = true
  loadError.value = ''
  try {
    const data = await getCrypto({
      service: props.service,
      environment: filters.environment,
      risk: filters.risk,
      primitive: filters.primitive,
      q: filters.q.trim(),
    })
    if (seq !== reqSeq) return
    assets.value = data.assets || []
    summary.value = data.summary || {
      total: 0,
      weak: 0,
      quantum_vulnerable: 0,
      quantum_safe: 0,
      pqc_ready_pct: 100,
      by_primitive: {},
    }
    environments.value = data.environments || []
  } catch (e) {
    if (seq === reqSeq) loadError.value = `Could not load cryptographic inventory (${e.message}).`
  } finally {
    if (seq === reqSeq) loading.value = false
  }
}

watch(
  () => [props.service, filters.risk, filters.primitive, filters.environment],
  () => fetchCrypto(),
  { immediate: true },
)

watch(
  () => filters.q,
  () => {
    clearTimeout(searchTimer)
    searchTimer = setTimeout(fetchCrypto, 220)
  },
)

onBeforeUnmount(() => clearTimeout(searchTimer))

function toggleRiskFilter(risk) {
  filters.risk = filters.risk === risk ? '' : risk
}

function clearFilters() {
  filters.q = ''
  filters.risk = ''
  filters.primitive = ''
  filters.environment = ''
}

function primitiveLabel(p) {
  return PRIMITIVE_LABELS[p] || p || 'Other'
}

function riskInfo(risk) {
  return RISK_META[risk] || RISK_META['quantum-safe']
}

function locationText(asset) {
  if (!asset.file) return '—'
  return asset.line ? `${asset.file}:${asset.line}` : asset.file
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
          <Icon name="key" class="h-6 w-6" />
        </span>
        <div class="min-w-0">
          <div class="flex flex-wrap items-center gap-2">
            <h1 class="truncate text-2xl font-semibold tracking-tight">
              {{ isAppScope ? `${service} · Crypto / CBOM` : 'Runtime CBOM' }}
            </h1>
            <span class="tag">CycloneDX 1.6</span>
          </div>
          <p class="mt-0.5 text-sm text-ink-2">
            Observed runtime cryptography, negotiated TLS protocols, and post-quantum (PQC) readiness across connected apps.
          </p>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <a
          :href="exportHref"
          class="btn-primary"
          title="Download CycloneDX 1.6 Cryptography Bill of Materials (.cdx.json)"
        >
          <Icon name="download" class="h-4 w-4" />
          Export CycloneDX 1.6 CBOM
        </a>
      </div>
    </section>

    <p v-if="loadError" class="flex items-center gap-2 rounded-2xl border border-critical/30 bg-surface px-4 py-3 text-sm" role="alert">
      <Icon name="triangle-alert" class="h-4 w-4 shrink-0 text-critical" />{{ loadError }}
    </p>

    <!-- Posture KPI tiles -->
    <section class="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <button
        type="button"
        class="card p-4 text-left transition hover:border-accent/40"
        :class="{ 'ring-2 ring-accent/40': !filters.risk }"
        @click="filters.risk = ''"
      >
        <p class="text-xs font-medium text-ink-2">Observed crypto assets</p>
        <p class="mt-1.5 text-2xl font-bold tabular-nums">{{ compact(summary.total) }}</p>
        <p class="mt-1 text-[11px] text-muted">Algorithms &amp; TLS protocols executed live</p>
      </button>

      <button
        type="button"
        class="card p-4 text-left transition hover:border-critical/40"
        :class="{ 'ring-2 ring-critical/50': filters.risk === 'weak' }"
        @click="toggleRiskFilter('weak')"
      >
        <div class="flex items-center justify-between">
          <p class="text-xs font-medium text-ink-2">Broken / Weak</p>
          <Icon name="octagon-alert" class="h-4 w-4 text-critical" />
        </div>
        <p class="mt-1.5 text-2xl font-bold tabular-nums" :class="summary.weak > 0 ? 'text-critical' : 'text-ink'">
          {{ compact(summary.weak) }}
        </p>
        <p class="mt-1 text-[11px] text-muted">MD5, SHA-1, DES/3DES, RC4, ECB, TLS 1.0/1.1</p>
      </button>

      <button
        type="button"
        class="card p-4 text-left transition hover:border-warning/40"
        :class="{ 'ring-2 ring-warning/50': filters.risk === 'quantum-vulnerable' }"
        @click="toggleRiskFilter('quantum-vulnerable')"
      >
        <div class="flex items-center justify-between">
          <p class="text-xs font-medium text-ink-2">Quantum-vulnerable (PQC)</p>
          <Icon name="triangle-alert" class="h-4 w-4 text-warning" />
        </div>
        <p class="mt-1.5 text-2xl font-bold tabular-nums" :class="summary.quantum_vulnerable > 0 ? 'text-warning' : 'text-ink'">
          {{ compact(summary.quantum_vulnerable) }}
        </p>
        <p class="mt-1 text-[11px] text-muted">RSA, ECDSA, Ed25519, classical TLS (Shor)</p>
      </button>

      <button
        type="button"
        class="card p-4 text-left transition hover:border-good/40"
        :class="{ 'ring-2 ring-good/50': filters.risk === 'quantum-safe' }"
        @click="toggleRiskFilter('quantum-safe')"
      >
        <div class="flex items-center justify-between">
          <p class="text-xs font-medium text-ink-2">Quantum-safe</p>
          <Icon name="shield-check" class="h-4 w-4 text-good" />
        </div>
        <p class="mt-1.5 text-2xl font-bold tabular-nums text-good">{{ compact(summary.quantum_safe) }}</p>
        <p class="mt-1 text-[11px] text-muted">AES-256, ChaCha20, SHA-256+, ML-KEM/DSA</p>
      </button>
    </section>

    <!-- PQC readiness bar -->
    <section v-if="summary.total > 0" class="card space-y-2.5 px-5 py-4">
      <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span class="font-semibold">Post-quantum readiness posture</span>
        <span class="tabular-nums text-ink-2">
          <strong class="text-ink">{{ summary.pqc_ready_pct }}%</strong> quantum-safe ·
          {{ summary.quantum_vulnerable }} PQC migration target{{ summary.quantum_vulnerable === 1 ? '' : 's' }} ·
          {{ summary.weak }} broken/weak
        </span>
      </div>
      <div class="flex h-2.5 w-full overflow-hidden rounded-full bg-surface-3">
        <div
          v-if="barSegments.safe > 0"
          class="bg-good transition-all"
          :style="{ width: `${barSegments.safe}%` }"
          :title="`Quantum-safe: ${summary.quantum_safe}`"
        ></div>
        <div
          v-if="barSegments.migrate > 0"
          class="bg-warning transition-all"
          :style="{ width: `${barSegments.migrate}%` }"
          :title="`Quantum-vulnerable: ${summary.quantum_vulnerable}`"
        ></div>
        <div
          v-if="barSegments.weak > 0"
          class="bg-critical transition-all"
          :style="{ width: `${barSegments.weak}%` }"
          :title="`Broken / Weak: ${summary.weak}`"
        ></div>
      </div>
    </section>

    <!-- Inventory table card -->
    <section class="card overflow-hidden">
      <div class="flex flex-wrap items-center gap-2 border-b border-line px-5 py-3.5">
        <label class="relative w-full sm:w-72">
          <Icon name="search" class="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-2" />
          <input
            v-model="filters.q"
            type="search"
            placeholder="Search algorithm, TLS suite, file, library…"
            class="input w-full pl-9"
            aria-label="Search cryptographic assets"
          />
        </label>

        <select v-model="filters.risk" class="input" aria-label="Posture">
          <option value="">Any posture</option>
          <option value="weak">Broken / Weak</option>
          <option value="quantum-vulnerable">Quantum-vulnerable (PQC)</option>
          <option value="quantum-safe">Quantum-safe</option>
        </select>

        <select v-model="filters.primitive" class="input" aria-label="Primitive">
          <option value="">Any primitive</option>
          <option v-for="p in availablePrimitives" :key="p" :value="p">{{ primitiveLabel(p) }}</option>
        </select>

        <select v-if="environments.length" v-model="filters.environment" class="input" aria-label="Environment">
          <option value="">Any environment</option>
          <option v-for="env in environments" :key="env" :value="env">{{ env }}</option>
        </select>

        <button v-if="hasFilters" type="button" class="text-xs font-medium text-accent-ink hover:underline" @click="clearFilters">
          Clear
        </button>

        <span class="ml-auto text-xs tabular-nums text-ink-2">{{ assets.length }} shown</span>
      </div>

      <!-- Loading skeleton -->
      <div v-if="loading && !assets.length" class="space-y-3 p-5">
        <span v-for="n in 3" :key="n" class="skeleton block h-10 w-full"></span>
      </div>

      <!-- Empty state -->
      <div v-else-if="!assets.length" class="space-y-2 p-10 text-center">
        <span class="mx-auto grid h-11 w-11 place-items-center rounded-2xl bg-accent-soft text-accent-ink">
          <Icon name="key" class="h-5 w-5" />
        </span>
        <p class="text-sm font-semibold">
          {{ hasFilters ? 'No cryptographic assets match your filters' : 'No runtime cryptography recorded yet' }}
        </p>
        <p class="mx-auto max-w-md text-xs text-ink-2">
          <template v-if="hasFilters">
            Try clearing your search or posture filters to view all observed algorithms and TLS sessions.
          </template>
          <template v-else>
            Connected Kova agents automatically inventory executed hashes, ciphers, signatures, KDFs, JWT algorithms, and negotiated TLS suites with zero code changes and near-zero latency overhead.
          </template>
        </p>
      </div>

      <!-- Table -->
      <div v-else class="overflow-x-auto">
        <table class="w-full text-left text-sm">
          <thead class="border-b border-line bg-surface-2 text-xs text-ink-2">
            <tr>
              <th class="whitespace-nowrap py-2.5 pl-4 pr-2.5 font-medium">Posture</th>
              <th class="px-2.5 py-2.5 font-medium">Algorithm / Protocol</th>
              <th class="px-2.5 py-2.5 font-medium">Primitive &amp; Details</th>
              <th v-if="!isAppScope" class="whitespace-nowrap px-2.5 py-2.5 font-medium">Application</th>
              <th class="px-2.5 py-2.5 font-medium">Code Location</th>
              <th class="whitespace-nowrap px-2.5 py-2.5 text-right font-medium">Uses</th>
              <th class="whitespace-nowrap py-2.5 pl-2.5 pr-4 text-right font-medium">Last seen</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-line">
            <template v-for="asset in assets" :key="asset.id">
              <tr
                class="cursor-pointer transition hover:bg-surface-2/70"
                @click="expandedId = expandedId === asset.id ? null : asset.id"
              >
                <td class="whitespace-nowrap py-2.5 pl-4 pr-2.5">
                  <div class="flex items-center gap-1.5">
                    <span
                      class="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold"
                      :class="riskInfo(asset.risk).chipClass"
                    >
                      <Icon :name="riskInfo(asset.risk).icon" class="h-3.5 w-3.5 shrink-0" />
                      {{ riskInfo(asset.risk).short }}
                    </span>
                    <span
                      v-if="asset.nist_level > 0"
                      class="tag font-mono text-[10px]"
                      :title="`NIST Quantum Security Level ${asset.nist_level}`"
                    >L{{ asset.nist_level }}</span>
                  </div>
                </td>
                <td class="max-w-[220px] px-2.5 py-2.5">
                  <p class="truncate font-mono text-xs font-semibold text-ink" :title="asset.name">{{ asset.name }}</p>
                  <p v-if="asset.cipher_suite && asset.cipher_suite !== asset.name" class="truncate font-mono text-[11px] text-ink-2" :title="asset.cipher_suite">
                    {{ asset.cipher_suite }}
                  </p>
                  <p v-if="asset.target" class="truncate font-mono text-[11px] text-muted" :title="asset.target">→ {{ asset.target }}</p>
                </td>
                <td class="max-w-[220px] px-2.5 py-2.5">
                  <div class="flex flex-wrap items-center gap-1">
                    <span class="tag">{{ primitiveLabel(asset.primitive) }}</span>
                    <span v-if="asset.key_bits" class="tag font-mono">{{ asset.key_bits }}-bit</span>
                    <span v-if="asset.mode" class="tag font-mono uppercase">{{ asset.mode }}</span>
                  </div>
                  <p v-if="asset.library || asset.api" class="mt-1 truncate font-mono text-[11px] text-muted" :title="[asset.library, asset.api].filter(Boolean).join(' · ')">
                    {{ [asset.library, asset.api].filter(Boolean).join(' · ') }}
                  </p>
                </td>
                <td v-if="!isAppScope" class="whitespace-nowrap px-2.5 py-2.5 text-xs">
                  <span class="font-medium">{{ asset.service }}</span>
                  <span v-if="asset.environment" class="ml-1.5 tag">{{ asset.environment }}</span>
                </td>
                <td class="max-w-[220px] px-2.5 py-2.5">
                  <p class="truncate font-mono text-xs text-ink-2" :title="locationText(asset)">
                    {{ locationText(asset) }}
                  </p>
                  <p v-if="asset.function" class="truncate font-mono text-[11px] text-muted" :title="asset.function">
                    {{ asset.function }}
                  </p>
                </td>
                <td class="whitespace-nowrap px-2.5 py-2.5 text-right font-mono text-xs tabular-nums text-ink-2">
                  {{ compact(asset.uses) }}
                </td>
                <td class="whitespace-nowrap py-2.5 pl-2.5 pr-4 text-right text-xs text-ink-2" :title="exactDate(asset.last_seen)">
                  {{ ago(asset.last_seen, now) }}
                </td>
              </tr>
              <tr v-if="expandedId === asset.id" class="bg-surface-2/50">
                <td :colspan="isAppScope ? 6 : 7" class="px-5 py-3 text-xs text-ink-2">
                  <div class="flex flex-wrap items-start justify-between gap-3">
                    <p class="max-w-3xl leading-relaxed">
                      <strong class="font-semibold text-ink">Assessment:</strong> {{ asset.reason }}
                    </p>
                    <div class="flex flex-wrap gap-2 font-mono text-[11px] text-muted">
                      <span v-if="asset.classical_bits">Classical: {{ asset.classical_bits }}-bit</span>
                      <span>NIST PQC Level: {{ asset.nist_level }}</span>
                      <span v-if="asset.release">Release: {{ asset.release }}</span>
                    </div>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
    </section>
  </div>
</template>
