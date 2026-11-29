<script setup>
import { computed } from 'vue'
import Icon from './Icon.vue'
import { SEVERITIES, SEVERITY, compact } from '../format'

const props = defineProps({
  summary: { type: Object, default: null },
  scope: { type: String, default: '' },
})
const emit = defineEmits(['pick-severity', 'pick-all'])

const counts = computed(() => props.summary?.open ?? {})
const total = computed(() => SEVERITIES.reduce((n, s) => n + (counts.value[s] || 0), 0))
const parts = computed(() => SEVERITIES.map((s) => ({ s, n: counts.value[s] || 0 })).filter((p) => p.n > 0))
const share = (n) => Math.round((n / (total.value || 1)) * 100)
const description = computed(() =>
  parts.value.map((p) => `${SEVERITY[p.s].label} ${p.n} (${share(p.n)}%)`).join(', ') || 'No open findings',
)
</script>

<template>
  <section class="card flex flex-col p-5 md:col-span-2">
    <div class="flex items-center justify-between gap-2">
      <p class="label">Open findings</p>
      <button
        v-if="summary && total > 0"
        type="button"
        class="inline-flex items-center gap-1 text-xs font-medium text-accent-ink hover:underline"
        @click="emit('pick-all')"
      >
        Review all<Icon name="arrow-right" class="h-3.5 w-3.5" />
      </button>
    </div>

    <div v-if="summary" class="mt-2 flex items-end gap-3">
      <span class="text-5xl font-semibold leading-none tracking-tight tabular-nums">{{ compact(total) }}</span>
      <span class="pb-1 text-sm text-ink-2">{{ scope }}</span>
    </div>
    <div v-else class="mt-2 flex items-end gap-3">
      <span class="skeleton h-12 w-24"></span>
      <span class="skeleton h-4 w-20"></span>
    </div>

    <div class="mt-5 flex h-2 gap-0.5" role="img" :aria-label="`Open findings by severity: ${description}`">
      <button
        v-for="(p, i) in parts"
        :key="p.s"
        type="button"
        class="sev-fill h-full basis-0 transition hover:opacity-80 focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
        :class="['sev-' + p.s, i === 0 && 'rounded-l-full', i === parts.length - 1 && 'rounded-r-full']"
        :style="{ flexGrow: p.n }"
        :title="`Filter ${SEVERITY[p.s].label}: ${p.n} (${share(p.n)}%)`"
        @click="emit('pick-severity', p.s)"
      ></button>
      <span v-if="!parts.length" class="h-full w-full rounded-full bg-surface-3"></span>
    </div>

    <ul class="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
      <li v-for="s in SEVERITIES" :key="s">
        <button
          type="button"
          class="flex w-full items-center gap-2 rounded-lg px-2 py-1.5 text-sm transition hover:bg-surface-2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
          :disabled="!summary || !(counts[s] || 0)"
          :class="{ 'opacity-60': summary && !(counts[s] || 0) }"
          :title="`Filter ${SEVERITY[s].label} open findings`"
          @click="emit('pick-severity', s)"
        >
          <Icon :name="SEVERITY[s].icon" class="sev-icon h-4 w-4 shrink-0" :class="'sev-' + s" />
          <span class="text-ink-2">{{ SEVERITY[s].label }}</span>
          <span v-if="summary" class="ml-auto font-semibold tabular-nums">{{ counts[s] || 0 }}</span>
          <span v-else class="skeleton ml-auto h-4 w-5"></span>
        </button>
      </li>
    </ul>
  </section>
</template>
