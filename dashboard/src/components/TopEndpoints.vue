<script setup>
import Icon from './Icon.vue'
import { methodClass } from '../format'

defineProps({ rows: { type: Array, default: () => [] } })
const emit = defineEmits(['pick'])
</script>

<template>
  <section class="card p-5">
    <div class="flex items-center justify-between gap-2">
      <h2 class="text-sm font-semibold">Most affected endpoints</h2>
      <span v-if="rows.length" class="text-xs text-ink-2">Click to filter</span>
    </div>
    <ul class="mt-3 divide-y divide-line">
      <li v-for="p in rows" :key="p.method + p.path">
        <button
          type="button"
          class="group flex w-full items-center gap-3 rounded-lg px-2 py-2.5 text-left text-sm transition hover:bg-surface-2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
          :title="`Show the findings of ${p.method} ${p.path}`"
          @click="emit('pick', p.path)"
        >
          <span class="tag font-mono font-semibold" :class="methodClass(p.method)">{{ p.method }}</span>
          <span class="min-w-0 flex-1 truncate font-mono text-xs group-hover:text-accent-ink">{{ p.path }}</span>
          <span v-if="p.exploits" class="flex items-center gap-1 text-xs font-medium text-ink-2" :title="`${p.exploits} confirmed exploit(s)`">
            <Icon name="bolt" class="h-3.5 w-3.5 text-critical" />{{ p.exploits }}
          </span>
          <span class="w-7 text-right font-semibold tabular-nums">{{ p.open }}</span>
        </button>
      </li>
      <li v-if="!rows.length" class="py-4 text-sm text-ink-2">Nothing open.</li>
    </ul>
  </section>
</template>
