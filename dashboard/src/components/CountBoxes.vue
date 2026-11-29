<script setup>
import { compact } from '../format'

// A row of small labelled counts; a zero reads dimmed. Items:
// { key, label, value, strong? (the total, set apart), dot? (a sev-* class for the coloured dot),
//   cls? (the number's colour) }. When clickable, each box is a button and `pick` says which one.
defineProps({
  items: { type: Array, required: true },
  clickable: { type: Boolean, default: false },
})
const emit = defineEmits(['pick'])
const COLUMNS = { 2: 'grid-cols-2', 3: 'grid-cols-3', 4: 'grid-cols-4', 5: 'grid-cols-5' }
</script>

<template>
  <span class="grid gap-1.5" :class="COLUMNS[items.length] || 'grid-cols-5'">
    <component
      :is="clickable ? 'button' : 'span'"
      v-for="item in items"
      :key="item.key"
      :type="clickable ? 'button' : undefined"
      :title="clickable ? (item.strong ? 'Show them all' : `Show the ${item.label.toLowerCase()} ones`) : undefined"
      class="flex min-w-0 flex-col items-center justify-between gap-1 rounded-lg border px-1 py-2 text-center"
      :class="[
        item.strong ? 'border-accent/30 bg-accent-soft' : 'border-line bg-surface-2',
        { 'opacity-50': !item.value && !item.strong },
        clickable ? 'transition hover:border-accent/50 hover:bg-surface-3 focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent' : '',
      ]"
      @click="clickable && emit('pick', item.key)"
    >
      <!-- A two-word label may wrap; the numbers stay level along the bottom of the row -->
      <span class="line-clamp-2 text-[10px] font-medium uppercase leading-tight tracking-wide text-ink-2">{{ item.label }}</span>
      <span class="flex items-center justify-center gap-1 font-semibold tabular-nums"
        :class="[item.strong ? 'text-xl' : 'text-base', item.value && item.cls ? item.cls : 'text-ink']">
        <span v-if="item.dot && item.value" class="sev-fill h-1.5 w-1.5 rounded-full" :class="item.dot"></span>
        {{ compact(item.value) }}
      </span>
    </component>
  </span>
</template>
