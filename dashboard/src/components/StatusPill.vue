<script setup>
import { STATUSES } from '../format'

defineProps({ status: { type: String, default: 'open' } })

const styles = {
  open: 'bg-accent-soft text-accent-ink',
  fixed: 'tone-good tone-bg text-ink',
  false_positive: 'bg-surface-2 text-ink-2',
  accepted: 'bg-surface-2 text-ink-2',
}
</script>

<template>
  <span class="inline-flex whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium" :class="styles[status] || styles.open">
    {{ STATUSES[status] || status }}
  </span>
</template>
