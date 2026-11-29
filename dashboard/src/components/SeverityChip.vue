<script setup>
import { computed } from 'vue'
import Icon from './Icon.vue'
import { SEVERITY } from '../format'

const props = defineProps({ severity: { type: String, default: 'low' } })
const info = computed(() => SEVERITY[props.severity] || SEVERITY.low)
</script>

<template>
  <span
    class="sev-chip inline-flex items-center gap-1.5 whitespace-nowrap rounded-md px-2 py-0.5 text-xs font-semibold text-ink"
    :class="'sev-' + severity"
  >
    <Icon :name="info.icon" class="sev-icon h-3.5 w-3.5" />
    {{ info.label }}
  </span>
</template>
