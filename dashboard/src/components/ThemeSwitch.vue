<script setup>
import Icon from './Icon.vue'

defineProps({ theme: { type: String, default: 'system' } })
const emit = defineEmits(['change'])

const options = [
  { value: 'light', icon: 'sun', label: 'Light theme' },
  { value: 'system', icon: 'monitor', label: 'Follow the system' },
  { value: 'dark', icon: 'moon', label: 'Dark theme' },
]
</script>

<template>
  <div class="segmented" role="group" aria-label="Theme">
    <button
      v-for="o in options"
      :key="o.value"
      type="button"
      :title="o.label"
      :aria-label="o.label"
      :aria-pressed="theme === o.value"
      @click="emit('change', o.value)"
    >
      <Icon :name="o.icon" class="h-4 w-4" />
    </button>
  </div>
</template>
