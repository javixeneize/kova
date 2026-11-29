<script setup>
import Toast from './Toast.vue'

defineProps({ toasts: { type: Array, default: () => [] } })
const emit = defineEmits(['dismiss', 'open'])
</script>

<template>
  <div class="pointer-events-none fixed bottom-4 right-4 z-50 flex w-[22rem] max-w-[calc(100vw-2rem)] flex-col gap-2"
    role="region" aria-label="Notifications" aria-live="polite">
    <TransitionGroup name="toast">
      <Toast v-for="t in toasts" :key="t.id" :toast="t" @dismiss="emit('dismiss', t.id)" @open="emit('open', t)" />
    </TransitionGroup>
  </div>
</template>
