<script setup>
import { onBeforeUnmount, onMounted, ref } from 'vue'
import Icon from './Icon.vue'

defineProps({
  title: { type: String, required: true },
  message: { type: String, required: true },
  confirmLabel: { type: String, default: 'Confirm' },
  danger: { type: Boolean, default: false },
  busy: { type: Boolean, default: false },
})
const emit = defineEmits(['confirm', 'cancel'])

const cancelBtn = ref(null)
let previouslyFocused = null

onMounted(() => {
  previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null
  cancelBtn.value?.focus({ preventScroll: true })
})
onBeforeUnmount(() => {
  if (previouslyFocused?.isConnected) previouslyFocused.focus({ preventScroll: true })
})
</script>

<template>
  <div class="fixed inset-0 z-50 grid place-items-center bg-[var(--scrim)] p-4 backdrop-blur-[3px]" role="dialog" aria-modal="true"
    @click.self="!busy && emit('cancel')">
    <div class="card glass-pop w-full max-w-md p-6 shadow-pop">
      <div class="flex items-start gap-3">
        <span class="tone-bg grid h-9 w-9 shrink-0 place-items-center rounded-xl" :class="danger ? 'tone-critical' : 'tone-accent'">
          <Icon :name="danger ? 'triangle-alert' : 'info'" class="tone-icon h-5 w-5" />
        </span>
        <div class="min-w-0 flex-1">
          <h3 class="text-base font-semibold">{{ title }}</h3>
          <p class="mt-1.5 text-sm leading-relaxed text-ink-2">{{ message }}</p>
        </div>
      </div>
      <div class="mt-6 flex justify-end gap-2">
        <button ref="cancelBtn" type="button" class="btn" :disabled="busy" @click="emit('cancel')">Cancel</button>
        <button type="button" :class="danger ? 'btn-danger' : 'btn-primary'" :disabled="busy" @click="emit('confirm')">
          {{ confirmLabel }}
        </button>
      </div>
    </div>
  </div>
</template>
