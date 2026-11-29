<script setup>
import { onBeforeUnmount, onMounted, watch } from 'vue'
import Icon from './Icon.vue'
import { rule } from '../format'

const props = defineProps({ toast: { type: Object, required: true } })
const emit = defineEmits(['dismiss', 'open'])

// It goes away by itself, but not while the pointer or the keyboard focus is on it.
const LIFETIME = 8000
let timer = null
let held = false

function arm() {
  clearTimeout(timer)
  if (!held) timer = setTimeout(() => emit('dismiss'), LIFETIME)
}
function hold() {
  held = true
  clearTimeout(timer)
}
function release() {
  held = false
  arm()
}

watch(() => props.toast.count, arm)
onMounted(arm)
onBeforeUnmount(() => clearTimeout(timer))
</script>

<template>
  <div class="pointer-events-auto flex items-start gap-3 glass-pop rounded-xl border border-line p-3.5 shadow-pop"
    @mouseenter="hold" @mouseleave="release" @focusin="hold" @focusout="release">
    <span class="tone-bg grid h-8 w-8 shrink-0 place-items-center rounded-lg"
      :class="toast.blocked ? 'tone-good' : 'tone-critical'">
      <Icon :name="toast.blocked ? 'shield-check' : 'bolt'" class="tone-icon h-4 w-4" />
    </span>
    <button type="button" class="min-w-0 flex-1 text-left focus-visible:outline-none" @click="emit('open')">
      <span class="flex items-center gap-2 text-sm font-semibold">
        {{ toast.blocked ? 'Attack blocked' : 'Exploited' }}
        <span v-if="toast.count > 1" class="tag tabular-nums">×{{ toast.count }}</span>
      </span>
      <span class="mt-0.5 block truncate text-xs text-ink-2">
        {{ rule(toast.report.rule).label }} in {{ toast.report.service }}
      </span>
      <span class="mt-0.5 block truncate font-mono text-xs text-ink-2">
        {{ toast.report.method }} {{ toast.report.path }}
      </span>
    </button>
    <button type="button"
      class="grid h-7 w-7 shrink-0 place-items-center rounded-md text-ink-2 hover:bg-surface-2 hover:text-ink"
      aria-label="Dismiss" @click="emit('dismiss')">
      <Icon name="x" class="h-4 w-4" />
    </button>
  </div>
</template>
