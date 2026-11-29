<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import Icon from './Icon.vue'

// One filter of a row that stack: a chip naming what it filters, which opens a menu of its values.
// Once one is picked the chip shows it, with an x to drop it. Each value says how many items it
// would leave, given the other filters; one that would leave none can't be picked.
const props = defineProps({
  modelValue: { type: String, default: '' },
  label: { type: String, required: true }, // what it filters, shown while nothing is picked
  icon: { type: String, required: true },
  heading: { type: String, default: '' },
  anyLabel: { type: String, required: true }, // the choice that drops the filter
  // { value, label, count, dot? (classes for a coloured dot) }
  options: { type: Array, default: () => [] },
})
const emit = defineEmits(['update:modelValue'])

const open = ref(false)
const root = ref(null)
const trigger = ref(null)
const selected = computed(() => props.options.find((o) => o.value === props.modelValue) || null)
const chipLabel = computed(() => selected.value?.label || props.modelValue)

function pick(value) {
  open.value = false
  emit('update:modelValue', value)
  trigger.value?.focus({ preventScroll: true })
}

function onOutside(event) {
  if (open.value && root.value && !root.value.contains(event.target)) open.value = false
}

// Escape closes the menu before anything else on the page reacts to it.
function onKey(event) {
  if (event.key === 'Escape' && open.value) {
    open.value = false
    event.stopImmediatePropagation()
    trigger.value?.focus({ preventScroll: true })
  }
}

onMounted(() => {
  document.addEventListener('mousedown', onOutside)
  window.addEventListener('keydown', onKey)
})
onBeforeUnmount(() => {
  document.removeEventListener('mousedown', onOutside)
  window.removeEventListener('keydown', onKey)
})
</script>

<template>
  <div ref="root" class="relative">
    <div
      class="inline-flex h-9 items-center rounded-xl border text-xs font-medium transition"
      :class="modelValue
        ? 'border-accent/40 bg-accent-soft text-ink'
        : 'border-line bg-[var(--field)] text-ink-2 hover:border-accent/30 hover:text-ink'"
    >
      <button
        ref="trigger"
        type="button"
        class="flex h-full items-center gap-1.5 rounded-xl pl-3 focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
        :class="modelValue ? 'pr-1' : 'pr-2.5'"
        :aria-expanded="open"
        aria-haspopup="menu"
        :title="modelValue ? `${label}: ${selected?.label || modelValue}` : `Filter by ${label.toLowerCase()}`"
        @click="open = !open"
      >
        <Icon :name="icon" class="h-3.5 w-3.5 shrink-0" />
        <template v-if="modelValue">
          <span v-if="selected?.dot" class="h-2 w-2 shrink-0 rounded-full" :class="selected.dot"></span>
          <span class="max-w-[14rem] truncate">{{ chipLabel }}</span>
        </template>
        <template v-else>
          <span>{{ label }}</span>
          <Icon name="chevron-down" class="h-3.5 w-3.5 shrink-0 transition-transform" :class="{ 'rotate-180': open }" />
        </template>
      </button>
      <button
        v-if="modelValue"
        type="button"
        class="mr-1 grid h-6 w-6 shrink-0 place-items-center rounded-lg text-ink-2 transition hover:bg-surface-3 hover:text-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
        :title="`Stop filtering by ${label.toLowerCase()}`"
        :aria-label="`Stop filtering by ${label.toLowerCase()}`"
        @click="pick('')"
      >
        <Icon name="x" class="h-3.5 w-3.5" />
      </button>
    </div>

    <div
      v-if="open"
      role="menu"
      :aria-label="heading || label"
      class="glass-pop absolute left-0 top-full z-30 mt-1.5 max-h-80 w-60 overflow-y-auto rounded-xl border border-line p-1 shadow-pop"
    >
      <p v-if="heading" class="px-2.5 pb-1 pt-1.5 text-[11px] font-medium text-ink-2">{{ heading }}</p>
      <button
        type="button"
        role="menuitemradio"
        :aria-checked="!modelValue"
        class="side-item text-xs"
        :class="{ active: !modelValue }"
        @click="pick('')"
      >
        <span class="flex-1 text-left">{{ anyLabel }}</span>
        <Icon v-if="!modelValue" name="check" class="h-3.5 w-3.5 shrink-0" />
      </button>
      <div v-if="options.length" class="my-1 border-t border-line"></div>
      <button
        v-for="o in options"
        :key="o.value"
        type="button"
        role="menuitemradio"
        :aria-checked="o.value === modelValue"
        :disabled="!o.count && o.value !== modelValue"
        class="side-item text-xs font-medium disabled:pointer-events-none disabled:opacity-40"
        :class="{ active: o.value === modelValue }"
        @click="pick(o.value)"
      >
        <span v-if="o.dot" class="h-2 w-2 shrink-0 rounded-full" :class="o.dot"></span>
        <span class="min-w-0 flex-1 truncate text-left">{{ o.label }}</span>
        <span class="text-[11px] font-normal tabular-nums text-muted">{{ o.count }}</span>
        <Icon v-if="o.value === modelValue" name="check" class="h-3.5 w-3.5 shrink-0" />
      </button>
    </div>
  </div>
</template>
