<script setup>
import Icon from './Icon.vue'
import { compact } from '../format'

defineProps({
  label: { type: String, required: true },
  value: { type: [Number, String], default: null },
  hint: { type: String, default: '' },
  icon: { type: String, required: true },
  tone: { type: String, default: 'accent' },
  clickable: { type: Boolean, default: false }, // the whole tile is one link
  valueClickable: { type: Boolean, default: false }, // only the number is (the breakdown has its own)
  valueTitle: { type: String, default: '' },
  numberless: { type: Boolean, default: false }, // the row of boxes carries the total too
})
const emit = defineEmits(['click'])
</script>

<template>
  <component
    :is="clickable ? 'button' : 'section'"
    :type="clickable ? 'button' : undefined"
    class="card flex flex-col p-5 text-left transition"
    :class="clickable ? 'group cursor-pointer hover:border-accent/40 hover:bg-surface focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent' : ''"
    @click="clickable && emit('click')"
  >
    <div class="flex w-full items-start justify-between gap-3">
      <p class="label">{{ label }}</p>
      <span class="tone-bg grid h-8 w-8 shrink-0 place-items-center rounded-lg" :class="'tone-' + tone">
        <Icon :name="icon" class="tone-icon h-4 w-4" />
      </span>
    </div>
    <!-- With a breakdown of clickable parts, only the number takes you to the whole list -->
    <template v-if="numberless"></template>
    <button v-else-if="valueClickable && value !== null" type="button" :title="valueTitle"
      class="mt-2 w-fit rounded-lg text-4xl font-semibold leading-none tracking-tight tabular-nums transition hover:text-accent-ink focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-accent"
      @click="emit('click')">
      {{ typeof value === 'number' ? compact(value) : value }}
    </button>
    <p v-else-if="value !== null" class="mt-2 text-4xl font-semibold leading-none tracking-tight tabular-nums">
      {{ typeof value === 'number' ? compact(value) : value }}
    </p>
    <span v-else class="skeleton mt-2 h-10 w-20"></span>
    <!-- A breakdown under the number, when the tile has one; otherwise a one-line hint -->
    <span v-if="$slots.default" class="mt-auto block w-full pt-4"><slot /></span>
    <p v-else class="mt-auto flex w-full items-center justify-between gap-2 pt-4 text-xs text-ink-2">
      <span>{{ hint }}</span>
      <Icon v-if="clickable" name="arrow-right"
        class="h-3.5 w-3.5 shrink-0 text-muted transition group-hover:translate-x-0.5 group-hover:text-accent-ink" />
    </p>
  </component>
</template>
