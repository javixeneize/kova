<script setup>
import { computed } from 'vue'
import { segments } from '../format'

const props = defineProps({
  text: { type: String, default: '' },
  needle: { type: String, default: '' },
  exploit: { type: Boolean, default: false },
})

const parts = computed(() => segments(props.text, props.needle))
</script>

<template>
  <pre class="whitespace-pre-wrap break-all rounded-xl bg-[var(--code-bg)] p-4 font-mono text-[13px] leading-relaxed text-[var(--code-ink)]"><template v-for="(part, i) in parts" :key="i"><mark v-if="part.hit" class="rounded px-0.5" :class="exploit ? 'bg-[#e11d48] text-white' : 'bg-[#fbbf24] text-[#0b0b0b]'">{{ part.text }}</mark><span v-else>{{ part.text }}</span></template></pre>
</template>
