<script setup>
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from './Icon.vue'

// One row of section tabs. Each item: { id, label, icon, count?, alert?, live?, end? }. `live` is
// the connection state ('live' | 'connecting' | 'reconnecting') when the tab should carry the live
// dot; `end` pushes the tab to the far right of the row.
const props = defineProps({
  items: { type: Array, required: true },
  current: { type: String, required: true },
  label: { type: String, default: 'Sections' },
})
const emit = defineEmits(['select'])

const navEl = ref(null)
const canScrollRight = ref(false)
let resizer = null

function updateOverflow() {
  const el = navEl.value
  if (!el) return
  canScrollRight.value = el.scrollWidth - el.clientWidth - el.scrollLeft > 2
}

onMounted(() => {
  updateOverflow()
  resizer = new ResizeObserver(updateOverflow)
  if (navEl.value) resizer.observe(navEl.value)
})
onBeforeUnmount(() => resizer?.disconnect())
watch(() => props.items, () => nextTick(updateOverflow), { deep: true })
</script>

<template>
  <nav
    ref="navEl"
    class="no-scrollbar -mb-px flex min-w-0 flex-1 items-stretch overflow-x-auto"
    :class="{ 'tabs-fade': canScrollRight }"
    :aria-label="label"
    @scroll="updateOverflow"
  >
    <button
      v-for="t in items"
      :key="t.id"
      type="button"
      class="tab"
      :class="{ 'ml-auto': t.end }"
      :aria-current="t.id === current ? 'page' : undefined"
      @click="emit('select', t.id)"
    >
      <Icon :name="t.icon" class="h-4 w-4 shrink-0" />
      <span>{{ t.label }}</span>
      <span v-if="t.count != null" class="tab-count" :class="{ 'tab-count-alert': t.alert }">{{ t.count }}</span>
      <span
        v-if="t.live"
        class="live-dot"
        :class="{ waiting: t.live === 'connecting', lost: t.live === 'reconnecting' }"
        aria-hidden="true"
      ></span>
    </button>
  </nav>
</template>
