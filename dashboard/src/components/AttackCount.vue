<script setup>
import Icon from './Icon.vue'
import { compact } from '../format'

// How attacks ended, in one line: the ones that got through, then the ones the agent blocked, or a
// dash when there were none. `brief` drops the words when both show, for narrow columns.
defineProps({
  exploited: { type: Number, default: 0 },
  blocked: { type: Number, default: 0 },
  brief: { type: Boolean, default: false },
})
</script>

<template>
  <span v-if="exploited || blocked" class="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium tabular-nums">
    <span v-if="exploited" class="inline-flex items-center gap-1 text-critical" :title="`${exploited} ran with the payload in them`">
      <Icon name="bolt" class="h-3.5 w-3.5" />{{ compact(exploited) }}<template v-if="!(brief && blocked)"> exploited</template>
    </span>
    <span v-if="exploited && blocked" class="text-muted" aria-hidden="true">·</span>
    <span v-if="blocked" class="inline-flex items-center gap-1 text-good" :title="`${blocked} blocked by the agent`">
      <Icon name="shield-check" class="h-3.5 w-3.5" />{{ compact(blocked) }}<template v-if="!(brief && exploited)"> blocked</template>
    </span>
  </span>
  <span v-else class="text-xs text-muted">—</span>
</template>
