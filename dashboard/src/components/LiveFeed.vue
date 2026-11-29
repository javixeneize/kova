<script setup>
import Icon from './Icon.vue'
import { SEVERITY, ago, rule } from '../format'

defineProps({
  reports: { type: Array, default: () => [] },
  now: { type: Number, default: () => Date.now() },
  live: { type: String, default: 'connecting' },
  animate: { type: Boolean, default: true },
  showService: { type: Boolean, default: true },
})
const emit = defineEmits(['open', 'view-all'])

const STATE = { live: 'Live', connecting: 'Connecting', reconnecting: 'Reconnecting' }
const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const exact = (iso) => clock.format(new Date(iso))
</script>

<template>
  <!-- The list is laid out over the card, so the card takes the chart's height beside it. -->
  <section class="card relative h-[26rem] overflow-hidden xl:h-auto" aria-labelledby="feed-title">
    <div class="absolute inset-0 flex flex-col">
      <div class="flex items-center justify-between gap-3 border-b border-line px-5 py-4">
        <div>
          <h2 id="feed-title" class="text-sm font-semibold">Live feed</h2>
          <p class="mt-0.5 text-xs text-ink-2">Each report, as the agents send it</p>
        </div>
        <div class="flex shrink-0 items-center gap-3">
          <span class="flex items-center gap-1.5 text-xs text-ink-2">
            <span class="live-dot" :class="{ waiting: live === 'connecting', lost: live === 'reconnecting' }"
              aria-hidden="true"></span>
            {{ STATE[live] || live }}
          </span>
          <button type="button" class="text-xs font-medium text-accent-ink hover:underline" @click="emit('view-all')">
            Expand
          </button>
        </div>
      </div>

      <TransitionGroup v-if="reports.length" :name="animate ? 'feed' : 'still'" tag="ol"
        class="min-h-0 flex-1 overflow-y-auto">
        <li v-for="r in reports" :key="r.id" class="border-b border-line last:border-0">
          <button type="button"
            class="flex w-full items-start gap-3 px-5 py-3 text-left transition hover:bg-surface-2 focus-visible:bg-surface-2 focus-visible:outline-none"
            @click="emit('open', r.finding_id)">
            <Icon :name="SEVERITY[r.severity]?.icon || 'circle-alert'" class="sev-icon mt-0.5 h-4 w-4 shrink-0"
              :class="'sev-' + r.severity" />
            <span class="min-w-0 flex-1">
              <span class="block truncate text-sm font-medium">
                {{ rule(r.rule).label }}<span class="sr-only">, {{ SEVERITY[r.severity]?.label }}</span>
              </span>
              <span class="mt-0.5 flex items-center gap-1 text-xs text-ink-2">
                <template v-if="r.kind === 'exploit'">
                  <Icon name="bolt" class="h-3.5 w-3.5 text-critical" />Exploit
                  <template v-if="r.blocked">
                    <span class="px-0.5" aria-hidden="true">·</span>
                    <Icon name="shield-check" class="h-3.5 w-3.5 text-good" />blocked
                  </template>
                </template>
                <template v-else><Icon name="code" class="h-3.5 w-3.5" />Vulnerable code</template>
              </span>
              <span class="mt-1 block truncate font-mono text-xs text-ink-2">
                {{ r.method }} {{ r.path }}<template v-if="showService"> · {{ r.service }}</template>
              </span>
            </span>
            <time class="shrink-0 text-xs tabular-nums text-ink-2" :datetime="r.at" :title="exact(r.at)">
              {{ ago(r.at, now) }}
            </time>
          </button>
        </li>
      </TransitionGroup>

      <div v-else class="grid flex-1 place-items-center px-6 text-center">
        <div>
          <span class="mx-auto grid h-10 w-10 place-items-center rounded-xl bg-surface-2 text-ink-2">
            <Icon name="bolt" class="h-5 w-5" />
          </span>
          <p class="mt-3 text-sm font-medium">Nothing yet</p>
          <p class="mt-1 text-xs text-ink-2">Reports show up here the moment an agent sends them.</p>
        </div>
      </div>
    </div>
  </section>
</template>
