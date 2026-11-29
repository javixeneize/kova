<script setup>
import { computed } from 'vue'
import Icon from './Icon.vue'
import SeverityChip from './SeverityChip.vue'
import StatusPill from './StatusPill.vue'
import { ago, appAvatarClass, appInitials, compact, exactDate, methodClass, rule } from '../format'

// One row per vulnerability, or per attack (variant 'attacks'). Every column is a fact to sort on;
// the detail has the rest.
const props = defineProps({
  findings: { type: Array, default: () => [] },
  variant: { type: String, default: 'vulnerabilities' }, // vulnerabilities | attacks
  showService: { type: Boolean, default: false }, // every app at once: say whose each row is
  selectable: { type: Boolean, default: true }, // checkboxes for bulk triage
  selectedId: { type: Number, default: null },
  checkedIds: { type: Array, default: () => [] },
  sort: { type: String, default: 'severity' },
  order: { type: String, default: '' },
  dense: { type: Boolean, default: false },
  now: { type: Number, default: () => Date.now() },
  loaded: { type: Boolean, default: false },
  filtered: { type: Boolean, default: false },
  emptyText: { type: String, default: '' }, // what to say when there is nothing, if not the plain line
})
const emit = defineEmits(['select', 'clear', 'sort', 'toggle-check', 'toggle-all'])

const isAttacks = computed(() => props.variant === 'attacks')
const noun = computed(() => (isAttacks.value ? 'attacks' : 'vulnerabilities'))
// With the App column there is less room: the dates wait for a wide screen.
const lastSeenCls = computed(() => (props.showService && !isAttacks.value ? 'hidden xl:table-cell' : 'hidden lg:table-cell'))
const COLUMNS = computed(() => [
  { key: 'severity', label: 'Severity' },
  ...(props.showService ? [{ key: 'service', label: 'App' }] : []),
  { key: 'rule', label: isAttacks.value ? 'Attack' : 'Finding' },
  { key: 'attacks', label: isAttacks.value ? 'Attempts' : 'Attacks' },
  { key: 'path', label: 'Endpoint' },
  { key: 'last_seen', label: 'Last seen', cls: lastSeenCls.value },
  { key: 'first_seen', label: isAttacks.value ? 'First seen' : 'First detected', cls: 'hidden xl:table-cell' },
  // An attack is a record of what happened: its status is its vulnerability's.
  ...(isAttacks.value ? [] : [{ key: 'status', label: 'Status', cls: 'hidden md:table-cell' }]),
])
const DESCENDING = ['attacks', 'occurrences', 'last_seen', 'first_seen']

const checkedSet = computed(() => new Set(props.checkedIds))
const allChecked = computed(
  () => props.findings.length > 0 && props.findings.every((f) => checkedSet.value.has(f.id)),
)
const someChecked = computed(
  () => !allChecked.value && props.findings.some((f) => checkedSet.value.has(f.id)),
)

// How a row was attacked: an attack's own attempts, or the attacks on a vulnerability's code.
function attacksOf(f) {
  if (isAttacks.value) return { n: f.occurrences || 1, blocked: f.blocked }
  return f.attacks ? { n: f.attacks, blocked: f.attacks_blocked } : null
}

function sortIcon(col) {
  if (props.sort !== col) return 'arrow-up-down'
  const effective = props.order || (DESCENDING.includes(col) ? 'desc' : 'asc')
  return effective === 'desc' ? 'chevron-down' : 'chevron-up'
}

const pad = computed(() => (props.dense ? 'py-2' : 'py-3'))
</script>

<template>
  <div class="overflow-x-auto">
    <table v-if="!loaded" class="w-full text-left text-sm">
      <tbody>
        <tr v-for="n in 6" :key="n" class="border-b border-line last:border-0">
          <td class="py-4 pl-5 pr-3"><span class="skeleton block h-5 w-20"></span></td>
          <td class="px-3 py-4"><span class="skeleton block h-5 w-40"></span></td>
          <td class="px-3 py-4"><span class="skeleton block h-4 w-20"></span></td>
          <td class="px-3 py-4"><span class="skeleton block h-4 w-36"></span></td>
          <td class="hidden px-3 py-4 lg:table-cell"><span class="skeleton block h-4 w-16"></span></td>
        </tr>
      </tbody>
    </table>

    <table v-else-if="findings.length" class="w-full text-left text-sm">
      <thead class="border-b border-line bg-surface-2 text-xs text-ink-2">
        <tr>
          <th v-if="selectable" class="w-10 py-2.5 pl-4 pr-2">
            <input
              type="checkbox"
              :checked="allChecked"
              :indeterminate="someChecked"
              class="h-4 w-4 cursor-pointer rounded border-line accent-[var(--accent)]"
              :aria-label="`Select all ${noun}`"
              @change="emit('toggle-all')"
            />
          </th>
          <th v-for="(c, i) in COLUMNS" :key="c.key" class="whitespace-nowrap py-2.5 font-medium"
            :class="[c.cls, i === 0 ? (selectable ? 'pl-2 pr-3' : 'pl-5 pr-3') : i === COLUMNS.length - 1 ? 'pl-3 pr-5' : 'px-3']">
            <button type="button" class="inline-flex items-center gap-1 hover:text-ink" @click="emit('sort', c.key)">
              {{ c.label }}
              <Icon :name="sortIcon(c.key)" class="h-3.5 w-3.5" :class="sort === c.key ? 'text-accent-ink' : 'opacity-40'" />
            </button>
          </th>
        </tr>
      </thead>
      <tbody>
        <tr
          v-for="f in findings"
          :key="f.id"
          tabindex="0"
          class="cursor-pointer border-b border-line outline-none transition last:border-0 focus-visible:bg-surface-2"
          :class="f.id === selectedId ? 'bg-accent-soft' : checkedSet.has(f.id) ? 'bg-surface-2' : 'hover:bg-surface-2'"
          @click="emit('select', f)"
          @keydown.enter.prevent="emit('select', f)"
        >
          <td v-if="selectable" class="relative w-10 pl-4 pr-2 align-middle" :class="pad" @click.stop>
            <span class="sev-fill absolute inset-y-1.5 left-0 w-[3px] rounded-r" :class="'sev-' + f.severity" aria-hidden="true"></span>
            <input
              type="checkbox"
              :checked="checkedSet.has(f.id)"
              class="h-4 w-4 cursor-pointer rounded border-line accent-[var(--accent)]"
              :aria-label="`Select ${rule(f.rule).label} on ${f.path}`"
              @change="emit('toggle-check', f.id)"
            />
          </td>
          <td class="relative align-middle" :class="[pad, selectable ? 'pl-2 pr-3' : 'pl-5 pr-3']">
            <span v-if="!selectable" class="sev-fill absolute inset-y-1.5 left-0 w-[3px] rounded-r" :class="'sev-' + f.severity"
              aria-hidden="true"></span>
            <SeverityChip :severity="f.severity" />
          </td>
          <td v-if="showService" class="px-3 align-middle" :class="pad">
            <span class="inline-flex max-w-[11rem] items-center gap-1.5 text-xs font-medium">
              <span class="grid h-5 w-5 shrink-0 place-items-center rounded-md text-[9px] font-bold text-white"
                :class="appAvatarClass(f.service)">{{ appInitials(f.service) }}</span>
              <span class="truncate">{{ f.service }}</span>
            </span>
          </td>
          <td class="px-3 align-middle" :class="pad">
            <div class="flex items-center gap-2 font-medium">
              <Icon :name="rule(f.rule).icon" class="h-4 w-4 shrink-0 text-ink-2" />
              <span class="truncate">{{ rule(f.rule).label }}</span>
              <span v-if="f.notes_count > 0" class="inline-flex items-center gap-0.5 text-[11px] font-normal text-muted"
                :title="`${f.notes_count} triage note(s)`">
                <Icon name="message-square" class="h-3 w-3" />{{ f.notes_count }}
              </span>
            </div>
          </td>
          <td class="whitespace-nowrap px-3 align-middle" :class="pad">
            <span v-if="attacksOf(f)" class="inline-flex items-center gap-1 text-xs font-medium tabular-nums"
              :class="attacksOf(f).blocked ? 'text-good' : 'text-critical'"
              :title="attacksOf(f).blocked ? 'Every attack was blocked' : 'Attacks ran with their payload'">
              <Icon :name="attacksOf(f).blocked ? 'shield-check' : 'bolt'" class="h-3.5 w-3.5" />
              {{ compact(attacksOf(f).n) }} {{ attacksOf(f).blocked ? 'blocked' : 'exploited' }}
            </span>
            <span v-else class="text-xs text-muted">—</span>
          </td>
          <td class="px-3 align-middle" :class="pad">
            <div class="flex items-center gap-1.5">
              <span class="tag shrink-0 font-mono font-semibold" :class="methodClass(f.method)">{{ f.method }}</span>
              <span class="max-w-[16rem] truncate font-mono text-xs" :title="`${f.method} ${f.path}`">{{ f.path }}</span>
            </div>
          </td>
          <td class="whitespace-nowrap px-3 align-middle text-xs tabular-nums text-ink-2"
            :class="[pad, lastSeenCls]" :title="exactDate(f.last_seen)">
            {{ ago(f.last_seen, now) }}
          </td>
          <td class="hidden whitespace-nowrap align-middle text-xs tabular-nums text-ink-2 xl:table-cell"
            :class="[pad, isAttacks ? 'pl-3 pr-5' : 'px-3']" :title="exactDate(f.first_seen)">
            {{ ago(f.first_seen, now) }}
          </td>
          <td v-if="!isAttacks" class="hidden whitespace-nowrap pl-3 pr-5 align-middle md:table-cell" :class="pad">
            <StatusPill :status="f.status" />
          </td>
        </tr>
      </tbody>
    </table>

    <div v-else-if="filtered" class="px-6 py-14 text-center">
      <p class="font-medium">No {{ noun }} match these filters</p>
      <button type="button" class="btn mt-4" @click="emit('clear')">Clear filters</button>
    </div>

    <div v-else class="px-6 py-14 text-center">
      <span class="mx-auto grid h-12 w-12 place-items-center rounded-2xl bg-surface-2 text-good">
        <Icon name="shield-check" class="h-6 w-6" />
      </span>
      <p class="mt-4 font-medium">{{ emptyText || `No ${noun}` }}</p>
    </div>
  </div>
</template>
