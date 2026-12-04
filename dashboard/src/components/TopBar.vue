<script setup>
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import Icon from './Icon.vue'
import { appAvatarClass, appInitials, compact, exploitedAttacks, frameworkLabel, languageOf } from '../format'

// The bar over every page: the logo goes home, the switcher says where you are (one app or all of
// them) and jumps to another app. The page's own tabs come in through the default slot; the
// connection state is the Live tab's dot, and the theme sits at the bottom of the page.
const props = defineProps({
  services: { type: Array, default: () => [] },
  service: { type: String, default: '' }, // the open app; '' means all applications
  authUser: { type: String, default: '' },
})
const emit = defineEmits(['home', 'open-app', 'logout'])

const open = ref(false)
const query = ref('')
const search = ref(null)
const current = computed(() => props.services.find((s) => s.service === props.service) || null)
// The open app's language and framework, as far as they are known: "Python · Flask".
const stack = computed(() =>
  [languageOf(current.value), current.value?.framework && frameworkLabel(current.value.framework)].filter(Boolean).join(' · '))
const matches = computed(() => {
  const q = query.value.trim().toLowerCase()
  return q ? props.services.filter((s) => s.service.toLowerCase().includes(q)) : props.services
})

async function toggle() {
  open.value = !open.value
  query.value = ''
  if (open.value) {
    await nextTick()
    search.value?.focus()
  }
}

function goHome() {
  open.value = false
  emit('home')
}

function pick(name) {
  open.value = false
  emit('open-app', name)
}

function close() {
  open.value = false
}

// Escape closes the switcher before anything else on the page reacts to it.
function onKey(event) {
  if (event.key === 'Escape' && open.value) {
    open.value = false
    event.stopImmediatePropagation()
  }
}

onMounted(() => {
  window.addEventListener('click', close)
  window.addEventListener('keydown', onKey)
})
onBeforeUnmount(() => {
  window.removeEventListener('click', close)
  window.removeEventListener('keydown', onKey)
})
</script>

<template>
  <header class="relative z-20 shrink-0 border-b border-line bg-surface">
    <div class="mx-auto max-w-7xl px-4 sm:px-6 lg:px-7">
      <div class="flex h-14 items-center gap-1.5 sm:gap-2">
        <button
          type="button"
          class="flex shrink-0 items-center gap-2.5 rounded-xl py-1 pr-1.5 transition hover:opacity-90 focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
          title="All applications"
          @click="goHome"
        >
          <img src="/kova-icon.png" alt="" class="brand-logo h-8 w-8 rounded-xl" />
          <span class="brand-text hidden text-[15px] font-bold tracking-tight sm:inline">Kova</span>
        </button>

        <span class="select-none text-lg font-light text-muted" aria-hidden="true">/</span>

        <!-- Where you are, and the way to any other app -->
        <div class="relative min-w-0" @click.stop>
          <button
            type="button"
            class="flex min-w-0 items-center gap-2 rounded-xl px-2 py-1.5 transition hover:bg-surface-2 focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
            :aria-expanded="open"
            aria-controls="app-switcher"
            :aria-label="service ? `${service}: switch application` : 'All applications: switch application'"
            @click="toggle"
          >
            <span
              v-if="service"
              class="grid h-6 w-6 shrink-0 place-items-center rounded-lg text-[10px] font-bold text-white shadow-sm"
              :class="appAvatarClass(service)"
            >{{ appInitials(service) }}</span>
            <Icon v-else name="grid" class="h-4 w-4 shrink-0 text-ink-2" />
            <span class="truncate text-sm font-semibold">{{ service || 'All applications' }}</span>
            <span v-if="service && stack" class="tag hidden shrink-0 md:inline-flex">{{ stack }}</span>
            <Icon name="chevron-down" class="h-4 w-4 shrink-0 text-ink-2" />
          </button>

          <div
            v-if="open"
            id="app-switcher"
            class="glass-pop absolute left-0 top-full z-30 mt-2 w-72 max-w-[calc(100vw-2rem)] rounded-2xl border border-line p-1.5 shadow-pop"
          >
            <label v-if="services.length > 6" class="relative mb-1 block">
              <Icon name="search" class="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-ink-2" />
              <input
                ref="search"
                v-model="query"
                type="search"
                class="input h-8 w-full pl-8 text-xs"
                placeholder="Find an app…"
                aria-label="Find an application"
              />
            </label>
            <button type="button" class="side-item text-xs" :class="{ active: !service }" @click="goHome">
              <Icon name="grid" class="h-4 w-4 shrink-0" />All applications
            </button>
            <div class="my-1 border-t border-line"></div>
            <div class="max-h-72 space-y-0.5 overflow-y-auto">
              <button
                v-for="s in matches"
                :key="s.service"
                type="button"
                class="side-item"
                :class="{ active: s.service === service }"
                :aria-current="s.service === service ? 'page' : undefined"
                @click="pick(s.service)"
              >
                <span
                  class="grid h-6 w-6 shrink-0 place-items-center rounded-lg text-[10px] font-bold text-white shadow-sm"
                  :class="appAvatarClass(s.service)"
                >{{ appInitials(s.service) }}</span>
                <span class="flex-1 truncate text-left">{{ s.service }}</span>
                <span
                  v-if="exploitedAttacks(s) > 0"
                  class="inline-flex items-center gap-0.5 text-[11px] font-semibold tabular-nums text-critical"
                  :title="`${exploitedAttacks(s)} attacks got through`"
                >
                  <Icon name="bolt" class="h-3 w-3" />{{ compact(exploitedAttacks(s)) }}
                </span>
                <span
                  v-if="s.open > 0"
                  class="rounded-full px-1.5 py-0.5 text-[11px] font-semibold tabular-nums text-ink"
                  :class="s.worst ? ['sev-chip', 'sev-' + s.worst] : 'bg-surface-2'"
                  :title="`${s.open} open vulnerabilities`"
                >{{ s.open }}</span>
                <Icon v-else name="check-circle" class="h-3.5 w-3.5 shrink-0 text-good" />
              </button>
              <p v-if="!matches.length" class="px-2.5 py-2 text-xs text-ink-2">No application matches.</p>
            </div>
          </div>
        </div>

        <div v-if="authUser" class="ml-auto flex shrink-0 items-center gap-2">
          <span class="hidden text-xs text-ink-2 sm:inline">{{ authUser }}</span>
          <button
            type="button"
            class="btn-sm"
            :title="`Sign out (${authUser})`"
            @click="emit('logout')"
          >
            <Icon name="log-out" class="h-3.5 w-3.5" />
            <span class="hidden sm:inline">Sign out</span>
          </button>
        </div>
      </div>

      <slot />
    </div>
  </header>
</template>
