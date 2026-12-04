<script setup>
import { nextTick, onMounted, ref } from 'vue'
import { login } from '../api'
import Icon from './Icon.vue'
import ThemeSwitch from './ThemeSwitch.vue'

defineProps({
  theme: { type: String, default: 'dark' },
})
const emit = defineEmits(['logged-in', 'theme'])

const username = ref('admin')
const password = ref('')
const passwordEl = ref(null)
const busy = ref(false)
const error = ref('')

onMounted(async () => {
  await nextTick()
  passwordEl.value?.focus()
})

async function submit() {
  if (!username.value.trim() || !password.value) {
    error.value = 'Enter both username and password.'
    return
  }
  busy.value = true
  error.value = ''
  try {
    const res = await login(username.value.trim(), password.value)
    password.value = ''
    emit('logged-in', res)
  } catch (e) {
    error.value = e.message || 'Sign in failed.'
    password.value = ''
    await nextTick()
    passwordEl.value?.focus()
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="flex min-h-screen flex-col justify-between px-4 py-8 text-ink">
    <div class="mx-auto my-auto w-full max-w-sm">
      <div class="card space-y-6 p-6 sm:p-7">
        <div class="flex flex-col items-center text-center">
          <img src="/kova-icon.png" alt="Kova" class="brand-logo h-12 w-12 rounded-2xl shadow-sm" />
          <h1 class="mt-3 text-xl font-bold tracking-tight">Sign in to Kova</h1>
          <p class="mt-1 text-xs text-ink-2">
            Runtime IAST + RASP collector &amp; dashboard
          </p>
        </div>

        <form class="space-y-4" @submit.prevent="submit">
          <label class="block space-y-1.5">
            <span class="block text-xs font-medium text-ink-2">Username</span>
            <input
              v-model="username"
              type="text"
              autocomplete="username"
              required
              class="input w-full"
              :disabled="busy"
            />
          </label>

          <label class="block space-y-1.5">
            <span class="block text-xs font-medium text-ink-2">Password</span>
            <input
              ref="passwordEl"
              v-model="password"
              type="password"
              autocomplete="current-password"
              required
              class="input w-full"
              :disabled="busy"
            />
          </label>

          <p
            v-if="error"
            class="flex items-start gap-2 rounded-xl border border-critical/30 bg-surface-2 px-3 py-2 text-xs text-critical"
            role="alert"
          >
            <Icon name="triangle-alert" class="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{{ error }}</span>
          </p>

          <button type="submit" class="btn-primary w-full justify-center" :disabled="busy">
            <Icon name="lock" class="h-4 w-4" />
            {{ busy ? 'Signing in…' : 'Sign in' }}
          </button>
        </form>
      </div>
    </div>

    <footer class="mx-auto flex w-full max-w-sm items-center justify-between pt-6 text-xs text-ink-2">
      <span>Kova · Find the flaws. Stop the attacks.</span>
      <ThemeSwitch :theme="theme" @change="(t) => emit('theme', t)" />
    </footer>
  </div>
</template>
