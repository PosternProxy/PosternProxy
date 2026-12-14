<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { useRouter, useRoute } from 'vue-router'
import axios from 'axios'
import { useAuthStore } from '@/stores/auth'
import BrandLogo from '@/components/BrandLogo.vue'

import { oidcConfig } from '@/api/auth'
const route = useRoute()
const challenge = ref('')
const code = ref('')
const recovery = ref(false)
const sso = ref({ enabled: false, display_name: '' })
const auth = useAuthStore()
const router = useRouter()

const email = ref('')
const password = ref('')
const error = ref('')
const loading = ref(false)

async function handleSubmit() {
  error.value = ''
  loading.value = true
  try {
    if (challenge.value) await auth.verifyMfa(challenge.value, code.value, recovery.value)
    else {
      const pending = await auth.login(email.value, password.value)
      password.value = ''
      if (pending) { challenge.value = pending.mfa_token; return }
    }
    router.push('/dashboard')
  } catch (e: unknown) {
    // Prefer the server-supplied error message (e.g. "invalid email or
    // password") for axios errors; fall back to the JS Error message; fall
    // back to a generic string for anything exotic.
    if (axios.isAxiosError(e)) {
      error.value = e.response?.data?.error ?? e.message ?? 'Login failed'
    } else if (e instanceof Error) {
      error.value = e.message
    } else {
      error.value = 'Login failed'
    }
  } finally {
    loading.value = false
  }
}
onMounted(async () => {
  if (route.query.sso_error) {
    const messages: Record<string,string> = { denied: 'SSO access was denied. Contact your administrator.', provider_unavailable: 'The sign-in provider is unavailable. Use your local account.', invalid_response: 'SSO sign-in could not be verified. Please try again.' }
    error.value = messages[String(route.query.sso_error)] ?? 'SSO sign-in failed.'
  }
  if (route.query.sso === 'complete' && await auth.tryRestore()) await router.replace('/dashboard')
  try { sso.value = await oidcConfig() } catch { /* Local sign-in remains available. */ }
})
</script>

<template>
  <div class="flex min-h-screen items-center justify-center bg-slate-900">
    <div class="w-full max-w-md rounded-xl bg-white p-8 shadow-2xl">
      <div class="mb-8 text-center">
        <BrandLogo class="mx-auto h-40 w-40" />
        <h1 class="sr-only">PosternProxy</h1>
        <p class="mt-1 text-sm text-slate-500">Sign in to your account</p>
      </div>

      <form @submit.prevent="handleSubmit" class="space-y-5">
        <div v-if="error" class="rounded-lg bg-red-50 p-3 text-sm text-red-600">
          {{ error }}
        </div>

        <div v-if="!challenge">
          <label for="email" class="block text-sm font-medium text-slate-700">Email</label>
          <input
            id="email"
            v-model="email"
            type="email"
            required
            autocomplete="email"
            class="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
            placeholder="admin@posternproxy.local"
          />
        </div>

        <div v-if="!challenge">
          <label for="password" class="block text-sm font-medium text-slate-700">Password</label>
          <input
            id="password"
            v-model="password"
            type="password"
            required
            autocomplete="current-password"
            class="mt-1 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm shadow-sm focus:border-slate-500 focus:outline-none focus:ring-1 focus:ring-slate-500"
          />
        </div>

        <div v-if="challenge" class="space-y-3">
          <label for="mfa-code" class="block text-sm font-medium">{{ recovery ? 'Recovery code' : 'Authenticator code' }}</label>
          <input id="mfa-code" v-model="code" required autocomplete="one-time-code" :inputmode="recovery ? 'text' : 'numeric'" class="w-full rounded border p-2" />
          <button type="button" class="text-sm underline" @click="recovery = !recovery; code = ''">{{ recovery ? 'Use an authenticator code' : 'Use a recovery code' }}</button>
          <button type="button" class="ml-3 text-sm underline" @click="challenge = ''; code = ''; error = ''">Start again</button>
        </div>
        <button
          type="submit"
          :disabled="loading"
          class="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 focus:outline-none focus:ring-2 focus:ring-slate-500 focus:ring-offset-2 disabled:opacity-50"
        >
          {{ loading ? 'Signing in...' : 'Sign in' }}
        </button>
      </form>
      <a v-if="sso.enabled && !challenge" href="/api/auth/oidc/login" class="mt-5 block rounded border p-2 text-center text-sm">Sign in with {{ sso.display_name }}</a>
    </div>
  </div>
</template>
