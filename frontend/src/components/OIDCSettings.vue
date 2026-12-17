<script setup lang="ts">
import { onMounted } from 'vue'
import { useOidcSettings } from '@/composables/useOidcSettings'

const { config, secret, busy, error, message, load, save, test } = useOidcSettings()
onMounted(load)
async function copyRedirect() {
  if (!config.value) return
  try { await navigator.clipboard.writeText(config.value.redirect_uri) }
  catch { error.value = 'Copy failed. Select the redirect URI to copy it.' }
}
</script>

<template>
  <section class="mt-6 space-y-4 rounded-xl border bg-white p-6" aria-label="Single sign-on">
    <h3 class="text-lg font-semibold">Single sign-on</h3>
    <p v-if="error && !config" role="alert" class="text-red-700">{{ error }}</p>
    <form v-if="config" class="space-y-4" @submit.prevent="save">
      <p class="text-sm text-slate-600">Require MFA at your identity provider. Local password sign-in remains available for recovery.</p>
      <label class="block"><input v-model="config.enabled" type="checkbox" /> Enable OIDC</label>
      <div class="grid gap-4 md:grid-cols-2">
        <label>Display name<input v-model="config.display_name" required maxlength="100" class="mt-1 block w-full rounded border p-2" /></label>
        <label>Issuer URL<input v-model="config.issuer_url" type="url" :required="config.enabled" class="mt-1 block w-full rounded border p-2" /></label>
        <label>Client ID<input v-model="config.client_id" :required="config.enabled" class="mt-1 block w-full rounded border p-2" /></label>
        <label>Client secret<input v-model="secret" type="password" autocomplete="new-password" :placeholder="config.client_secret_set ? 'Leave blank to keep the saved secret' : 'Client secret'" class="mt-1 block w-full rounded border p-2" /></label>
        <label>Scopes<input v-model="config.scopes" required class="mt-1 block w-full rounded border p-2" /></label>
        <label>Role claim<input v-model="config.role_claim" required class="mt-1 block w-full rounded border p-2" /></label>
        <label>Email claim<input v-model="config.email_claim" required class="mt-1 block w-full rounded border p-2" /></label>
        <label>Allowed email domains<input v-model="config.allowed_email_domains" placeholder="example.com,example.org (blank allows any)" class="mt-1 block w-full rounded border p-2" /></label>
      </div>
      <label class="block">Redirect URI<input :value="config.redirect_uri" readonly class="mt-1 block w-full rounded border bg-slate-50 p-2" /></label>
      <p v-if="!config.redirect_uri" class="text-amber-800">Set POSTERNPROXY_CONTROLLER_URL and restart the controller before enabling OIDC.</p>
      <button type="button" class="underline" @click="copyRedirect">Copy redirect URI</button>
      <label class="block"><input v-model="config.auto_provision" type="checkbox" /> Create accounts for mapped identities automatically</label>
      <fieldset class="space-y-3">
        <legend class="font-medium">Role mappings</legend>
        <p class="text-sm">No matching mapping means no access. An admin mapping takes precedence over viewer mappings.</p>
        <div v-for="(mapping, index) in config.mappings" :key="index" class="flex flex-wrap gap-3">
          <input v-model="mapping.claim_value" :aria-label="`Claim value ${index + 1}`" required class="grow rounded border p-2" />
          <select v-model="mapping.role" :aria-label="`Mapped role ${index + 1}`" class="rounded border p-2"><option value="viewer">Viewer</option><option value="admin">Admin</option></select>
          <button type="button" :aria-label="`Remove mapping ${index + 1}`" @click="config.mappings.splice(index, 1)">Remove</button>
        </div>
        <button type="button" class="underline" @click="config.mappings.push({ claim_value: '', role: 'viewer' })">Add role mapping</button>
      </fieldset>
      <div class="flex gap-4">
        <button :disabled="busy" class="rounded bg-slate-800 px-4 py-2 text-white">Save SSO configuration</button>
        <button type="button" :disabled="busy" class="rounded border px-4 py-2" @click="test">Test saved connection</button>
      </div>
      <p v-if="error" role="alert" class="text-red-700">{{ error }}</p>
      <p v-if="message" role="status" class="text-green-700">{{ message }}</p>
    </form>
  </section>
</template>
