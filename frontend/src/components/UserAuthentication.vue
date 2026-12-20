<script setup lang="ts">
import { ref, watch } from 'vue'
import { identities, linkIdentity, unlinkIdentity, resetMfa } from '@/api/account'
import { errorMessage } from '@/utils/errors'
import { useAuthStore } from '@/stores/auth'
import type { User, UserIdentity } from '@/types'

const props = defineProps<{ user: User }>()
const emit = defineEmits<{ changed: [] }>()
const auth = useAuthStore()
const linked = ref<UserIdentity[]>([])
const issuer = ref('')
const subject = ref('')
const error = ref('')
const message = ref('')
const busy = ref(false)
const resetConfirmation = ref(false)
const removing = ref<number | null>(null)
async function load() {
  try { linked.value = await identities(props.user.id) }
  catch (e) { error.value = errorMessage(e, 'Failed to load identities') }
}
watch(() => props.user.id, load, { immediate: true })
async function act(action: 'link' | 'reset' | 'unlink') {
  busy.value = true; error.value = ''; message.value = ''
  try {
    if (action === 'link') { await linkIdentity(props.user.id, issuer.value, subject.value); subject.value = '' }
    else if (action === 'reset') { await resetMfa(props.user.id); resetConfirmation.value = false }
    else if (removing.value !== null) { await unlinkIdentity(props.user.id, removing.value); removing.value = null }
    message.value = 'Authentication settings updated.'; await load(); emit('changed')
  } catch (e) { error.value = errorMessage(e, 'Authentication change failed') }
  finally { busy.value = false }
}
</script>

<template>
  <section class="mt-5 space-y-3 border-t pt-4" aria-label="User authentication">
    <h3 class="font-semibold">Authentication</h3>
    <p>{{ user.auth_source === 'oidc' ? 'OIDC account' : 'Local account' }} · {{ user.totp_enabled_at ? 'MFA enabled' : 'Local MFA not enabled' }}</p>
    <p v-if="error" role="alert" class="text-red-700">{{ error }}</p>
    <p v-if="message" role="status">{{ message }}</p>
    <template v-if="user.auth_source === 'local' && user.id !== auth.user?.id">
      <button type="button" class="text-red-700" @click="resetConfirmation = true">Reset MFA</button>
      <div v-if="resetConfirmation" role="alert" class="rounded bg-amber-50 p-3">
        <p>Reset MFA for {{ user.email }}? This removes the authenticator and recovery codes and revokes existing sessions.</p>
        <button type="button" :disabled="busy" class="mr-4 text-red-700" @click="act('reset')">Confirm MFA reset</button>
        <button type="button" @click="resetConfirmation = false">Cancel</button>
      </div>
    </template>
    <ul class="space-y-2">
      <li v-for="identity in linked" :key="identity.id" class="break-all rounded bg-slate-50 p-2 text-sm">
        {{ identity.issuer }} · {{ identity.subject }}
        <button type="button" class="ml-3 underline" @click="removing = identity.id">Unlink</button>
      </li>
    </ul>
    <div v-if="removing !== null" role="alert">
      <p>Remove this SSO identity? Existing SSO sessions will be revoked.</p>
      <button type="button" :disabled="busy" class="mr-4 text-red-700" @click="act('unlink')">Confirm unlink</button>
      <button type="button" @click="removing = null">Cancel</button>
    </div>
    <details>
      <summary class="cursor-pointer">Link SSO identity</summary>
      <p class="my-2 text-sm">Usually not needed: SSO links this account automatically when the provider verifies the same email. Use this only for providers that cannot. Copy the issuer and subject from the refused sign-in's audit entry. SSO sign-in sets this user's role from the mappings.</p>
      <label class="block">Identity issuer<input v-model="issuer" type="url" class="mt-1 block w-full rounded border p-2" /></label>
      <label class="mt-3 block">Identity subject<input v-model="subject" class="mt-1 block w-full rounded border p-2" /></label>
      <button type="button" :disabled="busy || !issuer || !subject" class="mt-3 rounded border px-3 py-2" @click="act('link')">Confirm identity link</button>
    </details>
  </section>
</template>
