<script setup lang="ts">
import { ref, onMounted } from 'vue'
import QRCode from 'qrcode'
import { useAuthStore } from '@/stores/auth'
import { mfaStatus, enrollMfa, changeMfa } from '@/api/account'
import { errorMessage } from '@/utils/errors'
import type { MFAStatus } from '@/types'

const auth = useAuthStore()
const status = ref<MFAStatus | null>(null)
const password = ref('')
const code = ref('')
const secret = ref('')
const qr = ref('')
const codes = ref<string[]>([])
const error = ref('')
const busy = ref(false)

async function load() {
  await auth.fetchUser()
  if (auth.user?.auth_source === 'local') status.value = await mfaStatus()
}
onMounted(() => load().catch(e => { error.value = errorMessage(e, 'Failed to load MFA status') }))

async function act(action: 'enroll' | 'confirm' | 'recovery-codes' | 'disable') {
  error.value = ''; busy.value = true; codes.value = []
  try {
    if (action === 'enroll') {
      const pending = await enrollMfa(password.value)
      secret.value = pending.secret
      qr.value = await QRCode.toDataURL(pending.otpauth_uri)
    } else {
      const result = await changeMfa(action, password.value, code.value)
      codes.value = result.recovery_codes ?? []
      secret.value = ''; qr.value = ''
      if (action === 'disable') { auth.clearSession(); window.location.assign('/login'); return }
      await load()
    }
    password.value = ''; code.value = ''
  } catch (e) { error.value = errorMessage(e, 'MFA operation failed') }
  finally { busy.value = false }
}

async function copyCodes() {
  try { await navigator.clipboard.writeText(codes.value.join('\n')) }
  catch { error.value = 'Copy failed. Select and save the recovery codes below.' }
}
function downloadCodes() {
  const url = URL.createObjectURL(new Blob([codes.value.join('\n')], { type: 'text/plain' }))
  const link = document.createElement('a'); link.href = url; link.download = 'posternproxy-recovery-codes.txt'; link.click()
  URL.revokeObjectURL(url)
}
</script>

<template>
  <section class="max-w-xl space-y-4 rounded-xl border bg-white p-6" aria-label="Account security">
    <h2 class="text-xl font-semibold">Account security</h2>
    <p v-if="error" role="alert" class="text-red-700">{{ error }}</p>
    <p v-if="auth.user?.auth_source === 'oidc'">Your identity provider manages multi-factor authentication.</p>
    <template v-else-if="status">
      <p>{{ status.enrolled ? 'Authenticator enabled' : 'Authenticator not enabled' }}</p>
      <p v-if="status.enrolled">{{ status.recovery_codes_remaining }} recovery codes remaining</p>
      <form class="space-y-4" @submit.prevent="act(secret ? 'confirm' : status.enrolled ? 'recovery-codes' : 'enroll')">
        <label v-if="!secret" class="block">Current password
          <input v-model="password" type="password" required autocomplete="current-password" class="mt-1 block w-full rounded border p-2" />
        </label>
        <div v-if="secret" class="space-y-2">
          <p>Scan this QR code with your authenticator app, or enter the secret manually.</p>
          <img :src="qr" alt="Authenticator enrollment QR code" class="h-52 w-52" />
          <code class="break-all" data-testid="totp-secret">{{ secret }}</code>
        </div>
        <label v-if="secret || status.enrolled" class="block">Authenticator code
          <input v-model="code" inputmode="numeric" autocomplete="one-time-code" required class="mt-1 block w-full rounded border p-2" />
        </label>
        <p v-if="status.enrolled" class="text-sm text-slate-600">Use a fresh code for each operation. Regenerating codes invalidates the previous set. Disabling MFA signs you out.</p>
        <button :disabled="busy" class="rounded bg-slate-800 px-4 py-2 text-white">{{ secret ? 'Confirm enrollment' : status.enrolled ? 'Regenerate recovery codes' : 'Enroll authenticator' }}</button>
        <button v-if="status.enrolled" type="button" :disabled="busy || !password || !code" class="ml-3 text-red-700" @click="act('disable')">Disable MFA</button>
      </form>
      <div v-if="codes.length" class="space-y-3 rounded bg-amber-50 p-4">
        <p>Save these recovery codes now. Each works once; they cannot be displayed again.</p>
        <pre data-testid="recovery-codes">{{ codes.join('\n') }}</pre>
        <button class="mr-4 underline" @click="copyCodes">Copy codes</button>
        <button class="mr-4 underline" @click="downloadCodes">Download codes</button>
        <button class="underline" @click="codes = []">I saved my codes</button>
      </div>
    </template>
  </section>
</template>
