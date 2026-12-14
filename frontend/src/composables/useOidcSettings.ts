import { ref } from 'vue'
import { getOidc, saveOidc, saveMappings, testOidc } from '@/api/account'
import { errorMessage } from '@/utils/errors'
import type { OIDCConfig } from '@/types'

export function useOidcSettings() {
  const config = ref<OIDCConfig | null>(null)
  const secret = ref('')
  const busy = ref(false)
  const error = ref('')
  const message = ref('')
  async function load() {
    try { config.value = await getOidc() }
    catch (e) { error.value = errorMessage(e, 'Failed to load SSO configuration') }
  }
  async function save() {
    if (!config.value) return
    busy.value = true; error.value = ''; message.value = ''
    try {
      const mappings = config.value.mappings
      await saveMappings(mappings)
      config.value = await saveOidc({ ...config.value, client_secret: secret.value })
      secret.value = ''; message.value = 'SSO configuration saved.'
    } catch (e) { error.value = errorMessage(e, 'Failed to save SSO configuration') }
    finally { busy.value = false }
  }
  async function test() {
    busy.value = true; error.value = ''; message.value = ''
    try { await testOidc(); message.value = 'Provider discovery succeeded.' }
    catch (e) { error.value = errorMessage(e, 'Provider discovery failed') }
    finally { busy.value = false }
  }
  return { config, secret, busy, error, message, load, save, test }
}
