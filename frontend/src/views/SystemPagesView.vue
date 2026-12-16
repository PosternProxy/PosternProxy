<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { getSettings, updateSettings } from '@/api/settings'
import { errorMessage } from '@/utils/errors'

const pages = reactive<Record<string, string>>({ error_page_502: '', error_page_503: '' })
const loading = ref(true)
const saving = ref(false)
const loaded = ref(false)
const error = ref('')
const message = ref('')
const codes = ['502', '503']

onMounted(async () => {
  try {
    const settings = await getSettings()
    loaded.value = true
    for (const code of codes) pages[`error_page_${code}`] = settings[`error_page_${code}`] ?? ''
  } catch (e: unknown) {
    error.value = errorMessage(e, 'Failed to load system pages')
  } finally {
    loading.value = false
  }
})

async function save() {
  saving.value = true
  error.value = ''
  message.value = ''
  try {
    await updateSettings({ ...pages })
    message.value =
      'System pages saved. Configuration updates sent to all servers; offline agents receive them when they reconnect. Check Servers for application status.'
  } catch (e: unknown) {
    error.value = errorMessage(e, 'Failed to save system pages')
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <div>
    <h2 class="text-xl font-semibold text-slate-800">System Pages</h2>
    <p class="mb-6 mt-1 text-sm text-slate-500">
      Default error pages for all proxy hosts and parked domains returning these statuses, across
      every server. Host custom pages take priority. Leave blank to keep the built-in pages.
    </p>
    <p v-if="error" role="alert" class="mb-4 rounded-lg bg-red-50 p-4 text-sm text-red-700">
      {{ error }}
    </p>
    <p v-if="message" role="status" class="mb-4 rounded-lg bg-green-50 p-4 text-sm text-green-700">
      {{ message }}
    </p>
    <p v-if="loading" class="text-sm text-slate-500">Loading system pages…</p>
    <form v-else-if="loaded" class="space-y-5" @submit.prevent="save">
      <fieldset :disabled="saving" class="space-y-5">
        <div
          v-for="code in codes"
          :key="code"
          class="rounded-xl border border-slate-200 bg-white p-5"
        >
          <div class="mb-3 flex items-center justify-between">
            <label :for="`system-page-${code}`" class="text-sm font-semibold text-slate-800">
              {{ code }} {{ code === '502' ? 'Bad Gateway' : 'Service Unavailable' }}
            </label>
            <button
              type="button"
              class="text-xs text-indigo-600 hover:underline"
              @click="pages[`error_page_${code}`] = ''"
            >
              Use built-in page
            </button>
          </div>
          <textarea
            :id="`system-page-${code}`"
            v-model="pages[`error_page_${code}`]"
            rows="12"
            spellcheck="false"
            placeholder="Leave blank to use the built-in page, or enter a full HTML document"
            class="w-full rounded-lg border border-slate-300 p-3 font-mono text-xs focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
          />
          <p class="mt-2 text-xs text-slate-500">
            HTML, up to 128 KiB. Pages are public; keep credentials and private information out of
            them.
          </p>
        </div>
        <button
          type="submit"
          class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
        >
          {{ saving ? 'Saving…' : 'Save System Pages' }}
        </button>
      </fieldset>
    </form>
  </div>
</template>
