<script setup lang="ts">
import { reactive, ref, watch } from 'vue'
import type { Server } from '@/types'
import { getAccessLogSettings, setAccessLogSettings } from '@/api/accessLogs'
import { errorMessage } from '@/utils/errors'

// Per-server access-log retention and masking. The same dialog serves the
// controller's own server and every edge.
const props = defineProps<{ server: Server | null }>()
const emit = defineEmits<{ close: [] }>()

const form = reactive({ max_size_mb: 100, max_age_days: 7, mask_client_ip: false })
const loading = ref(false)
const saving = ref(false)
const error = ref('')

watch(
  () => props.server,
  async (server) => {
    error.value = ''
    if (!server) return
    loading.value = true
    try {
      const current = await getAccessLogSettings(server.id)
      Object.assign(form, {
        max_size_mb: current.max_size_mb,
        max_age_days: current.max_age_days,
        mask_client_ip: current.mask_client_ip,
      })
    } catch (e: unknown) {
      error.value = errorMessage(e, 'Failed to load access-log settings.')
    } finally {
      loading.value = false
    }
  },
  { immediate: true }
)

async function save() {
  if (!props.server) return
  saving.value = true
  error.value = ''
  try {
    await setAccessLogSettings(props.server.id, {
      max_size_mb: Number(form.max_size_mb),
      max_age_days: Number(form.max_age_days),
      mask_client_ip: form.mask_client_ip,
    })
    emit('close')
  } catch (e: unknown) {
    error.value = errorMessage(e, 'Failed to save access-log settings.')
  } finally {
    saving.value = false
  }
}

const inputClass =
  'w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500'
</script>

<template>
  <Teleport to="body">
    <div
      v-if="server"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
      @click.self="emit('close')"
    >
      <div
        class="w-full max-w-md rounded-2xl bg-white p-6 shadow-2xl"
        role="dialog"
        aria-modal="true"
        aria-labelledby="access-log-settings-title"
      >
        <h3 id="access-log-settings-title" class="text-base font-semibold text-slate-800">
          Access log settings
        </h3>
        <p class="mt-1 text-sm text-slate-500">{{ server.name }}</p>
        <div class="mt-4 space-y-4" :aria-busy="loading">
          <div>
            <label for="access-log-size" class="mb-1 block text-sm font-medium text-slate-700">
              Size limit (MB)
            </label>
            <input
              id="access-log-size"
              v-model.number="form.max_size_mb"
              type="number"
              aria-describedby="access-log-size-hint"
              :class="inputClass"
            />
            <p id="access-log-size-hint" class="mt-1 text-xs text-slate-400">10–10240 MB</p>
          </div>
          <div>
            <label for="access-log-age" class="mb-1 block text-sm font-medium text-slate-700">
              Age limit (days)
            </label>
            <input
              id="access-log-age"
              v-model.number="form.max_age_days"
              type="number"
              aria-describedby="access-log-age-hint"
              :class="inputClass"
            />
            <p id="access-log-age-hint" class="mt-1 text-xs text-slate-400">1–90 days</p>
          </div>
          <label class="flex items-start gap-3">
            <input
              v-model="form.mask_client_ip"
              type="checkbox"
              class="mt-0.5 h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
            />
            <span>
              <span class="block text-sm font-medium text-slate-800">Mask client addresses</span>
              <span class="mt-0.5 block text-xs text-slate-500">
                Access-log rows keep only the network part of each address. Security events keep
                full addresses.
              </span>
            </span>
          </label>
          <p class="text-xs text-slate-500">
            The oldest data is removed across all hosts on this server when either limit is reached.
          </p>
        </div>
        <div v-if="error" class="mt-4 rounded-lg bg-red-50 p-3 text-sm text-red-700" role="alert">
          {{ error }}
        </div>
        <div class="mt-5 flex justify-end gap-3">
          <button
            class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-slate-700 hover:bg-slate-50"
            :disabled="saving"
            @click="emit('close')"
          >
            Cancel
          </button>
          <button
            class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
            :disabled="saving || loading"
            @click="save"
          >
            {{ saving ? 'Saving…' : 'Save' }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
