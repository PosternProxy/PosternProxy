<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import type { Server, TLSCertGrouping, TLSValidationMode } from '@/types'
import { setServerTLSValidation } from '@/api/servers'
import { errorMessage } from '@/utils/errors'

const props = defineProps<{
  server: Server | null
  servers: Server[]
}>()

const emit = defineEmits<{
  (e: 'close'): void
  (e: 'saved', updated: Server): void
}>()

const mode = ref<TLSValidationMode>('self')
const validatorId = ref<number | null>(null)
const grouping = ref<TLSCertGrouping>('per_domain')
const saving = ref(false)
const saveError = ref('')

// Candidates for remote validation: other managed servers not themselves in
// remote validation mode (validator chains are not supported).
const validatorCandidates = computed(() =>
  props.servers.filter(
    (s) => props.server && s.id !== props.server.id && s.tls_validation_mode !== 'remote',
  ),
)

const hasDependents = computed(
  () =>
    !!props.server &&
    props.servers.some((s) => s.validator_server_id === props.server?.id),
)

watch(
  () => props.server,
  (srv) => {
    saveError.value = ''
    if (!srv) return
    mode.value = srv.tls_validation_mode || 'self'
    validatorId.value = srv.validator_server_id ?? null
    grouping.value = srv.tls_cert_grouping || 'per_domain'
  },
  { immediate: true },
)

async function save() {
  if (!props.server) return
  if (mode.value === 'remote' && !validatorId.value) {
    saveError.value = 'Select a validator server for remote TLS validation.'
    return
  }
  saving.value = true
  saveError.value = ''
  try {
    const updated = await setServerTLSValidation(props.server.id, {
      tls_validation_mode: mode.value,
      validator_server_id: mode.value === 'remote' ? validatorId.value : null,
      tls_cert_grouping: mode.value === 'remote' ? grouping.value : 'per_domain',
    })
    emit('saved', updated)
  } catch (e: unknown) {
    saveError.value = errorMessage(e, 'Failed to update TLS validation settings')
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <Teleport to="body">
    <div
      v-if="server"
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
      @click.self="emit('close')"
    >
      <div class="flex w-full max-w-lg flex-col rounded-2xl bg-white shadow-2xl">
        <div class="flex items-center justify-between border-b border-slate-200 px-6 py-4">
          <div>
            <h3 class="text-base font-semibold text-slate-800">TLS Validation — {{ server.name }}</h3>
            <p class="mt-0.5 text-xs text-slate-500">
              Choose how ACME HTTP-01 challenges are validated for domains hosted on this server.
            </p>
          </div>
          <button class="rounded-lg p-1 text-slate-400 hover:bg-slate-100" @click="emit('close')">
            <svg class="h-5 w-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path
                stroke-linecap="round"
                stroke-linejoin="round"
                stroke-width="2"
                d="M6 18L18 6M6 6l12 12"
              />
            </svg>
          </button>
        </div>

        <div class="space-y-4 px-6 py-5">
          <div v-if="saveError" class="rounded-lg bg-red-50 p-3 text-sm text-red-700">
            {{ saveError }}
          </div>

          <div class="space-y-2">
            <label class="block text-sm font-medium text-slate-700">Validation Mode</label>
            <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <button
                type="button"
                class="rounded-xl border p-3 text-left transition-colors"
                :class="
                  mode === 'self'
                    ? 'border-indigo-600 bg-indigo-50/60 text-indigo-900'
                    : 'border-slate-200 text-slate-700 hover:border-slate-300'
                "
                @click="mode = 'self'"
              >
                <div class="text-sm font-medium">Self (HTTP-01)</div>
                <div class="mt-0.5 text-xs text-slate-500">
                  This server validates its own domains directly via local Caddy ACME.
                </div>
              </button>

              <button
                type="button"
                class="rounded-xl border p-3 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-50"
                :class="
                  mode === 'remote'
                    ? 'border-indigo-600 bg-indigo-50/60 text-indigo-900'
                    : 'border-slate-200 text-slate-700 hover:border-slate-300'
                "
                :disabled="hasDependents"
                @click="mode = 'remote'"
              >
                <div class="text-sm font-medium">Remote Validator (HTTP-01)</div>
                <div class="mt-0.5 text-xs text-slate-500">
                  Another server answers HTTP-01 on port 80; private keys stay on this server.
                </div>
              </button>
            </div>
            <p v-if="hasDependents" class="text-xs text-amber-700">
              Other servers currently use this server as their validator; reassign them before
              switching this server to remote mode.
            </p>
          </div>

          <div v-if="mode === 'remote'" class="space-y-3">
            <div>
              <label
                for="tls-validator-select"
                class="mb-1 block text-sm font-medium text-slate-700"
              >
                Validator Server
              </label>
              <select
                id="tls-validator-select"
                v-model="validatorId"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
              >
                <option :value="null" disabled>Select a validator node…</option>
                <option v-for="cand in validatorCandidates" :key="cand.id" :value="cand.id">
                  {{ cand.name }} ({{ cand.hostname }}){{ cand.online ? '' : ' — offline' }}
                </option>
              </select>
              <p v-if="validatorCandidates.length === 0" class="mt-1 text-xs text-amber-700">
                No eligible validator servers available. Add another server in Self validation mode
                first.
              </p>
            </div>

            <div>
              <label class="mb-1.5 block text-sm font-medium text-slate-700">
                Certificate Grouping
              </label>
              <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <button
                  type="button"
                  class="rounded-xl border p-2.5 text-left transition-colors"
                  :class="
                    grouping === 'per_domain'
                      ? 'border-indigo-600 bg-indigo-50/60 text-indigo-900'
                      : 'border-slate-200 text-slate-700 hover:border-slate-300'
                  "
                  @click="grouping = 'per_domain'"
                >
                  <div class="text-xs font-semibold">Per Domain (recommended)</div>
                  <div class="mt-0.5 text-[11px] text-slate-500">
                    One certificate per domain. One broken DNS record never blocks sibling domains.
                  </div>
                </button>
                <button
                  type="button"
                  class="rounded-xl border p-2.5 text-left transition-colors"
                  :class="
                    grouping === 'per_host'
                      ? 'border-indigo-600 bg-indigo-50/60 text-indigo-900'
                      : 'border-slate-200 text-slate-700 hover:border-slate-300'
                  "
                  @click="grouping = 'per_host'"
                >
                  <div class="text-xs font-semibold">Per Host (shared SAN)</div>
                  <div class="mt-0.5 text-[11px] text-slate-500">
                    One shared SAN certificate per host. Uses fewer ACME orders; any unreachable SAN
                    blocks renewal for all domains on that host.
                  </div>
                </button>
              </div>
            </div>

            <div class="rounded-lg border border-indigo-200 bg-indigo-50/70 p-3 text-xs text-indigo-900">
              <strong class="font-semibold">Public DNS requirement:</strong> The selected validator
              must be the public DNS target for these hostnames (for example via a wildcard external
              record such as <code class="font-mono">*.example.com</code> pointing at the validator
              edge node). Private keys are generated and kept only on this serving node. Sites already
              using HTTPS keep their current certificate until the new one is issued.
            </div>
          </div>
        </div>

        <div class="flex items-center justify-end gap-3 border-t border-slate-200 px-6 py-4">
          <button
            class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-slate-700 hover:bg-slate-50"
            :disabled="saving"
            @click="emit('close')"
          >
            Cancel
          </button>
          <button
            class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
            :disabled="saving || (mode === 'remote' && !validatorId)"
            @click="save"
          >
            {{ saving ? 'Saving…' : 'Save Validation Mode' }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>
