<script setup lang="ts">
import { ref } from 'vue'
import type { ProxyHost } from '@/types'

const props = defineProps<{ host: ProxyHost; busy: boolean; error: string }>()
const emit = defineEmits<{ close: []; confirm: [disabled503: boolean] }>()
const disabled503 = ref(props.host.disabled_503 && !props.host.tls_passthrough)
</script>

<template>
  <Teleport to="body">
    <div
      class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
      @click.self="!busy && emit('close')"
    >
      <form
        role="dialog"
        aria-modal="true"
        aria-labelledby="disable-host-title"
        class="w-full max-w-md space-y-4 rounded-2xl bg-white p-6 shadow-2xl"
        @submit.prevent="emit('confirm', disabled503)"
      >
        <h3 id="disable-host-title" class="text-base font-semibold text-slate-800">
          Disable Proxy Host
        </h3>
        <p class="text-sm text-slate-600">
          Choose how {{ host.domain_names.join(', ') }} responds while disabled.
        </p>
        <label class="block text-sm text-slate-700">
          <input v-model="disabled503" type="radio" :value="false" :disabled="busy" class="mr-2" />
          Remove from routing
        </label>
        <p class="text-xs text-slate-500">Uses the server's unmatched-domain behavior.</p>
        <label class="block text-sm text-slate-700">
          <input
            v-model="disabled503"
            type="radio"
            :value="true"
            :disabled="busy || host.tls_passthrough"
            class="mr-2"
          />
          Return HTTP 503 Service Unavailable
        </label>
        <p class="text-xs text-slate-500">
          {{
            host.tls_passthrough
              ? 'TLS passthrough cannot serve an HTTP page.'
              : host.error_pages?.['503']?.trim()
                ? 'Uses this host’s custom 503 page.'
                : 'Uses the system default 503 page.'
          }}
          Configure a custom page in Edit → Advanced → Errors.
        </p>
        <p v-if="error" role="alert" class="rounded-lg bg-red-50 p-3 text-sm text-red-700">
          {{ error }}
        </p>
        <div class="flex justify-end gap-3">
          <button
            type="button"
            :disabled="busy"
            class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-slate-700"
            @click="emit('close')"
          >
            Cancel
          </button>
          <button
            type="submit"
            :disabled="busy"
            class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
          >
            {{ busy ? 'Disabling…' : 'Disable Host' }}
          </button>
        </div>
      </form>
    </div>
  </Teleport>
</template>
