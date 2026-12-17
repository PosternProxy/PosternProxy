<script setup lang="ts">
import { ref, onMounted } from 'vue'
import OIDCSettings from '@/components/OIDCSettings.vue'
import { getSystemEnvironment, type EnvSetting } from '@/api/settings'
import { errorMessage } from '@/utils/errors'

const loading = ref(true)
const error = ref('')

const entries = ref<EnvSetting[]>([])
const dataDir = ref('')
const version = ref('')

// Friendly labels for the non-secret environment variables the controller
// reports. Anything not listed falls back to its raw name.
const labels: Record<string, string> = {
  POSTERNPROXY_LISTEN: 'Management UI listen address',
  POSTERNPROXY_DATA_DIR: 'Data directory',
  POSTERNPROXY_DB_PATH: 'Database path',
  POSTERNPROXY_CADDY_API: 'Caddy admin API URL',
  POSTERNPROXY_CERT_DIR: 'Certificate storage path',
  POSTERNPROXY_CERT_RUNTIME_DIR: 'Certificate runtime path',
  POSTERNPROXY_CADDY_BIN: 'Caddy binary (provisioning)',
  POSTERNPROXY_AGENT_BIN: 'Agent binary (provisioning)',
  POSTERNPROXY_CONTROLLER_URL: 'Controller URL (remote agents)',
  POSTERNPROXY_CONTROLLER_CA_FILE: 'Controller CA file (remote agents)',
  POSTERNPROXY_BEHIND_TLS_PROXY: 'Behind TLS proxy',
  POSTERNPROXY_TRUSTED_PROXIES: 'Trusted proxies (controller)',
  POSTERNPROXY_CADDY_TRUSTED_PROXIES: 'Trusted proxies (per server)',
  POSTERNPROXY_ALLOWED_ORIGINS: 'Allowed CORS origins',
  POSTERNPROXY_LOGIN_RATE_LIMIT: 'Login rate limit (per minute)',
  POSTERNPROXY_API_RATE_LIMIT: 'API rate limit (per minute)',
}

function labelFor(name: string): string {
  return labels[name] ?? name
}

async function fetchEnvironment() {
  loading.value = true
  error.value = ''
  try {
    const env = await getSystemEnvironment()
    entries.value = env.entries
    dataDir.value = env.data_dir
    version.value = env.version
  } catch (e: unknown) {
    error.value = errorMessage(e, 'Failed to load settings')
  } finally {
    loading.value = false
  }
}

onMounted(fetchEnvironment)
</script>

<template>
  <div>
    <h2 class="text-xl font-semibold text-slate-800 mb-1">Settings</h2>
    <p class="text-sm text-slate-500 mb-6">
      Effective configuration for this controller. Secrets are never shown.
    </p>

    <OIDCSettings />

    <!-- Loading skeleton -->
    <div
      v-if="loading"
      class="rounded-xl border border-slate-200 bg-white p-8 shadow-sm animate-pulse"
    >
      <div class="h-4 w-1/3 rounded bg-slate-200 mb-6"></div>
      <div class="space-y-3">
        <div class="h-8 rounded bg-slate-100"></div>
        <div class="h-8 rounded bg-slate-100"></div>
        <div class="h-8 rounded bg-slate-100"></div>
      </div>
    </div>

    <div v-else class="space-y-6">
      <!-- Error banner -->
      <div
        v-if="error"
        class="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700"
      >
        {{ error }}
      </div>

      <!-- Runtime summary -->
      <div class="grid gap-4 sm:grid-cols-2">
        <div class="rounded-xl border border-slate-200 bg-white px-6 py-4 shadow-sm">
          <div class="text-xs font-medium uppercase tracking-wide text-slate-400">Data directory</div>
          <div class="mt-1 font-mono text-sm text-slate-800 break-all">{{ dataDir || '—' }}</div>
        </div>
        <div class="rounded-xl border border-slate-200 bg-white px-6 py-4 shadow-sm">
          <div class="text-xs font-medium uppercase tracking-wide text-slate-400">Version</div>
          <div class="mt-1 font-mono text-sm text-slate-800">{{ version || '—' }}</div>
        </div>
      </div>

      <!-- Environment -->
      <div class="rounded-xl border border-slate-200 bg-white shadow-sm">
        <div class="border-b border-slate-100 px-6 py-4">
          <h3 class="font-semibold text-slate-800">Environment</h3>
          <p class="mt-0.5 text-sm text-slate-500">
            These values come from the service environment and are read-only here.
          </p>
        </div>
        <div class="divide-y divide-slate-100">
          <div
            v-for="entry in entries"
            :key="entry.name"
            class="grid gap-1 px-6 py-3 sm:grid-cols-[18rem_1fr] sm:items-baseline"
          >
            <div>
              <div class="text-sm font-medium text-slate-700">{{ labelFor(entry.name) }}</div>
              <code class="text-xs text-slate-400">{{ entry.name }}</code>
            </div>
            <div class="flex items-center gap-2">
              <span
                v-if="entry.value"
                class="font-mono text-sm text-slate-800 break-all"
              >{{ entry.value }}</span>
              <span v-else class="text-sm italic text-slate-400">Not set</span>
              <span
                v-if="!entry.overridden"
                class="rounded-full bg-slate-100 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide text-slate-500"
                title="Using the built-in default"
              >Default</span>
            </div>
          </div>
        </div>
      </div>

      <p class="text-sm text-slate-600">
        To change any value, edit the environment where the controller runs
        (systemd <code>EnvironmentFile</code>, Docker <code>-e</code>, or the
        service environment) and restart it — the running process does not read a
        config file directly. Moving certificate storage requires migrating the
        existing files first. See
        <a
          class="text-indigo-600 hover:underline"
          href="https://github.com/PosternProxy/PosternProxy/blob/master/docs/content/getting-started/installation.md#environment-variables"
          target="_blank"
          rel="noopener noreferrer"
        >the environment reference</a>
        for how and where to set these.
      </p>
    </div>
  </div>
</template>
