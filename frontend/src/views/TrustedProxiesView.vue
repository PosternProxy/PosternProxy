<script setup lang="ts">
import { ref, reactive, computed, onMounted } from 'vue'
import {
  listTrustedProxies,
  setTrustedProxies,
  getTrustedProxyProviders,
  refreshTrustedProxyProvider,
  refreshTrustedProxyCustomURL,
  type TrustedProxyConfig,
  type TrustedProxyProvider,
} from '@/api/servers'
import { errorMessage } from '@/utils/errors'

const loading = ref(true)
const loadError = ref('')
const servers = ref<TrustedProxyConfig[]>([])
const providers = ref<TrustedProxyProvider[]>([])

const editingId = ref<number | null>(null)
const form = reactive({ ranges: '', header: '', source: 'custom', sourceUrl: '', asOf: '' })
const saving = ref(false)
const saveError = ref('')
const refreshing = ref(false)
const refreshError = ref('')

const selectedProvider = computed(() =>
  providers.value.find((p) => p.id === form.source),
)

async function load() {
  loading.value = true
  loadError.value = ''
  try {
    const [cfg, provs] = await Promise.all([listTrustedProxies(), getTrustedProxyProviders()])
    servers.value = cfg
    providers.value = provs
  } catch (e: unknown) {
    loadError.value = errorMessage(e, 'Failed to load trusted proxies')
  } finally {
    loading.value = false
  }
}

onMounted(load)

function sourceLabel(src: string): string {
  if (src === 'custom') return 'Custom'
  if (src === 'custom-url') return 'Custom URL'
  return providers.value.find((p) => p.id === src)?.name ?? src
}

function startEdit(srv: TrustedProxyConfig) {
  editingId.value = srv.server_id
  saveError.value = ''
  refreshError.value = ''
  form.ranges = srv.ranges.join('\n')
  form.header = srv.client_ip_header
  form.source = srv.source || 'custom'
  form.sourceUrl = srv.source_url
  form.asOf = srv.as_of ?? ''
}

function cancelEdit() {
  editingId.value = null
}

function onSourceChange() {
  refreshError.value = ''
  if (form.source === 'custom') form.asOf = ''
}

function applySnapshot(p: TrustedProxyProvider) {
  form.ranges = p.snapshot_ranges.join('\n')
  form.header = p.default_header
  form.asOf = p.snapshot_as_of
  refreshError.value = ''
}

async function refresh(p: TrustedProxyProvider) {
  await runRefresh(() => refreshTrustedProxyProvider(p.id))
}

async function refreshCustomUrl() {
  await runRefresh(() => refreshTrustedProxyCustomURL(form.sourceUrl.trim()))
}

async function runRefresh(fetchPreview: () => Promise<{ ranges: string[]; client_ip_header: string; as_of: string }>) {
  refreshing.value = true
  refreshError.value = ''
  try {
    const preview = await fetchPreview()
    form.ranges = preview.ranges.join('\n')
    form.header = preview.client_ip_header
    form.asOf = preview.as_of
  } catch (e: unknown) {
    refreshError.value = errorMessage(e, 'Refresh failed')
  } finally {
    refreshing.value = false
  }
}

async function save(srv: TrustedProxyConfig) {
  saving.value = true
  saveError.value = ''
  const ranges = form.ranges
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0)
  try {
    const updated = await setTrustedProxies(srv.server_id, {
      ranges,
      client_ip_header: form.header.trim(),
      source: form.source || 'custom',
      source_url: form.sourceUrl.trim(),
      as_of: form.asOf,
    })
    const idx = servers.value.findIndex((s) => s.server_id === srv.server_id)
    if (idx >= 0) servers.value[idx] = updated
    editingId.value = null
  } catch (e: unknown) {
    saveError.value = errorMessage(e, 'Save failed')
  } finally {
    saving.value = false
  }
}

function formatAsOf(value: string | null): string {
  if (!value) return ''
  return value.slice(0, 16).replace('T', ' ')
}
</script>

<template>
  <div>
    <div class="mb-6">
      <h2 class="text-xl font-semibold text-slate-800">Trusted Proxies</h2>
      <p class="mt-0.5 text-sm text-slate-500">
        Which upstream proxies each server trusts to report the real client IP via
        a forwarded header. The client IP drives access-list matching, rate limits,
        forwarded headers, and logging. Leave a server empty when it faces the
        internet directly — trusting a forwarded header with no proxy in front lets
        clients spoof their IP.
      </p>
    </div>

    <div v-if="loadError" class="mb-4 rounded-lg bg-red-50 p-4 text-sm text-red-700">
      {{ loadError }}
    </div>

    <div v-if="loading" class="space-y-2">
      <div v-for="i in 2" :key="i" class="h-20 animate-pulse rounded-xl bg-slate-100" />
    </div>

    <div v-else class="space-y-3">
      <div
        v-for="srv in servers"
        :key="srv.server_id"
        class="rounded-xl border border-slate-200 bg-white p-4 shadow-sm"
      >
        <div class="flex items-start justify-between gap-4">
          <div>
            <div class="font-medium text-slate-800">
              {{ srv.server_name }}
              <span v-if="srv.is_local" class="ml-1.5 text-xs text-slate-400">(controller)</span>
            </div>
            <div class="mt-1 text-xs text-slate-500">
              <span v-if="srv.ranges.length === 0" class="italic text-slate-400">
                Edge-facing — no upstream proxy trusted
              </span>
              <span v-else>
                {{ sourceLabel(srv.source) }} ·
                {{ srv.ranges.length }} range{{ srv.ranges.length === 1 ? '' : 's' }} ·
                header <code class="text-slate-600">{{ srv.client_ip_header }}</code>
                <span v-if="srv.as_of"> · as of {{ formatAsOf(srv.as_of) }}</span>
              </span>
            </div>
          </div>
          <button
            v-if="editingId !== srv.server_id"
            class="rounded px-2 py-1 text-xs font-medium text-indigo-600 hover:bg-indigo-50"
            @click="startEdit(srv)"
          >
            Edit
          </button>
        </div>

        <!-- Editor -->
        <div v-if="editingId === srv.server_id" class="mt-4 space-y-3 border-t border-slate-100 pt-4">
          <div v-if="saveError" class="rounded-lg bg-red-50 p-3 text-sm text-red-700">
            {{ saveError }}
          </div>

          <!-- Preset source -->
          <div>
            <label class="mb-1 block text-sm font-medium text-slate-700">Source</label>
            <div class="flex flex-wrap items-center gap-2">
              <select
                v-model="form.source"
                class="rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                @change="onSourceChange"
              >
                <option value="custom">Custom (manual)</option>
                <option v-for="p in providers" :key="p.id" :value="p.id">{{ p.name }}</option>
                <option value="custom-url">Custom URL</option>
              </select>
              <template v-if="selectedProvider">
                <button
                  v-if="selectedProvider.snapshot_ranges.length"
                  class="rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-700 hover:bg-slate-50"
                  @click="applySnapshot(selectedProvider)"
                >
                  Apply snapshot
                  <span class="text-xs text-slate-400">(as of {{ selectedProvider.snapshot_as_of }})</span>
                </button>
                <button
                  class="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm font-medium text-indigo-700 hover:bg-indigo-100 disabled:opacity-50"
                  :disabled="refreshing"
                  @click="refresh(selectedProvider)"
                >
                  {{ refreshing ? 'Refreshing…' : 'Refresh from source' }}
                </button>
              </template>
            </div>
            <div v-if="form.source === 'custom-url'" class="mt-2 flex flex-wrap items-center gap-2">
              <input
                v-model="form.sourceUrl"
                type="url"
                placeholder="https://example.com/ips.txt"
                class="min-w-[18rem] flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
              />
              <button
                class="rounded-lg border border-indigo-200 bg-indigo-50 px-3 py-2 text-sm font-medium text-indigo-700 hover:bg-indigo-100 disabled:opacity-50"
                :disabled="refreshing || !form.sourceUrl.trim()"
                @click="refreshCustomUrl"
              >
                {{ refreshing ? 'Refreshing…' : 'Refresh from source' }}
              </button>
            </div>
            <p v-if="form.source === 'custom-url'" class="mt-1 text-xs text-slate-400">
              An https URL returning a plain-text CIDR list (one per line, <code>#</code> comments ok).
              URLs resolving to private or internal addresses are refused.
            </p>
            <p v-if="refreshError" class="mt-1 text-xs text-red-600">{{ refreshError }}</p>
            <p v-else-if="form.asOf && form.source !== 'custom'" class="mt-1 text-xs text-slate-400">
              Ranges below are from {{ sourceLabel(form.source) }}, as of {{ form.asOf }}. Review and Save to apply.
            </p>
          </div>

          <div>
            <label class="mb-1 block text-sm font-medium text-slate-700">
              Trusted proxy ranges
              <span class="text-xs font-normal text-slate-400">(one CIDR per line)</span>
            </label>
            <textarea
              v-model="form.ranges"
              rows="6"
              spellcheck="false"
              placeholder="10.0.0.0/8&#10;2400:cb00::/32"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
            />
            <p class="mt-1 text-xs text-slate-400">
              Leave empty to trust no forwarded header. <code>0.0.0.0/0</code> is rejected.
            </p>
          </div>
          <div>
            <label class="mb-1 block text-sm font-medium text-slate-700">Client IP header</label>
            <input
              v-model="form.header"
              type="text"
              placeholder="X-Forwarded-For"
              class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
            />
            <p class="mt-1 text-xs text-slate-400">
              The header Caddy reads the real client IP from. Default
              <code>X-Forwarded-For</code>; some fronts use their own (e.g. Cloudflare's
              <code>CF-Connecting-IP</code>).
            </p>
          </div>
          <div class="flex items-center justify-end gap-2">
            <button
              class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-700 hover:bg-slate-50"
              :disabled="saving"
              @click="cancelEdit"
            >
              Cancel
            </button>
            <button
              class="rounded-lg bg-indigo-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
              :disabled="saving"
              @click="save(srv)"
            >
              {{ saving ? 'Saving…' : 'Save' }}
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
