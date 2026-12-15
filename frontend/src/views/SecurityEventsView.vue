<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  listSecurityEvents,
  type SecurityEvent,
  type SecurityEventCategory,
  type SecurityEventOutcome,
} from '@/api/securityEvents'
import { listProxyHosts } from '@/api/proxyHosts'
import { listServers } from '@/api/servers'
import { getAccessLogSettings } from '@/api/accessLogs'
import type { ProxyHost, Server } from '@/types'

const categories: { value: SecurityEventCategory; label: string }[] = [
  { value: 'access_list', label: 'Access list' },
  { value: 'rate_limit', label: 'Rate limit' },
  { value: 'waf', label: 'WAF' },
  { value: 'sign_in', label: 'Sign-in' },
  { value: 'agent_connection', label: 'Agent connection' },
  { value: 'certificate', label: 'Certificate' },
]

const outcomes: { value: SecurityEventOutcome; label: string }[] = [
  { value: 'denied', label: 'Denied' },
  { value: 'failed', label: 'Failed' },
  { value: 'succeeded', label: 'Succeeded' },
  { value: 'connected', label: 'Connected' },
  { value: 'disconnected', label: 'Disconnected' },
  { value: 'logged', label: 'Logged' },
]

const pageSize = 50

const events = ref<SecurityEvent[]>([])
const servers = ref<Server[]>([])
const hosts = ref<ProxyHost[]>([])
const loading = ref(false)
const loadingMore = ref(false)
const error = ref('')
const nextCursor = ref('')
const serverID = ref(0)
const hostID = ref(0)
const category = ref<SecurityEventCategory | ''>('')
const outcome = ref<SecurityEventOutcome | ''>('')
let request = 0
const accessLogMasked = ref<boolean | null>(null)

async function loadMasking() {
  const id = serverID.value
  accessLogMasked.value = null
  if (!id) return
  try {
    const settings = await getAccessLogSettings(id)
    if (id === serverID.value) accessLogMasked.value = settings.mask_client_ip
  } catch {
    accessLogMasked.value = null
  }
}

const hostOptions = computed(() => {
  if (!serverID.value) return hosts.value
  return hosts.value.filter((host) => host.server_id === serverID.value)
})

const selectedServerOffline = computed(() => {
  const server = servers.value.find((s) => s.id === serverID.value)
  return !!server && !server.is_local && !server.online
})

const filtered = computed(
  () => !!(serverID.value || hostID.value || category.value || outcome.value)
)

onMounted(async () => {
  await Promise.all([loadServers(), loadHosts()])
  await fetchFirstPage()
})

async function loadServers() {
  try {
    servers.value = await listServers()
  } catch {
    servers.value = []
  }
}

async function loadHosts() {
  try {
    hosts.value = await listProxyHosts()
  } catch {
    hosts.value = []
  }
}

function query(cursor = '') {
  return {
    server_id: serverID.value || undefined,
    proxy_host_id: hostID.value || undefined,
    category: category.value || undefined,
    outcome: outcome.value || undefined,
    cursor: cursor || undefined,
    limit: pageSize,
  }
}

async function fetchFirstPage() {
  const current = ++request
  loading.value = true
  loadingMore.value = false
  error.value = ''
  events.value = []
  nextCursor.value = ''
  try {
    const page = await listSecurityEvents(query())
    if (current !== request) return
    events.value = page.events ?? []
    nextCursor.value = page.next_cursor ?? ''
  } catch {
    if (current !== request) return
    error.value = 'Failed to load security events.'
  } finally {
    if (current === request) loading.value = false
  }
}

async function loadMore() {
  if (!nextCursor.value || loadingMore.value) return
  const current = request
  loadingMore.value = true
  try {
    const page = await listSecurityEvents(query(nextCursor.value))
    if (current !== request) return
    events.value = [...events.value, ...(page.events ?? [])]
    nextCursor.value = page.next_cursor ?? ''
  } catch {
    if (current !== request) return
    events.value = []
    nextCursor.value = ''
    error.value = 'Failed to load security events.'
  } finally {
    if (current === request) loadingMore.value = false
  }
}

function onServerChange() {
  if (!hostOptions.value.some((host) => host.id === hostID.value)) {
    hostID.value = 0
  }
  void loadServers()
  void loadMasking()
  void fetchFirstPage()
}

function clearFilters() {
  serverID.value = 0
  accessLogMasked.value = null
  hostID.value = 0
  category.value = ''
  outcome.value = ''
  void fetchFirstPage()
}

function formatTime(ts: string) {
  const date = new Date(ts)
  return Number.isNaN(date.getTime()) ? ts : date.toLocaleString()
}

function categoryLabel(value: string) {
  return categories.find((c) => c.value === value)?.label ?? value
}

function outcomeLabel(value: string) {
  return outcomes.find((o) => o.value === value)?.label ?? value
}

function hostLabel(host: ProxyHost) {
  return host.domain_names[0] ?? `Host ${host.id}`
}

function outcomeClass(value: string) {
  switch (value) {
    case 'denied':
    case 'failed':
    case 'disconnected':
      return 'bg-red-100 text-red-700'
    case 'succeeded':
    case 'connected':
      return 'bg-emerald-100 text-emerald-700'
    default:
      return 'bg-amber-100 text-amber-800'
  }
}

const selectClass =
  'ml-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500'
</script>

<template>
  <div>
    <div class="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 class="text-xl font-semibold text-slate-800">Security Events</h2>
        <p class="mt-0.5 text-sm text-slate-500">
          Refusals, WAF matches, failed sign-ins, agent connections and certificate attempts from
          every server
        </p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="text-sm text-slate-600">
          <label for="security-events-server">Server</label>
          <select
            id="security-events-server"
            v-model.number="serverID"
            :class="selectClass"
            @change="onServerChange"
          >
            <option :value="0">All servers</option>
            <option v-for="server in servers" :key="server.id" :value="server.id">
              {{ server.name }}
            </option>
          </select>
        </div>
        <div class="text-sm text-slate-600">
          <label for="security-events-host">Proxy host</label>
          <select
            id="security-events-host"
            v-model.number="hostID"
            :class="selectClass"
            @change="fetchFirstPage"
          >
            <option :value="0">All hosts</option>
            <option v-for="host in hostOptions" :key="host.id" :value="host.id">
              {{ hostLabel(host) }}
            </option>
          </select>
        </div>
        <div class="text-sm text-slate-600">
          <label for="security-events-category">Category</label>
          <select
            id="security-events-category"
            v-model="category"
            :class="selectClass"
            @change="fetchFirstPage"
          >
            <option value="">All categories</option>
            <option v-for="c in categories" :key="c.value" :value="c.value">{{ c.label }}</option>
          </select>
        </div>
        <div class="text-sm text-slate-600">
          <label for="security-events-outcome">Outcome</label>
          <select
            id="security-events-outcome"
            v-model="outcome"
            :class="selectClass"
            @change="fetchFirstPage"
          >
            <option value="">All outcomes</option>
            <option v-for="o in outcomes" :key="o.value" :value="o.value">{{ o.label }}</option>
          </select>
        </div>
        <button
          v-if="filtered"
          class="rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-600 hover:bg-slate-50"
          @click="clearFilters"
        >
          Clear
        </button>
      </div>
    </div>

    <p v-if="accessLogMasked !== null" class="mb-4 text-xs text-slate-500" role="note">
      Access logs on this server: client addresses {{ accessLogMasked ? 'masked' : 'full' }}.
      Security events keep full client addresses.
    </p>
    <div
      v-if="selectedServerOffline"
      class="mb-4 rounded-lg bg-amber-50 p-4 text-sm text-amber-800"
      role="status"
    >
      This server is offline. Stored events are shown; new ones arrive when its agent reconnects.
    </div>
    <div v-if="error" class="mb-4 rounded-lg bg-red-50 p-4 text-sm text-red-700" role="alert">
      {{ error }}
    </div>
    <div v-if="loading" class="space-y-2" aria-busy="true">
      <p class="sr-only">Loading security events…</p>
      <div v-for="i in 8" :key="i" class="h-12 animate-pulse rounded-xl bg-slate-100" />
    </div>
    <div
      v-else-if="!error && events.length === 0"
      class="rounded-xl border border-dashed border-slate-300 bg-white p-16 text-center shadow-sm"
    >
      <p class="text-sm font-medium text-slate-500">No security events in this filter.</p>
      <p class="mt-1 text-sm text-slate-400">
        A server that has not reported yet shows nothing here.
      </p>
    </div>
    <div
      v-else-if="!error"
      class="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm"
    >
      <table class="w-full text-left text-sm">
        <thead class="border-b border-slate-200 bg-slate-50">
          <tr>
            <th class="px-4 py-3 font-medium text-slate-600">Time</th>
            <th class="px-4 py-3 font-medium text-slate-600">Server</th>
            <th class="px-4 py-3 font-medium text-slate-600">Host</th>
            <th class="px-4 py-3 font-medium text-slate-600">Category</th>
            <th class="px-4 py-3 font-medium text-slate-600">Outcome</th>
            <th class="px-4 py-3 font-medium text-slate-600">Client</th>
            <th class="px-4 py-3 font-medium text-slate-600">Path</th>
            <th class="px-4 py-3 font-medium text-slate-600">Reason</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-for="event in events" :key="event.id" class="hover:bg-slate-50">
            <td class="whitespace-nowrap px-4 py-3 text-xs text-slate-500">
              {{ formatTime(event.observed_at) }}
              <span v-if="event.count > 1" class="ml-1 font-medium text-slate-700">
                ×{{ event.count }}
              </span>
            </td>
            <td class="px-4 py-3 text-slate-700">{{ event.server_name || '—' }}</td>
            <td class="px-4 py-3 font-mono text-xs text-slate-600">
              {{ event.domain || event.proxy_host || '—' }}
            </td>
            <td class="px-4 py-3 text-slate-700">{{ categoryLabel(event.category) }}</td>
            <td class="px-4 py-3">
              <span
                class="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium"
                :class="outcomeClass(event.outcome)"
              >
                <svg
                  v-if="event.outcome === 'denied'"
                  aria-hidden="true"
                  class="h-3.5 w-3.5"
                  fill="none"
                  viewBox="0 0 24 24"
                  stroke="currentColor"
                  stroke-width="2"
                >
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    d="M18.364 18.364A9 9 0 005.636 5.636m12.728 12.728A9 9 0 015.636 5.636m12.728 12.728L5.636 5.636"
                  />
                </svg>
                {{ outcomeLabel(event.outcome) }}
              </span>
            </td>
            <td class="px-4 py-3 font-mono text-xs text-slate-600">{{ event.client_ip || '—' }}</td>
            <td class="max-w-xs truncate px-4 py-3 font-mono text-xs text-slate-600">
              {{ event.path || '—' }}
            </td>
            <td class="px-4 py-3 text-xs text-slate-600">
              <span class="text-slate-700">{{ event.reason || '—' }}</span>
              <span v-if="event.detail" class="block text-slate-400">{{ event.detail }}</span>
            </td>
          </tr>
        </tbody>
      </table>
      <div v-if="nextCursor" class="flex justify-center border-t border-slate-200 px-4 py-3">
        <button
          class="rounded-lg border border-slate-300 px-3 py-1.5 text-sm text-slate-600 hover:bg-slate-50 disabled:opacity-40"
          :disabled="loadingMore"
          @click="loadMore"
        >
          {{ loadingMore ? 'Loading…' : 'Load more' }}
        </button>
      </div>
    </div>
  </div>
</template>
