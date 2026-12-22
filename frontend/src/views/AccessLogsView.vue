<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  getHostAccessLog,
  getServerAccessLog,
  type AccessLogHostKind,
  type AccessLogQuery,
} from '@/api/accessLogs'
import { listServers } from '@/api/servers'
import { getProxyHost, listProxyHosts } from '@/api/proxyHosts'
import { getRedirectionHost, listRedirectionHosts } from '@/api/redirectionHosts'
import { getDeadHost, listDeadHosts } from '@/api/deadHosts'
import type { Server } from '@/types'
import { useAccessLog } from '@/composables/useAccessLog'

// One page for every server's access log and every host's: the controller's
// own server and edges are shown with the same controls and wording (AC 24).
const route = useRoute()
const router = useRouter()
const log = useAccessLog()

const hostKinds: AccessLogHostKind[] = ['proxy_host', 'redirection_host', 'dead_host']
const hostGetters = {
  proxy_host: getProxyHost,
  redirection_host: getRedirectionHost,
  dead_host: getDeadHost,
}

const servers = ref<Server[]>([])
const domains = ref<string[]>([])
const hostName = ref('')
const hostServerID = ref(0)

function queryID(name: string): number {
  const raw = route.query[name]
  const id = Number(typeof raw === 'string' ? raw : '')
  return Number.isInteger(id) && id > 0 ? id : 0
}

const hostTarget = computed(() => {
  for (const kind of hostKinds) {
    const id = queryID(kind)
    if (id) return { kind, id }
  }
  return null
})

const localServerID = computed(() => servers.value.find((s) => s.is_local)?.id ?? 1)
const serverID = computed(() =>
  hostTarget.value ? hostServerID.value : queryID('server') || localServerID.value
)
const hostFilter = computed(() => {
  const raw = route.query.host
  return typeof raw === 'string' ? raw : ''
})

async function loadServers() {
  try {
    servers.value = await listServers()
  } catch {
    servers.value = []
  }
}

async function loadDomains(id: number) {
  try {
    const [proxies, redirects, parked] = await Promise.all([
      listProxyHosts(id),
      listRedirectionHosts(id),
      listDeadHosts(id),
    ])
    const names = [
      ...proxies.filter((h) => !h.tls_passthrough).flatMap((h) => h.domain_names),
      ...redirects.flatMap((h) => h.domain_names),
      ...parked.flatMap((h) => h.domain_names),
    ]
    domains.value = [...new Set(names.map((n) => n.toLowerCase()))].sort()
  } catch {
    domains.value = []
  }
}

async function open() {
  const target = hostTarget.value
  if (target) {
    hostName.value = ''
    try {
      const host = await hostGetters[target.kind](target.id)
      hostName.value = host.domain_names[0] ?? ''
      hostServerID.value = host.server_id ?? 1
    } catch {
      hostServerID.value = 0
    }
    await log.load((q: AccessLogQuery) => getHostAccessLog(target.kind, target.id, q))
    return
  }
  const id = serverID.value
  const host = hostFilter.value
  void loadDomains(id)
  await log.load((q: AccessLogQuery) => getServerAccessLog(id, host ? { ...q, host } : q))
}

onMounted(async () => {
  await loadServers()
  await open()
})

watch(
  () => route.fullPath,
  () => {
    if (route.name === 'access-logs') void open()
  }
)

function chooseServer(event: Event) {
  const id = Number((event.target as HTMLSelectElement).value)
  void router.push({ name: 'access-logs', query: { server: String(id) } })
}

function chooseHost(event: Event) {
  const host = (event.target as HTMLSelectElement).value
  const query: Record<string, string> = { server: String(serverID.value) }
  if (host) query.host = host
  void router.push({ name: 'access-logs', query })
}

const showRows = computed(() => !log.loading.value && !log.failed.value && log.state.value === 'ok')

function formatTime(ts: string) {
  const date = new Date(ts)
  return Number.isNaN(date.getTime()) ? ts : date.toLocaleString()
}

function formatDuration(ms: number) {
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(2)} s`
}

function statusClass(status: number) {
  if (status >= 500) return 'bg-red-100 text-red-700'
  if (status >= 400) return 'bg-amber-100 text-amber-800'
  return 'bg-emerald-100 text-emerald-700'
}

const notice = 'mb-4 rounded-lg p-4 text-sm'
const selectClass =
  'ml-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500'
const buttonClass =
  'rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-600 hover:bg-slate-50 disabled:opacity-40'
</script>

<template>
  <div>
    <div class="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 class="text-xl font-semibold text-slate-800">Access Logs</h2>
        <p class="mt-0.5 text-sm text-slate-500">
          <template v-if="hostTarget">{{ hostName || 'Host' }}</template>
          <template v-else>Requests handled by each server, newest first</template>
        </p>
        <p class="mt-1 text-xs text-slate-500" data-testid="access-log-masking">
          Client addresses: {{ log.maskClientIP.value ? 'masked' : 'full' }}
          <template v-if="log.maskClientIP.value">
            — Rows written before masking was turned on keep full addresses until they age out.
          </template>
        </p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <div class="text-sm text-slate-600">
          <label for="access-logs-server">Server</label>
          <select
            id="access-logs-server"
            :value="serverID"
            :class="selectClass"
            @change="chooseServer"
          >
            <option v-for="server in servers" :key="server.id" :value="server.id">
              {{ server.name }}
            </option>
          </select>
        </div>
        <div v-if="!hostTarget" class="text-sm text-slate-600">
          <label for="access-logs-host">Host</label>
          <select
            id="access-logs-host"
            :value="hostFilter"
            :class="selectClass"
            @change="chooseHost"
          >
            <option value="">All hosts</option>
            <option v-for="domain in domains" :key="domain" :value="domain">{{ domain }}</option>
          </select>
        </div>
        <button
          type="button"
          :class="[
            buttonClass,
            log.tailing.value
              ? 'border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100'
              : '',
          ]"
          :aria-pressed="log.tailing.value"
          :disabled="log.state.value !== 'ok'"
          @click="log.toggleTail"
        >
          <span class="inline-flex items-center gap-1.5">
            <span
              v-if="log.tailing.value"
              class="h-2 w-2 animate-pulse rounded-full bg-emerald-500"
              aria-hidden="true"
            />
            {{ log.tailing.value ? 'Live tailing' : 'Live tail' }}
          </span>
        </button>
      </div>
    </div>

    <div
      v-if="hostTarget && log.loggingEnabled.value === false"
      :class="[notice, 'bg-slate-50 text-slate-700']"
      role="status"
    >
      Access logging is off for this host. Rows written while it was on are still shown.
    </div>
    <div
      v-if="log.logQueueStats.value.requests_refused || log.logQueueStats.value.responses_dropped"
      :class="[notice, 'bg-amber-50 text-amber-800']"
      role="status"
    >
      Log requests refused: {{ log.logQueueStats.value.requests_refused }}.
      Log responses dropped: {{ log.logQueueStats.value.responses_dropped }}.
    </div>
    <div v-if="log.tailExpired.value" :class="[notice, 'bg-slate-50 text-slate-700']" role="status">
      Live tail stopped after 10 minutes.
    </div>
    <div v-if="log.failed.value" :class="[notice, 'bg-red-50 text-red-700']" role="alert">
      Failed to load the access log.
    </div>
    <div v-else-if="log.loading.value" class="space-y-2" role="status" aria-busy="true">
      <p class="text-sm text-slate-500">Loading access log…</p>
      <div v-for="i in 8" :key="i" class="h-10 animate-pulse rounded-xl bg-slate-100" />
    </div>
    <div
      v-else-if="log.state.value === 'offline'"
      :class="[notice, 'bg-amber-50 text-amber-800']"
      role="status"
    >
      This server is offline. Its access log can be read when its agent reconnects.
    </div>
    <div
      v-else-if="log.state.value === 'busy'"
      :class="[notice, 'flex items-center justify-between gap-3 bg-amber-50 text-amber-800']"
      role="status"
    >
      <span>This server is answering other access-log requests. Try again in a moment.</span>
      <button type="button" :class="buttonClass" @click="log.reload">Retry</button>
    </div>
    <div
      v-else-if="log.state.value === 'agent_too_old'"
      :class="[notice, 'bg-amber-50 text-amber-800']"
      role="status"
    >
      Update this server's agent to view access logs.
    </div>
    <div
      v-else-if="log.state.value === 'unavailable'"
      :class="[notice, 'flex items-center justify-between gap-3 bg-amber-50 text-amber-800']"
      role="status"
    >
      <span>This server did not answer in time.</span>
      <button type="button" :class="buttonClass" @click="log.reload">Retry</button>
    </div>
    <div
      v-else-if="showRows && log.rows.value.length === 0"
      class="rounded-xl border border-dashed border-slate-300 bg-white p-16 text-center shadow-sm"
      role="status"
    >
      <p class="text-sm font-medium text-slate-500">No access-log rows in this view.</p>
      <p v-if="log.tailing.value" class="mt-1 text-sm text-slate-400">
        Live tail is on; new rows appear here.
      </p>
    </div>
    <div
      v-else-if="showRows"
      class="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm"
    >
      <table class="w-full text-left text-sm">
        <thead class="border-b border-slate-200 bg-slate-50">
          <tr>
            <th class="px-4 py-3 font-medium text-slate-600">Time</th>
            <th class="px-4 py-3 font-medium text-slate-600">Host</th>
            <th class="px-4 py-3 font-medium text-slate-600">Method</th>
            <th class="px-4 py-3 font-medium text-slate-600">Path</th>
            <th class="px-4 py-3 font-medium text-slate-600">Status</th>
            <th class="px-4 py-3 font-medium text-slate-600">Duration</th>
            <th class="px-4 py-3 font-medium text-slate-600">Bytes</th>
            <th class="px-4 py-3 font-medium text-slate-600">Client</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr
            v-for="(row, i) in log.rows.value"
            :key="`${i}-${row.time}-${row.path}`"
            class="hover:bg-slate-50"
          >
            <td class="whitespace-nowrap px-4 py-2 text-xs text-slate-500">
              {{ formatTime(row.time) }}
            </td>
            <td class="px-4 py-2 font-mono text-xs text-slate-600">{{ row.host }}</td>
            <td class="px-4 py-2 font-mono text-xs text-slate-700">{{ row.method }}</td>
            <td class="max-w-md truncate px-4 py-2 font-mono text-xs text-slate-600">
              {{ row.path }}
            </td>
            <td class="px-4 py-2">
              <span
                class="rounded-full px-2 py-0.5 text-xs font-medium"
                :class="statusClass(row.status)"
                >{{ row.status }}</span
              >
              <span v-if="row.reason" class="ml-2 text-xs text-slate-600">{{ row.reason }}</span>
            </td>
            <td class="whitespace-nowrap px-4 py-2 text-xs text-slate-600">
              {{ formatDuration(row.duration_ms) }}
            </td>
            <td class="px-4 py-2 text-xs text-slate-600">{{ row.bytes }}</td>
            <td class="px-4 py-2 font-mono text-xs text-slate-600">{{ row.client_ip }}</td>
          </tr>
        </tbody>
      </table>
      <div v-if="log.older.value" class="flex justify-center border-t border-slate-200 px-4 py-3">
        <button
          type="button"
          :class="buttonClass"
          :disabled="log.loadingOlder.value"
          @click="log.loadOlder"
        >
          {{ log.loadingOlder.value ? 'Loading…' : 'Load older' }}
        </button>
      </div>
    </div>
  </div>
</template>
