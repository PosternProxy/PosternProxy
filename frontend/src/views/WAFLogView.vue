<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { listWAFEvents, type WAFEvent } from '@/api/wafEvents'
import { listProxyHosts } from '@/api/proxyHosts'
import { listServers } from '@/api/servers'
import type { ProxyHost, Server } from '@/types'

const events = ref<WAFEvent[]>([])
const servers = ref<Server[]>([])
const hosts = ref<ProxyHost[]>([])
const loading = ref(false)
const error = ref('')
const total = ref(0)
const page = ref(1)
const limit = 50
const serverID = ref(0)
const hostID = ref(0)

const hostOptions = computed(() => {
  if (!serverID.value) return hosts.value
  return hosts.value.filter((host) => host.server_id === serverID.value)
})

const totalPages = () => Math.max(1, Math.ceil(total.value / limit))

onMounted(async () => {
  try {
    const [loadedServers, loadedHosts] = await Promise.all([listServers(), listProxyHosts()])
    servers.value = loadedServers
    hosts.value = loadedHosts
  } catch {
    error.value = 'Failed to load filters.'
  }
  await fetchEvents()
})

function onServerChange() {
  if (!hostOptions.value.some((host) => host.id === hostID.value)) {
    hostID.value = 0
  }
  page.value = 1
  void fetchEvents()
}

function onHostChange() {
  page.value = 1
  void fetchEvents()
}

function clearFilters() {
  serverID.value = 0
  hostID.value = 0
  page.value = 1
  void fetchEvents()
}

async function fetchEvents() {
  loading.value = true
  error.value = ''
  try {
    const result = await listWAFEvents({
      server_id: serverID.value || undefined,
      proxy_host_id: hostID.value || undefined,
      page: page.value,
      limit,
    })
    events.value = result.data ?? []
    total.value = result.total
  } catch {
    error.value = 'Failed to load WAF matches.'
  } finally {
    loading.value = false
  }
}

function formatTime(ts: string) {
  try {
    return new Date(ts).toLocaleString()
  } catch {
    return ts
  }
}

function hostLabel(host: ProxyHost) {
  return host.domain_names[0] ?? `Host ${host.id}`
}

function showPage(next: number) {
  page.value = next
  void fetchEvents()
}
</script>

<template>
  <div>
    <div class="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h2 class="text-xl font-semibold text-slate-800">WAF Matches</h2>
        <p class="mt-0.5 text-sm text-slate-500">
          Recent rule matches from the local server and remote agents
        </p>
      </div>
      <div class="flex flex-wrap items-center gap-2">
        <label class="text-sm text-slate-600">
          Server
          <select
            v-model.number="serverID"
            class="ml-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
            @change="onServerChange"
          >
            <option :value="0">All servers</option>
            <option v-for="server in servers" :key="server.id" :value="server.id">
              {{ server.name }}
            </option>
          </select>
        </label>
        <label class="text-sm text-slate-600">
          Proxy host
          <select
            v-model.number="hostID"
            class="ml-1 rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
            @change="onHostChange"
          >
            <option :value="0">All hosts</option>
            <option v-for="host in hostOptions" :key="host.id" :value="host.id">
              {{ hostLabel(host) }}
            </option>
          </select>
        </label>
        <button
          v-if="serverID || hostID"
          class="rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-600 hover:bg-slate-50"
          @click="clearFilters"
        >
          Clear
        </button>
      </div>
    </div>

    <div v-if="error" class="mb-4 rounded-lg bg-red-50 p-4 text-sm text-red-700">{{ error }}</div>
    <div v-if="loading" class="space-y-2">
      <div v-for="i in 8" :key="i" class="h-12 animate-pulse rounded-xl bg-slate-100" />
    </div>
    <div
      v-else-if="events.length === 0"
      class="rounded-xl border border-dashed border-slate-300 bg-white p-16 text-center shadow-sm"
    >
      <p class="text-sm font-medium text-slate-500">No WAF matches in this filter.</p>
      <p class="mt-1 text-sm text-slate-400">A server that has not reported yet shows nothing here.</p>
    </div>
    <div v-else class="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
      <table class="w-full text-left text-sm">
        <thead class="border-b border-slate-200 bg-slate-50">
          <tr>
            <th class="px-4 py-3 font-medium text-slate-600">Time</th>
            <th class="px-4 py-3 font-medium text-slate-600">Server</th>
            <th class="px-4 py-3 font-medium text-slate-600">Proxy host</th>
            <th class="px-4 py-3 font-medium text-slate-600">Rule</th>
            <th class="px-4 py-3 font-medium text-slate-600">Action</th>
            <th class="px-4 py-3 font-medium text-slate-600">Request host</th>
            <th class="px-4 py-3 font-medium text-slate-600">Path</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-for="event in events" :key="event.id" class="hover:bg-slate-50">
            <td class="whitespace-nowrap px-4 py-3 text-xs text-slate-500">
              {{ formatTime(event.observed_at) }}
            </td>
            <td class="px-4 py-3 text-slate-700">{{ event.server_name || '—' }}</td>
            <td class="px-4 py-3 text-slate-700">{{ event.proxy_host || '—' }}</td>
            <td class="px-4 py-3 font-mono text-xs text-slate-600">{{ event.rule_id }}</td>
            <td class="px-4 py-3">
              <span
                class="rounded-full px-2 py-0.5 text-xs font-medium capitalize"
                :class="
                  event.action === 'denied'
                    ? 'bg-red-100 text-red-700'
                    : 'bg-amber-100 text-amber-800'
                "
              >
                {{ event.action }}
              </span>
            </td>
            <td class="px-4 py-3 font-mono text-xs text-slate-600">{{ event.domain || '—' }}</td>
            <td class="max-w-xs truncate px-4 py-3 font-mono text-xs text-slate-600">
              {{ event.path }}
            </td>
          </tr>
        </tbody>
      </table>
      <div
        v-if="totalPages() > 1"
        class="flex items-center justify-between border-t border-slate-200 px-4 py-3"
      >
        <p class="text-xs text-slate-500">
          Showing {{ (page - 1) * limit + 1 }}–{{ Math.min(page * limit, total) }} of {{ total }}
        </p>
        <div class="flex gap-1">
          <button
            class="rounded px-2 py-1 text-xs text-slate-600 hover:bg-slate-100 disabled:opacity-40"
            :disabled="page <= 1"
            @click="showPage(page - 1)"
          >
            ← Prev
          </button>
          <span class="px-2 py-1 text-xs text-slate-500">{{ page }} / {{ totalPages() }}</span>
          <button
            class="rounded px-2 py-1 text-xs text-slate-600 hover:bg-slate-100 disabled:opacity-40"
            :disabled="page >= totalPages()"
            @click="showPage(page + 1)"
          >
            Next →
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
