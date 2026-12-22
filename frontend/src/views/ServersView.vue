<script setup lang="ts">
import { computed, ref, reactive, onMounted, onUnmounted, nextTick, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import ServerDetails from '@/components/ServerDetails.vue'
import { errorMessage } from '@/utils/errors'
import type { Server } from '@/types'
import {
  listServers,
 rotateAgentCredentials,
  createServer,
  updateServer,
  deleteServer,
  resyncServer,
  setServerHTTP2,
  getProvisioningCapability,
  type CreateServerInput,
} from '@/api/servers'
import { getCookie } from '@/api/client'
import DeleteConfirmDialog from '@/components/DeleteConfirmDialog.vue'
import ServerTLSValidationModal from '@/components/ServerTLSValidationModal.vue'
import AccessLogSettingsModal from '@/components/AccessLogSettingsModal.vue'
import { useResourceList } from '@/composables/useResourceList'

// ── State ─────────────────────────────────────────────────────────────────────

// useResourceList covers the load + delete-confirm slice; ServersView's wizard
// and edit modal are bespoke (multi-step provisioning, SSE log streaming) and
// stay local.
const {
  items: servers,
  loading,
  loadError: error,
  load: fetchServers,
  showDeleteConfirm,
  deleting,
  deleteError,
  confirmDelete,
  doDelete: removeServer,
  upsert,
} = useResourceList<Server>({
  list: listServers,
  delete: deleteServer,
  itemNoun: 'server',
})

const route = useRoute()
const router = useRouter()
const isDetail = computed(() => route.params.id !== undefined)
const selectedServer = computed(() => servers.value.find((srv) => String(srv.id) === route.params.id))

async function doDelete() {
  await removeServer()
  if (!showDeleteConfirm.value && isDetail.value) await router.push({ name: 'servers' })
}

// Add wizard (3-step)
const enrollmentJSON = ref('')
const showWizard = ref(false)
const wizardStep = ref<1 | 2 | 3>(1) // 1=credentials, 2=provisioning, 3=done
const wizardSaving = ref(false)
const wizardError = ref('')
const provisionStatus = ref<'running' | 'reconnecting' | 'online' | 'error' | 'timeout'>('running')
const provisionLines = ref<string[]>([])
const provisionLogEl = ref<HTMLElement | null>(null)
// Aborts the in-flight provision-log fetch when the wizard is closed or the
// component unmounts. streamToken invalidates any still-running reconnect loop
// so a stale stream can never resurrect a closed wizard.
let provisionAbort: AbortController | null = null
let streamToken = 0

// Remote-provisioning readiness: whether this controller has a valid
// POSTERNPROXY_CONTROLLER_URL. When it doesn't, both automatic and manual adds
// would be rejected with a 400, so we surface that up front and block submit.
const remoteReady = ref(true)
const remoteReason = ref('')

// Edit modal (separate from useResourceList's create-modal slice)
const showEditModal = ref(false)
const editingId = ref<number | null>(null)
const editSaving = ref(false)
const editError = ref('')

// Re-sync state
const resyncingId = ref<number | null>(null)
const resyncAcceptedId = ref<number | null>(null)
const resyncError = ref('')

// HTTP/2 toggle state
const http2TogglingId = ref<number | null>(null)

// TLS validation modal state
const tlsValidationServer = ref<Server | null>(null)
const accessLogServer = ref<Server | null>(null)

function openTLSValidation(srv: Server) {
  tlsValidationServer.value = srv
}

function onTLSValidationSaved(updated: Server) {
  upsert(updated)
  tlsValidationServer.value = null
}

function validatorSummary(srv: Server): { label: string; cls: string; title: string } {
  if (srv.tls_validation_mode !== 'remote') {
    return {
      label: 'Self',
      cls: 'bg-slate-100 text-slate-600',
      title: 'Validates its own domains directly via local Caddy ACME',
    }
  }
  const validator = servers.value.find((s) => s.id === srv.validator_server_id)
  if (!validator) {
    return {
      label: 'Remote (unassigned)',
      cls: 'bg-amber-100 text-amber-800',
      title: 'Remote validation enabled without a reachable validator server',
    }
  }
  const sanSuffix = srv.tls_cert_grouping === 'per_host' ? ' · SAN' : ''
  if (!validator.online) {
    return {
      label: `Remote → ${validator.name}${sanSuffix} (offline)`,
      cls: 'bg-amber-100 text-amber-800',
      title: `Validator ${validator.name} is offline; existing certificates keep serving while renewal waits`,
    }
  }
  return {
    label: `Remote → ${validator.name}${sanSuffix}`,
    cls: 'bg-indigo-100 text-indigo-700',
    title: `HTTP-01 challenges are answered by ${validator.name}; private keys stay on ${srv.name}`,
  }
}

async function toggleHTTP2(srv: Server) {
  http2TogglingId.value = srv.id
  resyncError.value = ''
  try {
    const updated = await setServerHTTP2(srv.id, !srv.http2_enabled)
    const idx = servers.value.findIndex((s) => s.id === srv.id)
    if (idx >= 0) servers.value[idx] = updated
  } catch (e: unknown) {
    resyncError.value = errorMessage(e, 'Failed to toggle HTTP/2')
    await syncServerStatus(srv.id)
    setTimeout(() => {
      resyncError.value = ''
    }, 4000)
  } finally {
    http2TogglingId.value = null
  }
}

// ── Form ──────────────────────────────────────────────────────────────────────

const defaultForm = (): CreateServerInput => ({
  name: '',
  hostname: '',
  ssh_port: 22,
  ssh_user: 'root',
  ssh_auth_method: 'password',
  ssh_credentials: '',
  deployment_type: 'systemd',
})

const form = reactive(defaultForm())

// ── Lifecycle ─────────────────────────────────────────────────────────────────

onMounted(fetchServers)
watch(() => route.params.id, () => {
  if (showWizard.value) closeWizard()
  closeEdit()
  tlsValidationServer.value = null
  accessLogServer.value = null
  showDeleteConfirm.value = false
  enrollmentJSON.value = ''
  form.ssh_credentials = ''
  resyncError.value = ''
})
onUnmounted(() => {
  streamToken++
  provisionAbort?.abort()
})

// ── Add wizard ────────────────────────────────────────────────────────────────

function openWizard() {
  Object.assign(form, defaultForm())
  wizardStep.value = 1
  wizardError.value = ''
  provisionLines.value = []
  provisionStatus.value = 'running'
  showWizard.value = true
  checkRemoteReady()
}

async function checkRemoteReady() {
  try {
    const cap = await getProvisioningCapability()
    remoteReady.value = cap.remote_provisioning
    remoteReason.value = cap.reason
  } catch {
    // Non-fatal: if the probe fails, don't block the form — Create still
    // validates server-side and will report any real problem.
    remoteReady.value = true
    remoteReason.value = ''
  }
}

function closeWizard() {
  streamToken++
  provisionAbort?.abort()
  provisionAbort = null
  showWizard.value = false
  if (wizardStep.value === 3 && provisionStatus.value === 'online') {
    fetchServers()
  }
}

async function submitCredentials() {
  if (!remoteReady.value) {
    wizardError.value = remoteReason.value || 'Remote provisioning is not configured on this controller.'
    return
  }
  if (!form.name || !form.hostname || (form.deployment_type !== 'manual' && !form.ssh_credentials)) {
    wizardError.value = 'Name, hostname, and credentials are required.'
    return
  }
  wizardSaving.value = true
  wizardError.value = ''
  try {
    const srv = await createServer({ ...form })
    if (srv.enrollment) {
      enrollmentJSON.value = JSON.stringify(srv.enrollment, null, 2)
      delete srv.enrollment
      servers.value.push(srv)
      showWizard.value = false
      return
    }
    // srv.id is captured implicitly by closures below
    servers.value.push(srv)
    wizardStep.value = 2
    startProvisionStream(srv.id)
  } catch (e: unknown) {
    wizardError.value = e instanceof Error ? e.message : 'Failed to create server'
  } finally {
    wizardSaving.value = false
  }
}

function startProvisionStream(id: number) {
  provisionLines.value = []
  provisionStatus.value = 'running'
  streamToken++
  runProvisionStream(id, streamToken)
}

async function authStreamHeaders(): Promise<Record<string, string>> {
  const { useAuthStore } = await import('@/stores/auth')
  const auth = useAuthStore()
  const headers: Record<string, string> = {
    Authorization: `Bearer ${auth.token}`,
    Accept: 'text/event-stream',
  }
  // The provision POST is an unsafe method, so it must carry the double-submit
  // CSRF header the axios client adds automatically; the GET log stream ignores
  // it harmlessly. Without it the controller rejects the redeploy with 403.
  const csrfToken = getCookie('csrf_token')
  if (csrfToken) headers['X-CSRF-Token'] = csrfToken
  return headers
}

// Starts a fresh provisioning run (POST) for an existing server, then watches
// it with the resilient reconnecting stream. A 409 means a run is already
// active; either way the run is now in progress, so it is watched via the GET
// log stream, which replays history and reconnects on a dropped stream. The
// POST only kicks off the background run — the controller keeps running it even
// if this request's body is never read.
async function reprovisionAndStream(id: number) {
  provisionLines.value = []
  provisionStatus.value = 'running'
  streamToken++
  const token = streamToken
  try {
    const resp = await fetch(`/api/servers/${id}/provision`, {
      method: 'POST',
      headers: await authStreamHeaders(),
    })
    if (!resp.ok && resp.status !== 409) {
      provisionLines.value.push(`[error] HTTP ${resp.status}`)
      finishProvision('error', id, token)
      return
    }
  } catch (e) {
    provisionLines.value.push(`[error] ${e}`)
    finishProvision('error', id, token)
    return
  }
  if (token !== streamToken) return
  runProvisionStream(id, token)
}

const MAX_RECONNECTS = 6

// runProvisionStream watches the provisioning log, reconnecting if the SSE
// stream closes without a terminal event. The provision-log endpoint replays
// the full history and emits a done event on reconnect, so a dropped or stalled
// stream can no longer leave the wizard frozen on its last line. A completion
// check keyed on the server's actual status settles the wizard even if the
// stream never cleanly terminates.
async function runProvisionStream(id: number, token: number) {
  for (let attempt = 0; attempt <= MAX_RECONNECTS; attempt++) {
    if (token !== streamToken) return
    if (attempt > 0) {
      // A fresh install may genuinely still be running; only reconnect while the
      // server reports it is not yet settled.
      if (await settleFromServerStatus(id, token)) return
      provisionStatus.value = 'reconnecting'
      await delay(Math.min(1000 * attempt, 4000))
      if (token !== streamToken) return
    }
    const outcome = await openProvisionStream(id, token)
    if (outcome === 'terminal' || token !== streamToken) return
    // outcome === 'dropped': the stream ended without a done event → reconnect.
  }
  // Reconnect budget exhausted — fall back to the server's status, then give up.
  if (token !== streamToken) return
  if (!(await settleFromServerStatus(id, token))) finishProvision('timeout', id, token)
}

type StreamOutcome = 'terminal' | 'dropped'

// openProvisionStream attaches to the GET provision-log SSE stream and parses it
// as proper event/data records. It returns 'terminal' once a done event (or an
// authoritative HTTP error) settles the wizard, or 'dropped' when the stream
// ends or fails without a terminal event so the caller can reconnect.
async function openProvisionStream(id: number, token: number): Promise<StreamOutcome> {
  provisionAbort?.abort()
  const abort = new AbortController()
  provisionAbort = abort
  try {
    const resp = await fetch(`/api/servers/${id}/provision-log`, {
      headers: await authStreamHeaders(),
      signal: abort.signal,
    })
    if (token !== streamToken) return 'terminal'
    if (!resp.ok || !resp.body) {
      // A 4xx/5xx is authoritative, not a transient drop — don't retry it.
      provisionLines.value.push(`[error] HTTP ${resp.status}`)
      finishProvision('error', id, token)
      return 'terminal'
    }
    if (provisionStatus.value === 'reconnecting') provisionStatus.value = 'running'

    const reader = resp.body.getReader()
    const decoder = new TextDecoder()
    let buf = ''
    let evName = ''
    let evData: string[] = []
    let terminal = false

    const dispatch = async () => {
      const data = evData.join('\n')
      const name = evName
      evName = ''
      evData = []
      if (name === 'done') {
        finishProvision(data, id, token)
        terminal = true
      } else if (data) {
        provisionLines.value.push(data)
        await nextTick()
        if (provisionLogEl.value) provisionLogEl.value.scrollTop = provisionLogEl.value.scrollHeight
      }
    }

    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (token !== streamToken) return 'terminal'
      buf += decoder.decode(value, { stream: true })
      const parts = buf.split('\n')
      buf = parts.pop() ?? ''
      for (const part of parts) {
        if (part === '' || part === '\r') {
          await dispatch()
        } else if (part.startsWith('event:')) {
          evName = part.slice(6).trim()
        } else if (part.startsWith('data:')) {
          evData.push(part.slice(5).replace(/^ /, '').replace(/\r$/, ''))
        }
      }
    }
    return terminal ? 'terminal' : 'dropped'
  } catch {
    if (token !== streamToken || abort.signal.aborted) return 'terminal'
    // Network-level failure — treat as a recoverable drop so the caller retries.
    return 'dropped'
  }
}

function finishProvision(status: string, id: number, token: number) {
  if (token !== streamToken) return
  provisionStatus.value = status === 'online' ? 'online' : status === 'timeout' ? 'timeout' : 'error'
  wizardStep.value = 3
  syncServerStatus(id)
}

// settleFromServerStatus resolves the wizard from the server's persisted status
// when the stream can't be relied on. Returns true once a terminal state is
// reached; false means provisioning is genuinely still in progress.
async function settleFromServerStatus(id: number, token: number): Promise<boolean> {
  try {
    const srv = await import('@/api/servers').then((m) => m.getServer(id))
    if (token !== streamToken) return true
    const idx = servers.value.findIndex((s) => s.id === id)
    if (idx >= 0) servers.value[idx] = srv
    if (srv.status === 'online') {
      finishProvision('online', id, token)
      return true
    }
    if (srv.status === 'error') {
      finishProvision('error', id, token)
      return true
    }
  } catch {
    /* non-fatal: fall through and let the stream retry */
  }
  return false
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function syncServerStatus(id: number) {
  try {
    const updated = await import('@/api/servers').then((m) => m.getServer(id))
    const idx = servers.value.findIndex((s) => s.id === id)
    if (idx >= 0) servers.value[idx] = updated
  } catch {
    /* non-fatal */
  }
}

// ── Re-sync ───────────────────────────────────────────────────────────────────

async function enroll(srv: Server) {
  try { enrollmentJSON.value = JSON.stringify(await rotateAgentCredentials(srv.id), null, 2) }
  catch (e: unknown) { resyncError.value = e instanceof Error ? e.message : 'Failed to rotate agent credentials' }
}

async function doResync(srv: Server) {
  resyncingId.value = srv.id
  resyncAcceptedId.value = null
  resyncError.value = ''
  try {
    await resyncServer(srv.id)
    resyncAcceptedId.value = srv.id
    setTimeout(() => {
      if (resyncAcceptedId.value === srv.id) resyncAcceptedId.value = null
    }, 2000)
  } catch (e: unknown) {
    resyncError.value = e instanceof Error ? e.message : 'Resync failed'
    setTimeout(() => {
      resyncError.value = ''
    }, 4000)
  } finally {
    resyncingId.value = null
  }
}

// ── Redeploy ──────────────────────────────────────────────────────────────────

function openRedeploy(srv: Server) {
  // srv.id is captured implicitly by closures below
  provisionLines.value = []
  provisionStatus.value = 'running'
  wizardStep.value = 2
  showWizard.value = true
  // POST to start a new provisioning run and stream it — the GET log stream
  // never starts a run, so redeploy must trigger one explicitly.
  reprovisionAndStream(srv.id)
}

// ── Edit modal ────────────────────────────────────────────────────────────────

const editingIsLocal = ref(false)

function openEdit(srv: Server) {
  editingId.value = srv.id
  editingIsLocal.value = srv.is_local
  editError.value = ''
  Object.assign(form, {
    name: srv.name,
    hostname: srv.hostname,
    ssh_port: srv.ssh_port,
    ssh_user: srv.ssh_user,
    ssh_auth_method: srv.ssh_auth_method,
    ssh_credentials: '',
  })
  showEditModal.value = true
}

function closeEdit() {
  showEditModal.value = false
}

async function saveEdit() {
  if (!form.name.trim() || (!editingIsLocal.value && !form.hostname)) {
    editError.value = editingIsLocal.value
      ? 'Name is required.'
      : 'Name and hostname are required.'
    return
  }
  editSaving.value = true
  editError.value = ''
  try {
    const updated = await updateServer(editingId.value!, {
      name: form.name,
      hostname: form.hostname,
      ssh_port: form.ssh_port,
      ssh_user: form.ssh_user,
      ssh_auth_method: form.ssh_auth_method,
      ssh_credentials: form.ssh_credentials,
    })
    upsert(updated)
    closeEdit()
  } catch (e: unknown) {
    editError.value = e instanceof Error ? e.message : 'Save failed'
  } finally {
    editSaving.value = false
  }
}

// ── Delete ────────────────────────────────────────────────────────────────────
// Delete state + handlers come from useResourceList above. The L-2 pattern
// (keep modal open + show error + leave row in the list on failure) is
// encapsulated by the composable's doDelete().

// ── Helpers ───────────────────────────────────────────────────────────────────

function statusBadge(srv: Server) {
  if (srv.is_local) return { cls: 'bg-indigo-100 text-indigo-700', label: 'Local' }
  if (srv.online) return { cls: 'bg-emerald-100 text-emerald-700', label: 'Online' }
  const map: Record<string, { cls: string; label: string }> = {
    provisioning: { cls: 'bg-amber-100 text-amber-700', label: 'Provisioning' },
    error: { cls: 'bg-red-100 text-red-700', label: 'Error' },
    offline: { cls: 'bg-slate-100 text-slate-600', label: 'Offline' },
    pending: { cls: 'bg-slate-100 text-slate-500', label: 'Pending' },
  }
  return map[srv.status] ?? { cls: 'bg-slate-100 text-slate-500', label: srv.status }
}

function formatUptime(seconds: number): string {
  if (!seconds) return '—'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (d > 0) return `${d}d ${h}h`
  if (h > 0) return `${h}h ${m}m`
  return `${m}m`
}
</script>

<template>
  <div>
    <RouterLink
      v-if="isDetail"
      :to="{ name: 'servers' }"
      class="mb-4 inline-flex rounded text-sm text-indigo-600 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
      >← All servers</RouterLink
    >
    <!-- Page header -->
    <div class="mb-6 flex items-center justify-between">
      <div>
        <h2 class="text-xl font-semibold text-slate-800">
          {{ isDetail ? (selectedServer?.name ?? 'Server configuration') : 'Servers' }}
        </h2>
        <p class="mt-0.5 text-sm text-slate-500">
          {{
            isDetail
              ? 'Server configuration and maintenance'
              : 'Manage proxy servers — local and remote agents'
          }}
        </p>
      </div>
      <button
        v-if="!isDetail"
        class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white shadow-sm hover:bg-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500 focus:ring-offset-2"
        @click="openWizard"
      >
        + Add Server
      </button>
      <button
        v-else
        type="button"
        :disabled="loading"
        class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-slate-700 hover:bg-slate-100 disabled:opacity-50"
        @click="fetchServers"
      >
        Refresh
      </button>
    </div>

    <div v-if="error" class="mb-4 rounded-lg bg-red-50 p-4 text-sm text-red-700">{{ error }}</div>
    <div v-if="resyncError" role="alert" class="mb-4 rounded-lg bg-red-50 p-4 text-sm text-red-700">
      {{ resyncError }}
    </div>

    <!-- Loading skeleton -->
    <div v-if="loading" class="space-y-2">
      <div v-for="i in 2" :key="i" class="h-14 animate-pulse rounded-xl bg-slate-100" />
    </div>

    <!-- Table -->
    <div
      v-else-if="!isDetail"
      class="overflow-x-auto rounded-xl border border-slate-200 bg-white shadow-sm"
    >
      <table class="w-full text-left text-sm">
        <thead class="border-b border-slate-200 bg-slate-50">
          <tr>
            <th class="px-4 py-3 font-medium text-slate-600">Name</th>
            <th class="px-4 py-3 font-medium text-slate-600">Status</th>
            <th class="px-4 py-3 font-medium text-slate-600">TLS Validation</th>
            <th class="px-4 py-3 font-medium text-slate-600">Caddy</th>
            <th class="px-4 py-3 font-medium text-slate-600">Agent</th>
            <th class="px-4 py-3 font-medium text-slate-600">Uptime</th>
            <th class="px-4 py-3 font-medium text-slate-600">Routes</th>
            <th class="px-4 py-3 font-medium text-slate-600">Last Seen</th>
            <th class="px-4 py-3 text-right font-medium text-slate-600">Actions</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-for="srv in servers" :key="srv.id" class="transition-colors hover:bg-slate-50">
            <td class="px-4 py-3 font-medium text-slate-800">
              <RouterLink
                :to="{ name: 'server-detail', params: { id: srv.id } }"
                class="rounded text-indigo-700 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
                >{{ srv.name }}</RouterLink
              >
              <span v-if="srv.is_local" class="ml-1.5 text-xs text-slate-400">(controller)</span>
              <div class="mt-0.5 font-mono text-xs font-normal text-slate-400">
                {{ srv.hostname }}
              </div>
            </td>
            <td class="px-4 py-3">
              <span
                class="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium"
                :class="statusBadge(srv).cls"
              >
                <span
                  class="h-1.5 w-1.5 rounded-full"
                  :class="srv.online || srv.is_local ? 'bg-emerald-500' : 'bg-slate-400'"
                />
                {{ statusBadge(srv).label }}
              </span>
            </td>
            <td class="px-4 py-3">
              <span
                class="inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium"
                :class="validatorSummary(srv).cls"
                :title="validatorSummary(srv).title"
                >{{ validatorSummary(srv).label }}</span
              >
            </td>
            <td class="px-4 py-3 font-mono text-xs text-slate-500">
              {{ srv.caddy_version || '—' }}
            </td>
            <td class="px-4 py-3 font-mono text-xs text-slate-500">
              <template v-if="srv.is_local">
                {{ srv.controller_version || '—' }}
                <span class="text-slate-400">(controller)</span>
              </template>
              <template v-else>{{ srv.agent_version || '—' }}</template>
            </td>
            <td class="px-4 py-3 text-xs text-slate-500">
              <span :title="srv.is_local ? 'Controller uptime' : 'Agent uptime'">
                {{ formatUptime(srv.uptime_seconds) }}
                <span class="text-xs text-slate-400">{{
                  srv.is_local ? '(controller)' : '(agent)'
                }}</span>
              </span>
            </td>
            <td class="px-4 py-3 text-xs text-slate-500">
              {{ srv.active_routes > 0 ? srv.active_routes : srv.online ? '0' : '—' }}
            </td>
            <td class="px-4 py-3 text-xs text-slate-500">
              {{ srv.last_seen_at ? srv.last_seen_at.slice(0, 16).replace('T', ' ') : '—' }}
            </td>
            <td class="px-4 py-3 text-right">
              <div class="flex items-center justify-end gap-1.5">
                <RouterLink
                  :to="{ name: 'server-detail', params: { id: srv.id } }"
                  :aria-label="`Configure ${srv.name}`"
                  :title="`Configure ${srv.name}`"
                  class="inline-flex h-9 w-9 items-center justify-center rounded-lg text-slate-500 hover:bg-indigo-50 hover:text-indigo-600 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500"
                >
                  <svg
                    aria-hidden="true"
                    class="h-5 w-5"
                    fill="none"
                    stroke="currentColor"
                    viewBox="0 0 24 24"
                  >
                    <path
                      stroke-linecap="round"
                      stroke-linejoin="round"
                      stroke-width="1.5"
                      d="M12 8a4 4 0 100 8 4 4 0 000-8zM9 3l-.5 2a8 8 0 00-2 1L4.5 5.5l-2 3.5L4 10.5a8 8 0 000 3L2.5 15l2 3.5 2-.5a8 8 0 002 1L9 21h4l.5-2a8 8 0 002-1l2 .5 2-3.5-1.5-1.5a8 8 0 000-3L19.5 9l-2-3.5-2 .5a8 8 0 00-2-1L13 3H9z"
                    />
                  </svg>
                </RouterLink>
                <button
                  v-if="!srv.is_local"
                  type="button"
                  :aria-label="`Re-sync ${srv.name}`"
                  :title="
                    !srv.online
                      ? 'Agent must be online to resync'
                      : resyncAcceptedId === srv.id
                        ? 'Synchronization requested'
                        : 'Re-sync configuration'
                  "
                  :disabled="!srv.online || resyncingId === srv.id"
                  class="inline-flex h-9 w-9 items-center justify-center rounded-lg text-indigo-600 hover:bg-indigo-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:cursor-not-allowed disabled:opacity-40"
                  @click="doResync(srv)"
                >
                  <svg
                    aria-hidden="true"
                    class="h-5 w-5"
                    :class="{ 'animate-spin': resyncingId === srv.id }"
                    fill="none"
                    stroke="currentColor"
                    viewBox="0 0 24 24"
                  >
                    <path
                      stroke-linecap="round"
                      stroke-linejoin="round"
                      stroke-width="1.5"
                      :d="
                        resyncAcceptedId === srv.id
                          ? 'M5 12l4 4L19 6'
                          : 'M20 7v5h-5M4 17v-5h5M6 7a7 7 0 0112-2l2 3M4 16l2 3a7 7 0 0012-2'
                      "
                    />
                  </svg>
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <ServerDetails
      v-else-if="selectedServer"
      :server="selectedServer"
      :status="statusBadge(selectedServer)"
      :validator="validatorSummary(selectedServer)"
      :uptime="formatUptime(selectedServer.uptime_seconds)"
      :http2-busy="http2TogglingId === selectedServer.id"
      :resyncing="resyncingId === selectedServer.id"
      :sync-accepted="resyncAcceptedId === selectedServer.id"
      @edit="openEdit(selectedServer)"
      @http2="toggleHTTP2(selectedServer)"
      @validation="openTLSValidation(selectedServer)"
      @access-log="accessLogServer = selectedServer"
      @sync="doResync(selectedServer)"
      @enroll="enroll(selectedServer)"
      @redeploy="openRedeploy(selectedServer)"
      @remove="confirmDelete(selectedServer.id)"
    />
    <div
      v-else-if="!error"
      class="rounded-xl border border-slate-200 bg-white p-6 text-sm text-slate-600"
    >
      Server not found. It may have been removed.
      <RouterLink :to="{ name: 'servers' }" class="text-indigo-600 hover:underline"
        >Return to servers</RouterLink
      >
    </div>

    <!-- ── Add / Redeploy Wizard ─────────────────────────────────────────────── -->
    <Teleport to="body">
      <div
        v-if="showWizard"
        class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
        @click.self="wizardStep === 1 || wizardStep === 3 ? closeWizard() : undefined"
      >
        <div class="flex w-full max-w-2xl flex-col rounded-2xl bg-white shadow-2xl">
          <!-- Wizard header + step indicator -->
          <div class="flex items-center justify-between border-b border-slate-200 px-6 py-4">
            <div>
              <h3 class="text-base font-semibold text-slate-800">
                {{ wizardStep === 1 ? 'Add Remote Server' : 'Provisioning' }}
              </h3>
              <div class="mt-1 flex items-center gap-2">
                <span
                  v-for="(label, i) in ['SSH Credentials', 'Provisioning', 'Complete']"
                  :key="i"
                  class="flex items-center gap-1.5 text-xs"
                >
                  <span
                    class="flex h-5 w-5 items-center justify-center rounded-full text-[10px] font-bold"
                    :class="
                      wizardStep > i + 1
                        ? 'bg-emerald-500 text-white'
                        : wizardStep === i + 1
                          ? 'bg-indigo-600 text-white'
                          : 'bg-slate-200 text-slate-500'
                    "
                    >{{ i + 1 }}</span
                  >
                  <span
                    :class="wizardStep === i + 1 ? 'text-indigo-700 font-medium' : 'text-slate-400'"
                  >
                    {{ label }}
                  </span>
                  <span v-if="i < 2" class="text-slate-300">›</span>
                </span>
              </div>
            </div>
            <button
              v-if="wizardStep === 1 || wizardStep === 3"
              class="rounded-lg p-1 text-slate-400 hover:bg-slate-100"
              @click="closeWizard"
            >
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

          <!-- Step 1: SSH credentials -->
          <div
            v-if="wizardStep === 1"
            class="space-y-4 overflow-y-auto px-6 py-5"
            style="max-height: 65vh"
          >
            <div v-if="wizardError" class="rounded-lg bg-red-50 p-3 text-sm text-red-700">
              {{ wizardError }}
            </div>

            <div
              v-if="!remoteReady"
              class="rounded-lg border border-amber-200 bg-amber-50 p-3 text-sm text-amber-800"
            >
              <p class="font-medium">Remote provisioning isn't configured</p>
              <p class="mt-1">{{ remoteReason }}</p>
            </div>

            <label class="block text-sm">Installation
              <select v-model="form.deployment_type" class="ml-2 rounded border p-2">
                <option value="systemd">Automatic SSH install</option>
                <option value="manual">Manual enrollment</option>
              </select>
            </label>
            <div class="grid grid-cols-2 gap-3">
              <div class="col-span-2">
                <label class="mb-1 block text-sm font-medium text-slate-700">Server Name</label>
                <input
                  v-model="form.name"
                  type="text"
                  placeholder="prod-proxy-01"
                  class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>
              <div class="col-span-2">
                <label class="mb-1 block text-sm font-medium text-slate-700">Hostname / IP</label>
                <input
                  v-model="form.hostname"
                  type="text"
                  placeholder="203.0.113.10"
                  class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>
              <div>
                <label class="mb-1 block text-sm font-medium text-slate-700">SSH User</label>
                <input
                  v-model="form.ssh_user"
                  type="text"
                  placeholder="root"
                  class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>
              <div>
                <label class="mb-1 block text-sm font-medium text-slate-700">SSH Port</label>
                <input
                  v-model.number="form.ssh_port"
                  type="number"
                  min="1"
                  max="65535"
                  class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>
            </div>

            <template v-if="form.deployment_type !== 'manual'">
            <!-- Auth method toggle -->
            <div>
              <label class="mb-2 block text-sm font-medium text-slate-700">Authentication</label>
              <div class="flex gap-2">
                <button
                  v-for="m in [
                    { value: 'password', label: 'Password' },
                    { value: 'key', label: 'Private Key' },
                  ]"
                  :key="m.value"
                  class="rounded-lg border px-4 py-1.5 text-sm font-medium transition-colors"
                  :class="
                    form.ssh_auth_method === m.value
                      ? 'border-indigo-600 bg-indigo-50 text-indigo-700'
                      : 'border-slate-200 text-slate-600 hover:border-slate-300'
                  "
                  @click="form.ssh_auth_method = m.value as 'password' | 'key'"
                >
                  {{ m.label }}
                </button>
              </div>
            </div>

            <div v-if="form.ssh_auth_method === 'password'">
              <label class="mb-1 block text-sm font-medium text-slate-700">Password</label>
              <input
                v-model="form.ssh_credentials"
                type="password"
                autocomplete="new-password"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
              />
            </div>
            <div v-else>
              <label class="mb-1 block text-sm font-medium text-slate-700">Private Key (PEM)</label>
              <textarea
                v-model="form.ssh_credentials"
                rows="6"
                spellcheck="false"
                placeholder="-----BEGIN OPENSSH PRIVATE KEY-----&#10;..."
                class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
              />
              <p class="mt-1 text-xs text-slate-400">
                Paste your private key. It will be encrypted before being stored.
              </p>
            </div>

            </template>
            <p class="text-sm text-slate-600">Automatic installation uploads the matching agent and pinned Caddy, preserves the firewall, and waits for applied configuration. Manual enrollment displays a private configuration file once.</p>
          </div>

          <!-- Step 2: Provisioning log stream -->
          <div v-else-if="wizardStep === 2" class="px-6 py-5">
            <p
              v-if="provisionStatus === 'reconnecting'"
              class="mb-3 flex items-center gap-2 text-sm text-amber-700"
            >
              <span class="h-2 w-2 animate-pulse rounded-full bg-amber-500"></span>
              Reconnecting to the provisioning stream… installation is still running.
            </p>
            <p v-else class="mb-3 text-sm text-slate-600">
              Provisioning in progress — do not close this window.
            </p>
            <div
              ref="provisionLogEl"
              class="h-80 overflow-y-auto rounded-lg bg-slate-900 p-4 font-mono text-xs leading-relaxed text-emerald-400"
            >
              <div v-for="(line, i) in provisionLines" :key="i" class="whitespace-pre-wrap">
                {{ line }}
              </div>
              <span class="animate-pulse">█</span>
            </div>
          </div>

          <!-- Step 3: Result -->
          <div v-else class="px-6 py-5 text-center">
            <div v-if="provisionStatus === 'online'">
              <div
                class="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-full bg-emerald-100"
              >
                <svg
                  class="h-8 w-8 text-emerald-600"
                  fill="none"
                  stroke="currentColor"
                  viewBox="0 0 24 24"
                >
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M5 13l4 4L19 7"
                  />
                </svg>
              </div>
              <p class="text-base font-semibold text-slate-800">Server provisioned successfully!</p>
              <p class="mt-1 text-sm text-slate-500">
                The agent is connected and the server is online.
              </p>
            </div>
            <div v-else>
              <div
                class="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-full bg-red-100"
              >
                <svg
                  class="h-8 w-8 text-red-600"
                  fill="none"
                  stroke="currentColor"
                  viewBox="0 0 24 24"
                >
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M6 18L18 6M6 6l12 12"
                  />
                </svg>
              </div>
              <p class="text-base font-semibold text-slate-800">Provisioning failed</p>
              <p class="mt-1 text-sm text-slate-500">
                {{
                  provisionStatus === 'timeout'
                    ? 'Provisioning timed out.'
                    : 'See the log above for details.'
                }}
              </p>
              <div
                class="mt-4 max-h-48 overflow-y-auto rounded-lg bg-slate-900 p-3 text-left font-mono text-xs text-red-400"
              >
                <div v-for="(line, i) in provisionLines" :key="i">{{ line }}</div>
              </div>
            </div>
          </div>

          <!-- Wizard footer -->
          <div class="flex items-center justify-end gap-3 border-t border-slate-200 px-6 py-4">
            <template v-if="wizardStep === 1">
              <button
                class="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
                @click="closeWizard"
              >
                Cancel
              </button>
              <button
                class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50"
                :disabled="wizardSaving || !remoteReady"
                @click="submitCredentials"
              >
                {{ wizardSaving ? 'Saving…' : form.deployment_type === 'manual' ? 'Create enrollment' : 'Start Provisioning →' }}
              </button>
            </template>
            <template v-else-if="wizardStep === 2">
              <span class="text-sm text-slate-500">Installing… please wait</span>
            </template>
            <template v-else>
              <button
                class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
                @click="closeWizard"
              >
                Close
              </button>
            </template>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- ── Edit Modal ──────────────────────────────────────────────────────── -->
    <Teleport to="body">
      <div
        v-if="showEditModal"
        class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
        @click.self="closeEdit"
      >
        <div class="flex w-full max-w-lg flex-col rounded-2xl bg-white shadow-2xl">
          <div class="flex items-center justify-between border-b border-slate-200 px-6 py-4">
            <h3 class="text-base font-semibold text-slate-800">Edit Server</h3>
            <button class="rounded-lg p-1 text-slate-400 hover:bg-slate-100" @click="closeEdit">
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
            <div v-if="editError" class="rounded-lg bg-red-50 p-3 text-sm text-red-700">
              {{ editError }}
            </div>
            <div>
              <label class="mb-1 block text-sm font-medium text-slate-700">Name</label>
              <input
                v-model="form.name"
                type="text"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
              />
            </div>
            <template v-if="!editingIsLocal">
              <div>
                <label class="mb-1 block text-sm font-medium text-slate-700">Hostname / IP</label>
                <input
                  v-model="form.hostname"
                  type="text"
                  placeholder="203.0.113.10"
                  class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>
              <div class="grid grid-cols-2 gap-3">
                <div>
                  <label class="mb-1 block text-sm font-medium text-slate-700">SSH User</label>
                  <input
                    v-model="form.ssh_user"
                    type="text"
                    class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                  />
                </div>
                <div>
                  <label class="mb-1 block text-sm font-medium text-slate-700">SSH Port</label>
                  <input
                    v-model.number="form.ssh_port"
                    type="number"
                    min="1"
                    max="65535"
                    class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                  />
                </div>
              </div>
              <div>
                <label class="mb-2 block text-sm font-medium text-slate-700">Authentication</label>
                <div class="flex gap-2">
                  <button
                    v-for="m in [
                      { value: 'password', label: 'Password' },
                      { value: 'key', label: 'Private Key' },
                    ]"
                    :key="m.value"
                    type="button"
                    class="rounded-lg border px-4 py-1.5 text-sm font-medium transition-colors"
                    :class="
                      form.ssh_auth_method === m.value
                        ? 'border-indigo-600 bg-indigo-50 text-indigo-700'
                        : 'border-slate-200 text-slate-600 hover:border-slate-300'
                    "
                    @click="form.ssh_auth_method = m.value as 'password' | 'key'"
                  >
                    {{ m.label }}
                  </button>
                </div>
              </div>
              <div>
                <label class="mb-1 block text-sm font-medium text-slate-700">
                  Update Credentials
                  <span class="text-xs font-normal text-slate-400"
                    >(leave blank to keep existing)</span
                  >
                </label>
                <textarea
                  v-model="form.ssh_credentials"
                  rows="3"
                  spellcheck="false"
                  :placeholder="
                    form.ssh_auth_method === 'key'
                      ? 'New private key (PEM) — optional'
                      : 'New password — optional'
                  "
                  class="w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-xs focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                />
              </div>
            </template>
          </div>
          <div class="flex items-center justify-end gap-3 border-t border-slate-200 px-6 py-4">
            <button
              class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-slate-700 hover:bg-slate-50"
              :disabled="editSaving"
              @click="closeEdit"
            >
              Cancel
            </button>
            <button
              class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
              :disabled="editSaving"
              @click="saveEdit"
            >
              {{ editSaving ? 'Saving…' : 'Save Changes' }}
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <!-- ── Delete Confirm ─────────────────────────────────────────────────── -->
    <div v-if="enrollmentJSON" class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-6">
      <div class="max-w-2xl rounded-xl bg-white p-6 space-y-4">
        <h3 class="font-semibold">Agent enrollment</h3>
        <p class="text-sm">This credential is shown once. Save it as agent.json on the remote server, run chmod 600 agent.json, then sudo ./posternproxy-agent install --config-file agent.json --assets-dir . from the extracted matching Linux archive. Delete agent.json afterward. Rotating credentials disconnects the previous agent.</p>
        <pre class="overflow-auto rounded bg-slate-100 p-4 text-xs select-all">{{ enrollmentJSON }}</pre>
        <button class="rounded bg-indigo-600 px-4 py-2 text-white" @click="enrollmentJSON = ''">Close</button>
      </div>
    </div>

    <AccessLogSettingsModal :server="accessLogServer" @close="accessLogServer = null" />

    <ServerTLSValidationModal
      :server="tlsValidationServer"
      :servers="servers"
      @close="tlsValidationServer = null"
      @saved="onTLSValidationSaved"
    />

    <DeleteConfirmDialog
      v-model="showDeleteConfirm"
      title="Remove Server"
      message="This will remove the server record and disconnect any active agent. Host configurations assigned to this server will remain but become unreachable."
      confirm-label="Remove Server"
      busy-label="Removing…"
      :error="deleteError"
      :busy="deleting"
      @confirm="doDelete"
    />
  </div>
</template>
