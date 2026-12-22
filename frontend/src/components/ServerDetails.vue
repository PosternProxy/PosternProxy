<script setup lang="ts">
import type { Server } from '@/types'

defineProps<{
  server: Server
  status: { label: string; cls: string }
  validator: { label: string; title: string }
  uptime: string
  http2Busy: boolean
  resyncing: boolean
  syncAccepted: boolean
}>()

defineEmits<{
  edit: []
  http2: []
  validation: []
  accessLog: []
  sync: []
  enroll: []
  redeploy: []
  remove: []
}>()

function serviceBadge(state?: string): { label: string; cls: string } {
  switch (state) {
    case 'active':
      return { label: 'Active', cls: 'bg-emerald-100 text-emerald-700' }
    case 'inactive':
      return { label: 'Inactive', cls: 'bg-amber-100 text-amber-700' }
    case 'disabled':
      return { label: 'Disabled', cls: 'bg-amber-100 text-amber-700' }
    case 'missing':
      return { label: 'Missing', cls: 'bg-red-100 text-red-700' }
    default:
      return { label: 'Unknown', cls: 'bg-slate-100 text-slate-600' }
  }
}

function exposureBadge(exposed?: boolean): { label: string; cls: string } {
  if (exposed === true) return { label: 'Publicly exposed', cls: 'bg-amber-100 text-amber-700' }
  if (exposed === false) return { label: 'Restricted', cls: 'bg-emerald-100 text-emerald-700' }
  return { label: 'Unknown', cls: 'bg-slate-100 text-slate-600' }
}
</script>

<template>
  <div class="space-y-6">
    <section
      aria-labelledby="server-overview"
      class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
    >
      <div class="mb-5 flex items-center justify-between gap-4">
        <h3 id="server-overview" class="font-semibold text-slate-800">Overview</h3>
        <span class="rounded-full px-2.5 py-1 text-xs font-medium" :class="status.cls">{{
          status.label
        }}</span>
      </div>
      <dl class="grid gap-5 text-sm sm:grid-cols-2 xl:grid-cols-3">
        <div>
          <dt class="text-slate-500">Hostname / IP</dt>
          <dd class="mt-1 break-all font-mono text-slate-800">{{ server.hostname }}</dd>
        </div>
        <div>
          <dt class="text-slate-500">Caddy version</dt>
          <dd class="mt-1 font-mono text-slate-800">{{ server.caddy_version || '—' }}</dd>
        </div>
        <div>
          <dt class="text-slate-500">
            {{ server.is_local ? 'Controller version' : 'Agent version' }}
          </dt>
          <dd class="mt-1 font-mono text-slate-800">
            {{ (server.is_local ? server.controller_version : server.agent_version) || '—' }}
          </dd>
        </div>
        <div>
          <dt class="text-slate-500">
            {{ server.is_local ? 'Controller uptime' : 'Agent uptime' }}
          </dt>
          <dd class="mt-1 text-slate-800">{{ uptime }}</dd>
        </div>
        <div>
          <dt class="text-slate-500">Active routes</dt>
          <dd class="mt-1 text-slate-800">
            {{
              server.active_routes > 0 || server.online || server.is_local
                ? server.active_routes
                : '—'
            }}
          </dd>
        </div>
        <div>
          <dt class="text-slate-500">Last seen</dt>
          <dd class="mt-1 text-slate-800">
            {{ server.last_seen_at ? server.last_seen_at.slice(0, 16).replace('T', ' ') : '—' }}
          </dd>
        </div>
      </dl>
    </section>

    <section
      aria-labelledby="server-security"
      class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
    >
      <h3 id="server-security" class="mb-4 font-semibold text-slate-800">Host security</h3>
      <dl class="grid gap-5 text-sm sm:grid-cols-2 xl:grid-cols-4">
        <div>
          <dt class="text-slate-500">CrowdSec</dt>
          <dd class="mt-1">
            <span
              class="inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium"
              :class="serviceBadge(server.host_security?.crowdsec).cls"
            >
              {{ serviceBadge(server.host_security?.crowdsec).label }}
            </span>
          </dd>
        </div>
        <div>
          <dt class="text-slate-500">UFW firewall</dt>
          <dd class="mt-1">
            <span
              class="inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium"
              :class="serviceBadge(server.host_security?.ufw).cls"
            >
              {{ serviceBadge(server.host_security?.ufw).label }}
            </span>
          </dd>
        </div>
        <div>
          <dt class="text-slate-500">SSH exposure</dt>
          <dd class="mt-1">
            <span
              class="inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium"
              :class="exposureBadge(server.host_security?.ssh_exposed).cls"
            >
              {{ exposureBadge(server.host_security?.ssh_exposed).label }}
            </span>
          </dd>
        </div>
        <div v-if="server.is_local || server.host_security?.controller_exposed !== undefined">
          <dt class="text-slate-500">Controller UI exposure</dt>
          <dd class="mt-1">
            <span
              class="inline-flex rounded-full px-2.5 py-0.5 text-xs font-medium"
              :class="exposureBadge(server.host_security?.controller_exposed).cls"
            >
              {{ exposureBadge(server.host_security?.controller_exposed).label }}
            </span>
          </dd>
        </div>
      </dl>
    </section>

    <div class="grid gap-6 lg:grid-cols-2">
      <section
        aria-labelledby="server-http"
        class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <h3 id="server-http" class="font-semibold text-slate-800">HTTP protocol</h3>
        <p class="mb-4 mt-2 text-sm text-slate-500">
          Allow HTTP/2 on this server's HTTPS listener. Changes apply to all hosts on this server.
        </p>
        <button
          type="button"
          role="switch"
          :aria-checked="server.http2_enabled"
          aria-label="HTTP/2"
          :disabled="http2Busy"
          class="inline-flex items-center gap-3 rounded-lg border border-slate-300 px-4 py-2 text-sm text-slate-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 disabled:opacity-50"
          @click="$emit('http2')"
        >
          <span
            class="h-2 w-2 rounded-full"
            :class="server.http2_enabled ? 'bg-emerald-500' : 'bg-slate-400'"
          />
          {{ http2Busy ? 'Saving…' : `HTTP/2: ${server.http2_enabled ? 'On' : 'Off'}` }}
        </button>
      </section>

      <section
        aria-labelledby="server-validation"
        class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <h3 id="server-validation" class="font-semibold text-slate-800">TLS validation</h3>
        <p class="mt-2 text-sm text-slate-700">{{ validator.label }}</p>
        <p class="mb-4 mt-1 text-sm text-slate-500">{{ validator.title }}</p>
        <button
          type="button"
          class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-indigo-600 hover:bg-indigo-50"
          @click="$emit('validation')"
        >
          TLS Validation
        </button>
      </section>

      <section
        aria-labelledby="server-access-log"
        class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <h3 id="server-access-log" class="font-semibold text-slate-800">Access log</h3>
        <p class="mb-4 mt-2 text-sm text-slate-500">
          Set size and age limits and client address masking for this server's access log.
        </p>
        <button
          type="button"
          class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-indigo-600 hover:bg-indigo-50"
          @click="$emit('accessLog')"
        >
          Access log settings
        </button>
      </section>
    </div>

    <template v-if="!server.is_local">
      <section
        aria-labelledby="server-connection"
        class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <div class="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h3 id="server-connection" class="font-semibold text-slate-800">Connection settings</h3>
            <p class="mt-2 text-sm text-slate-500">
              {{
                server.deployment_type === 'manual'
                  ? 'Manually enrolled agent'
                  : `${server.deployment_type === 'docker' ? 'Docker' : 'Systemd'} deployment`
              }}
            </p>
            <p
              v-if="server.deployment_type !== 'manual'"
              class="mt-1 break-all font-mono text-sm text-slate-700"
            >
              {{ server.ssh_user }}@{{ server.hostname }}:{{ server.ssh_port }}
            </p>
          </div>
          <button
            type="button"
            class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-indigo-600 hover:bg-indigo-50"
            @click="$emit('edit')"
          >
            Edit Server
          </button>
        </div>
      </section>

      <section
        aria-labelledby="server-maintenance"
        class="rounded-xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <h3 id="server-maintenance" class="mb-5 font-semibold text-slate-800">Agent maintenance</h3>
        <div class="space-y-5">
          <div class="flex flex-wrap items-center justify-between gap-4">
            <div>
              <p class="text-sm font-medium text-slate-700">Synchronize configuration</p>
              <p class="mt-1 text-sm text-slate-500">
                Push the current configuration to the agent. Check configuration status for
                application.
              </p>
            </div>
            <button
              type="button"
              :disabled="!server.online || resyncing"
              :title="
                server.online ? 'Push current config to agent' : 'Agent must be online to resync'
              "
              class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-indigo-600 hover:bg-indigo-50 disabled:opacity-50"
              @click="$emit('sync')"
            >
              {{ resyncing ? 'Syncing…' : syncAccepted ? 'Sync requested' : 'Re-sync' }}
            </button>
          </div>
          <div
            class="flex flex-wrap items-center justify-between gap-4 border-t border-slate-100 pt-5"
          >
            <div>
              <p class="text-sm font-medium text-slate-700">Agent enrollment</p>
              <p class="mt-1 text-sm text-slate-500">
                Generate a new enrollment credential. Rotation disconnects the current agent.
              </p>
            </div>
            <button
              type="button"
              class="rounded-lg border border-slate-300 px-4 py-2 text-sm text-indigo-600 hover:bg-indigo-50"
              @click="$emit('enroll')"
            >
              Rotate enrollment
            </button>
          </div>
          <div
            v-if="server.deployment_type !== 'manual'"
            class="flex flex-wrap items-center justify-between gap-4 border-t border-slate-100 pt-5"
          >
            <div>
              <p class="text-sm font-medium text-slate-700">Redeploy agent</p>
              <p class="mt-1 text-sm text-slate-500">
                Run SSH provisioning again using the saved connection settings.
              </p>
            </div>
            <button
              type="button"
              class="rounded-lg border border-amber-300 px-4 py-2 text-sm text-amber-700 hover:bg-amber-50"
              @click="$emit('redeploy')"
            >
              Redeploy
            </button>
          </div>
        </div>
      </section>

      <section
        aria-labelledby="server-remove"
        class="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-red-200 bg-white p-6"
      >
        <div>
          <h3 id="server-remove" class="font-semibold text-slate-800">Remove server</h3>
          <p class="mt-2 text-sm text-slate-500">
            Disconnect the agent and remove its server record.
          </p>
        </div>
        <button
          type="button"
          class="rounded-lg border border-red-300 px-4 py-2 text-sm text-red-600 hover:bg-red-50"
          @click="$emit('remove')"
        >
          Remove Server
        </button>
      </section>
    </template>
  </div>
</template>
