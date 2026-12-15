<script setup lang="ts">
// The per-host access-log setting, shared by the proxy, redirect and parked
// host forms.
const enabled = defineModel<boolean>({ required: true })
</script>

<template>
  <label class="flex cursor-pointer items-start gap-3 rounded-lg border border-slate-200 p-4">
    <input
      v-model="enabled"
      type="checkbox"
      class="mt-0.5 h-4 w-4 rounded border-slate-300 text-indigo-600 focus:ring-indigo-500"
    />
    <span>
      <span class="block text-sm font-medium text-slate-800">Keep an access log for this host</span>
      <span class="mt-0.5 block text-xs text-slate-500">
        Records time, host, method, path without query string, status, duration, size and client
        address on the server that handles the traffic.
      </span>
    </span>
  </label>
</template>
