<script setup lang="ts">
import { computed } from 'vue'
import type { AccessLogHostKind } from '@/api/accessLogs'
import { useAuthStore } from '@/stores/auth'

// Row link to a host's access log. Admins only; hosts without an access log
// (TLS passthrough) pass available=false and get no link.
const props = withDefaults(
  defineProps<{ kind: AccessLogHostKind; hostId: number; available?: boolean }>(),
  { available: true }
)
const auth = useAuthStore()
const to = computed(() => ({ name: 'access-logs', query: { [props.kind]: String(props.hostId) } }))
</script>

<template>
  <RouterLink
    v-if="auth.isAdmin && available"
    :to="to"
    class="rounded px-2 py-1 text-xs text-indigo-600 hover:bg-indigo-50"
  >
    Access log
  </RouterLink>
</template>
