import { onUnmounted, ref } from 'vue'
import type { AccessLogQuery, AccessLogRow, AccessLogState, AccessLogView } from '@/api/accessLogs'

/** How often live tail asks for new rows (decision D2). */
export const TAIL_INTERVAL_MS = 2_000
/** Live tail stops by itself after this long (AC 14). */
export const TAIL_LIMIT_MS = 10 * 60 * 1000
export const PAGE_SIZE = 100

type Fetch = (query: AccessLogQuery) => Promise<AccessLogView>

// Paging and live tail over one access-log source. The page decides which
// source (a server or a host); this keeps the cursors, the rows and the
// tail timers, and stops them when the page goes away.
export function useAccessLog() {
  const rows = ref<AccessLogRow[]>([])
  const state = ref<AccessLogState | ''>('')
  const maskClientIP = ref(false)
  const logQueueStats = ref({ requests_refused: 0, responses_dropped: 0 })
  const loggingEnabled = ref<boolean | undefined>(undefined)
  const older = ref('')
  const loading = ref(false)
  const loadingOlder = ref(false)
  const failed = ref(false)
  const tailing = ref(false)
  const tailExpired = ref(false)

  let fetchView: Fetch | null = null
  let newer = ''
  let generation = 0
  let polling = false
  let tailTimer: ReturnType<typeof setInterval> | undefined
  let tailLimit: ReturnType<typeof setTimeout> | undefined

  function apply(view: AccessLogView) {
    state.value = view.state
    maskClientIP.value = view.mask_client_ip
    logQueueStats.value = view.log_queue_stats ?? { requests_refused: 0, responses_dropped: 0 }
    loggingEnabled.value = view.logging_enabled
    if (view.state !== 'ok') {
      rows.value = []
      older.value = ''
      newer = ''
      stopTail()
    }
  }

  async function load(source: Fetch) {
    fetchView = source
    stopTail()
    tailExpired.value = false
    const current = ++generation
    loading.value = true
    failed.value = false
    rows.value = []
    older.value = ''
    newer = ''
    state.value = ''
    logQueueStats.value = { requests_refused: 0, responses_dropped: 0 }
    try {
      const view = await source({ limit: PAGE_SIZE })
      if (current !== generation) return
      apply(view)
      if (view.state === 'ok') {
        rows.value = view.rows ?? []
        older.value = view.older ?? ''
        newer = view.newer ?? ''
      }
    } catch {
      if (current === generation) failed.value = true
    } finally {
      if (current === generation) loading.value = false
    }
  }

  async function loadOlder() {
    if (!fetchView || !older.value || loadingOlder.value) return
    const current = generation
    loadingOlder.value = true
    try {
      const view = await fetchView({ before: older.value, limit: PAGE_SIZE })
      if (current !== generation) return
      apply(view)
      if (view.state === 'ok') {
        rows.value = [...rows.value, ...(view.rows ?? [])]
        older.value = view.older ?? ''
      }
    } catch {
      if (current === generation) {
        rows.value = []
        failed.value = true
      }
    } finally {
      if (current === generation) loadingOlder.value = false
    }
  }

  // One tail poll: rows after the newest one shown, oldest first from the
  // server, shown newest first.
  async function poll() {
    if (!fetchView || polling) return
    const current = generation
    polling = true
    try {
      const view = await fetchView(
        newer ? { after: newer, limit: PAGE_SIZE } : { limit: PAGE_SIZE }
      )
      if (current !== generation || !tailing.value) return
      apply(view)
      if (view.state !== 'ok') return
      const fresh = view.rows ?? []
      if (newer) {
        rows.value = [...[...fresh].reverse(), ...rows.value]
      } else {
        rows.value = fresh
        older.value = view.older ?? ''
      }
      if (view.newer) newer = view.newer
    } catch {
      if (current === generation) {
        stopTail()
        rows.value = []
        failed.value = true
      }
    } finally {
      polling = false
    }
  }

  function startTail() {
    if (tailing.value || state.value !== 'ok') return
    tailing.value = true
    tailExpired.value = false
    tailTimer = setInterval(() => void poll(), TAIL_INTERVAL_MS)
    tailLimit = setTimeout(() => {
      stopTail()
      tailExpired.value = true
    }, TAIL_LIMIT_MS)
  }

  function stopTail() {
    tailing.value = false
    clearInterval(tailTimer)
    clearTimeout(tailLimit)
    tailTimer = undefined
    tailLimit = undefined
  }

  function toggleTail() {
    if (tailing.value) stopTail()
    else startTail()
  }

  onUnmounted(() => {
    generation++
    stopTail()
  })

  return {
    rows,
    state,
    maskClientIP,
    logQueueStats,
    loggingEnabled,
    older,
    loading,
    loadingOlder,
    failed,
    tailing,
    tailExpired,
    load,
    loadOlder,
    toggleTail,
    stopTail,
    reload: () => fetchView && load(fetchView),
  }
}
