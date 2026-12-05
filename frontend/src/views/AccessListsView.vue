<script setup lang="ts">
import { reactive, ref, onMounted } from 'vue'
import type { AccessList, AccessListClient, AccessListFeed, AccessMatchMode } from '@/types'
import {
  listAccessLists,
  getAccessList,
  createAccessList,
  updateAccessList,
  deleteAccessList,
  listAccessListProviders,
  previewAccessListFeed,
  createAccessListFeed,
  updateAccessListFeed,
  deleteAccessListFeed,
  committedAccessList,
  type AccessListProvider,
  type AccessListFeedPreview,
  type CreateAccessListInput,
  type SaveFeedInput,
} from '@/api/accessLists'
import DeleteConfirmDialog from '@/components/DeleteConfirmDialog.vue'
import { useResourceList } from '@/composables/useResourceList'
import { errorMessage } from '@/utils/errors'

const {
  items: lists,
  loading,
  loadError: error,
  load: fetchLists,
  showModal,
  editingId,
  modalMode,
  saving,
  saveError,
  openCreate: baseOpenCreate,
  openEdit: baseOpenEdit,
  closeModal,
  showDeleteConfirm,
  deleting,
  deleteError,
  confirmDelete,
  doDelete,
  upsert,
} = useResourceList<AccessList>({
  list: listAccessLists,
  delete: deleteAccessList,
  itemNoun: 'access list',
})

interface ClientRow {
  address: string
  directive: 'allow' | 'deny'
  sort_order: number
}

interface FeedDraft {
  key: string
  id?: number
  kind: 'provider' | 'url'
  ref: string
  directive: 'allow' | 'deny'
  as_of: string
  range_count: number
  ranges?: string[]
  added: number
  removedCount: number
  dirty: boolean
  removed: boolean
}

const defaultForm = () => ({
  name: '',
  match_mode: 'client' as AccessMatchMode,
  clients: [] as ClientRow[],
  feeds: [] as FeedDraft[],
})
const form = reactive(defaultForm())
const providers = ref<AccessListProvider[]>([])
const presetId = ref('')
const urlRef = ref('')
const urlDirective = ref<'allow' | 'deny'>('deny')
const feedError = ref('')
const feedBusy = ref(false)
const peerLockoutAck = ref(false)

onMounted(async () => {
  await fetchLists()
  try {
    providers.value = await listAccessListProviders()
  } catch {
    providers.value = []
  }
})

function draftFromFeed(feed: AccessListFeed): FeedDraft {
  return {
    key: `feed-${feed.id}`,
    id: feed.id,
    kind: feed.kind,
    ref: feed.ref,
    directive: feed.directive,
    as_of: feed.as_of,
    range_count: feed.range_count,
    added: 0,
    removedCount: 0,
    dirty: false,
    removed: false,
  }
}

function openCreate() {
  Object.assign(form, defaultForm())
  presetId.value = ''
  urlRef.value = ''
  urlDirective.value = 'deny'
  feedError.value = ''
  peerLockoutAck.value = false
  baseOpenCreate()
}

function openEdit(al: AccessList) {
  Object.assign(form, {
    name: al.name,
    match_mode: al.match_mode || 'client',
    clients: al.clients
      ? al.clients.map((c: AccessListClient) => ({
          address: c.address,
          directive: c.directive,
          sort_order: c.sort_order,
        }))
      : [],
    feeds: (al.feeds ?? []).map(draftFromFeed),
  })
  presetId.value = ''
  urlRef.value = ''
  feedError.value = ''
  peerLockoutAck.value = false
  baseOpenEdit(al)
}

function addClient() {
  form.clients.push({ address: '', directive: 'allow', sort_order: form.clients.length })
}
function removeClient(i: number) {
  form.clients.splice(i, 1)
}

function providerName(id: string): string {
  return providers.value.find((p) => p.id === id)?.name ?? id
}

function feedSource(feed: FeedDraft): string {
  if (feed.kind === 'provider') return providerName(feed.ref)
  return feed.ref
}

function stagePreview(preview: AccessListFeedPreview) {
  form.feeds.push({
    key: `new-${Date.now()}-${form.feeds.length}`,
    kind: preview.kind,
    ref: preview.ref,
    directive: preview.directive,
    as_of: preview.as_of,
    range_count: preview.count,
    ranges: preview.ranges,
    added: preview.added.length,
    removedCount: preview.removed.length,
    dirty: true,
    removed: false,
  })
}

async function addPreset(useSnapshot: boolean) {
  feedError.value = ''
  if (!presetId.value) {
    feedError.value = 'Choose a provider.'
    return
  }
  feedBusy.value = true
  try {
    stagePreview(await previewAccessListFeed({
      kind: 'provider',
      ref: presetId.value,
      directive: 'allow',
      use_snapshot: useSnapshot,
    }))
  } catch (e: unknown) {
    feedError.value = errorMessage(e, 'Could not load the provider list')
  } finally {
    feedBusy.value = false
  }
}

async function addURL() {
  feedError.value = ''
  if (!urlRef.value.trim()) {
    feedError.value = 'Enter a list URL.'
    return
  }
  feedBusy.value = true
  try {
    stagePreview(await previewAccessListFeed({
      kind: 'url',
      ref: urlRef.value.trim(),
      directive: urlDirective.value,
      use_snapshot: false,
    }))
    urlRef.value = ''
  } catch (e: unknown) {
    feedError.value = errorMessage(e, 'Could not fetch the list URL')
  } finally {
    feedBusy.value = false
  }
}

async function refreshFeed(feed: FeedDraft) {
  feedError.value = ''
  feedBusy.value = true
  try {
    const preview = await previewAccessListFeed({
      kind: feed.kind,
      ref: feed.ref,
      directive: feed.directive,
      use_snapshot: false,
      feed_id: feed.id,
    })
    feed.as_of = preview.as_of
    feed.ref = preview.ref
    feed.range_count = preview.count
    feed.ranges = preview.ranges
    feed.added = preview.added.length
    feed.removedCount = preview.removed.length
    feed.dirty = true
  } catch (e: unknown) {
    feedError.value = errorMessage(e, 'Refresh failed')
  } finally {
    feedBusy.value = false
  }
}

function removeFeed(feed: FeedDraft) {
  if (feed.id) {
    feed.removed = true
    return
  }
  const index = form.feeds.findIndex((item) => item.key === feed.key)
  if (index >= 0) form.feeds.splice(index, 1)
}

function peerAllowLockout(): boolean {
  if (form.match_mode !== 'peer') return false
  if (form.clients.some((c) => c.directive === 'allow' && c.address.trim())) return true
  return form.feeds.some((feed) => !feed.removed && feed.directive === 'allow')
}

function listPayload(): CreateAccessListInput {
  return {
    name: form.name.trim(),
    match_mode: form.match_mode,
    clients: form.clients.filter((c) => c.address.trim()),
  }
}

function stampFeedIDs(list: AccessList) {
  for (const saved of list.feeds ?? []) {
    const draft = form.feeds.find((feed) =>
      !feed.id && !feed.removed && feed.kind === saved.kind && feed.ref === saved.ref && feed.directive === saved.directive)
    if (!draft) continue
    draft.id = saved.id
    draft.dirty = false
  }
}

function applyFailure(error: unknown, note: { message: string }): boolean {
  const committed = committedAccessList(error)
  if (!committed) return false
  note.message = committed.message
  stampFeedIDs(committed.list)
  return true
}

async function persistFeeds(listID: number): Promise<string> {
  const note = { message: '' }
  for (const feed of form.feeds) {
    if (feed.removed) {
      if (!feed.id) continue
      try {
        await deleteAccessListFeed(listID, feed.id)
      } catch (e: unknown) {
        if (!applyFailure(e, note)) throw e
      }
      continue
    }
    if (!feed.dirty) continue
    if (!feed.ranges) throw new Error('Refresh the feed before saving it.')
    const body: SaveFeedInput = {
      kind: feed.kind,
      ref: feed.ref,
      directive: feed.directive,
      as_of: feed.as_of,
      ranges: feed.ranges,
    }
    try {
      const saved = feed.id
        ? await updateAccessListFeed(listID, feed.id, body)
        : await createAccessListFeed(listID, body)
      stampFeedIDs(saved)
    } catch (e: unknown) {
      if (!applyFailure(e, note)) throw e
    }
  }
  return note.message
}

async function saveListRecord(): Promise<{ id: number; applyNote: string }> {
  if (editingId.value === null) {
    try {
      const created = await createAccessList(listPayload())
      editingId.value = created.id
      return { id: created.id, applyNote: '' }
    } catch (e: unknown) {
      const committed = committedAccessList(e)
      if (!committed) throw e
      editingId.value = committed.list.id
      return { id: committed.list.id, applyNote: committed.message }
    }
  }
  const id = editingId.value
  try {
    await updateAccessList(id, listPayload())
    return { id, applyNote: '' }
  } catch (e: unknown) {
    const committed = committedAccessList(e)
    if (!committed) throw e
    return { id, applyNote: committed.message }
  }
}

async function saveForm() {
  if (!form.name.trim()) {
    saveError.value = 'Name is required.'
    return
  }
  if (peerAllowLockout() && !peerLockoutAck.value) {
    saveError.value = 'Confirm the connection-source allow list before saving. It denies every other connection.'
    return
  }
  saving.value = true
  saveError.value = ''
  let listID = editingId.value
  try {
    const saved = await saveListRecord()
    listID = saved.id
    const feedNote = await persistFeeds(listID)
    upsert(await getAccessList(listID))
    closeModal()
    const applyNote = feedNote || saved.applyNote
    if (applyNote) error.value = applyNote
  } catch (e: unknown) {
    saveError.value = errorMessage(e, 'Save failed')
    if (listID !== null) {
      try {
        upsert(await getAccessList(listID))
      } catch {
        await fetchLists()
      }
    }
  } finally {
    saving.value = false
  }
}

function manualCount(al: AccessList): number {
  return al.clients?.length ?? 0
}
function feedCount(al: AccessList): number {
  return al.feeds?.length ?? 0
}
</script>

<template>
  <div>
    <div class="mb-6 flex items-center justify-between">
      <div>
        <h2 class="text-xl font-semibold text-slate-800">Access Lists</h2>
        <p class="mt-0.5 text-sm text-slate-500">
          Named IP allowlists and blocklists you can apply to proxy hosts.
        </p>
      </div>
      <button
        class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white shadow-sm hover:bg-indigo-500"
        @click="openCreate"
      >
        + Add Access List
      </button>
    </div>

    <div v-if="error" class="mb-4 rounded-lg bg-red-50 p-4 text-sm text-red-700">{{ error }}</div>
    <div v-if="loading" class="space-y-2">
      <div v-for="i in 3" :key="i" class="h-14 animate-pulse rounded-xl bg-slate-100" />
    </div>
    <div
      v-else-if="!loading && lists.length === 0"
      class="rounded-xl border border-dashed border-slate-300 bg-white p-16 text-center shadow-sm"
    >
      <p class="text-sm font-medium text-slate-500">No access lists configured yet.</p>
      <p class="mt-1 text-xs text-slate-400">
        Create an access list to restrict proxy hosts by IP address or CIDR range.
      </p>
    </div>
    <div v-else class="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-sm">
      <table class="w-full text-left text-sm">
        <thead class="border-b border-slate-200 bg-slate-50">
          <tr>
            <th class="px-4 py-3 font-medium text-slate-600">Name</th>
            <th class="px-4 py-3 font-medium text-slate-600">Match</th>
            <th class="px-4 py-3 font-medium text-slate-600">Rules</th>
            <th class="px-4 py-3 text-right font-medium text-slate-600">Actions</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-slate-100">
          <tr v-for="al in lists" :key="al.id" class="transition-colors hover:bg-slate-50">
            <td class="px-4 py-3 font-medium text-slate-800">{{ al.name }}</td>
            <td class="px-4 py-3 text-slate-600">
              {{ al.match_mode === 'peer' ? 'Connection source' : 'Client identity' }}
            </td>
            <td class="px-4 py-3 text-sm text-slate-600">
              <span v-if="manualCount(al) || feedCount(al)">
                {{ manualCount(al) }} manual
                <span v-if="feedCount(al)"> · {{ feedCount(al) }} feed{{ feedCount(al) === 1 ? '' : 's' }}</span>
              </span>
              <span v-else class="text-slate-400">None</span>
            </td>
            <td class="px-4 py-3 text-right">
              <div class="flex items-center justify-end gap-2">
                <button
                  class="rounded px-2 py-1 text-xs text-indigo-600 hover:bg-indigo-50"
                  @click="openEdit(al)"
                >
                  Edit
                </button>
                <button
                  class="rounded px-2 py-1 text-xs text-red-500 hover:bg-red-50"
                  @click="confirmDelete(al.id)"
                >
                  Delete
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <Teleport to="body">
      <div
        v-if="showModal"
        class="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
        @click.self="closeModal"
      >
        <div class="flex w-full max-w-xl flex-col rounded-2xl bg-white shadow-2xl">
          <div class="flex items-center justify-between border-b border-slate-200 px-6 py-4">
            <h3 class="text-base font-semibold text-slate-800">
              {{ modalMode === 'create' ? 'Add Access List' : 'Edit Access List' }}
            </h3>
            <button class="rounded-lg p-1 text-slate-400 hover:bg-slate-100" @click="closeModal">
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

          <div class="space-y-4 overflow-y-auto px-6 py-5" style="max-height: 70vh">
            <div v-if="saveError" class="rounded-lg bg-red-50 p-3 text-sm text-red-700">
              {{ saveError }}
            </div>

            <div>
              <label class="mb-1 block text-sm font-medium text-slate-700" for="access-list-name">Name</label>
              <input
                id="access-list-name"
                v-model="form.name"
                type="text"
                placeholder="Office Network"
                class="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
              />
            </div>

            <fieldset>
              <legend class="mb-2 text-sm font-medium text-slate-700">Match</legend>
              <div class="flex flex-col gap-2 text-sm text-slate-700">
                <label class="flex items-center gap-2">
                  <input v-model="form.match_mode" type="radio" value="client" />
                  Client identity
                </label>
                <label class="flex items-center gap-2">
                  <input v-model="form.match_mode" type="radio" value="peer" />
                  Connection source
                </label>
              </div>
              <p class="mt-2 text-xs text-slate-500">
                Use Connection source to lock the origin to a CDN or WAF. It matches the
                socket peer, not the visitor IP recovered from trusted proxies.
              </p>
              <div
                v-if="form.match_mode === 'peer'"
                class="mt-2 rounded-lg bg-amber-50 p-3 text-xs text-amber-800"
              >
                <p>
                  An allow rule in this mode denies every other connection. A wrong or
                  incomplete list can take the host offline, including traffic from its CDN.
                  The list does not widen itself when a feed goes stale — check the as-of date.
                </p>
                <label v-if="peerAllowLockout()" class="mt-2 flex items-start gap-2">
                  <input v-model="peerLockoutAck" type="checkbox" class="mt-0.5" />
                  <span>I understand this allow list denies every other connection.</span>
                </label>
              </div>
            </fieldset>

            <div>
              <label class="mb-2 block text-sm font-medium text-slate-700">Manual IP rules</label>
              <div v-if="form.clients.length === 0" class="mb-2 text-sm text-slate-400">
                No manual rules yet — without rules or feeds, all traffic is allowed.
              </div>
              <div class="space-y-2">
                <div v-for="(client, i) in form.clients" :key="i" class="flex items-center gap-2">
                  <select
                    v-model="client.directive"
                    class="w-24 rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                  >
                    <option value="allow">Allow</option>
                    <option value="deny">Deny</option>
                  </select>
                  <input
                    v-model="client.address"
                    type="text"
                    placeholder="192.0.2.0/24"
                    class="flex-1 rounded-lg border border-slate-300 px-3 py-1.5 font-mono text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
                  />
                  <button
                    class="rounded p-1 text-slate-400 hover:text-red-500"
                    @click="removeClient(i)"
                  >
                    <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                      <path
                        stroke-linecap="round"
                        stroke-linejoin="round"
                        stroke-width="2"
                        d="M6 18L18 6M6 6l12 12"
                      />
                    </svg>
                  </button>
                </div>
              </div>
              <button
                class="mt-3 flex items-center gap-1 text-sm text-indigo-600 hover:text-indigo-800"
                @click="addClient"
              >
                <svg class="h-4 w-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    stroke-width="2"
                    d="M12 4v16m8-8H4"
                  />
                </svg>
                Add Rule
              </button>
              <p class="mt-3 text-xs text-slate-400">
                Deny rules block matching IPs first. Allow rules create an allowlist — everything
                else is blocked. You can mix both: denied IPs are blocked even if they appear in the
                allow list.
              </p>
            </div>

            <div>
              <label class="mb-2 block text-sm font-medium text-slate-700">Feeds</label>
              <p v-if="feedError" class="mb-2 rounded-lg bg-red-50 p-3 text-sm text-red-700">{{ feedError }}</p>
              <div v-if="form.feeds.filter((feed) => !feed.removed).length === 0" class="mb-2 text-sm text-slate-400">
                No feeds. A preset or URL is previewed here and written only when you save.
              </div>
              <div class="space-y-2">
                <div
                  v-for="feed in form.feeds.filter((item) => !item.removed)"
                  :key="feed.key"
                  class="rounded-lg border border-slate-200 p-3 text-sm"
                >
                  <div class="flex items-start justify-between gap-3">
                    <div>
                      <div class="font-medium text-slate-800">{{ feedSource(feed) }}</div>
                      <div class="mt-0.5 text-xs text-slate-500">
                        {{ feed.directive }} · {{ feed.range_count }} range{{ feed.range_count === 1 ? '' : 's' }}
                        <span v-if="feed.as_of"> · as of {{ feed.as_of }}</span>
                        <span v-if="feed.dirty && feed.id"> · unsaved refresh</span>
                        <span v-if="!feed.id"> · unsaved</span>
                      </div>
                      <div v-if="feed.dirty && feed.id" class="mt-0.5 text-xs text-slate-500">
                        {{ feed.added }} added, {{ feed.removedCount }} removed
                      </div>
                    </div>
                    <div class="flex shrink-0 gap-2">
                      <button
                        type="button"
                        class="text-xs text-indigo-600 hover:underline disabled:opacity-50"
                        :disabled="feedBusy"
                        @click="refreshFeed(feed)"
                      >
                        Refresh
                      </button>
                      <button
                        type="button"
                        class="text-xs text-red-500 hover:underline"
                        @click="removeFeed(feed)"
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                </div>
              </div>

              <div class="mt-3 rounded-lg bg-slate-50 p-3">
                <p class="text-xs font-medium text-slate-600">Add from preset</p>
                <p class="mt-1 text-xs text-slate-500">CDN presets are applied as allow, for origin lockdown.</p>
                <div class="mt-2 flex flex-wrap items-center gap-2">
                  <label class="sr-only" for="feed-provider">Provider</label>
                  <select
                    id="feed-provider"
                    v-model="presetId"
                    class="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm"
                  >
                    <option value="">Choose a provider</option>
                    <option v-for="provider in providers" :key="provider.id" :value="provider.id">
                      {{ provider.name }}{{ provider.snapshot_count ? '' : ' (refresh only)' }}
                    </option>
                  </select>
                  <button
                    type="button"
                    class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                    :disabled="feedBusy || !presetId"
                    @click="addPreset(true)"
                  >
                    Use snapshot
                  </button>
                  <button
                    type="button"
                    class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                    :disabled="feedBusy || !presetId"
                    @click="addPreset(false)"
                  >
                    Refresh from source
                  </button>
                </div>
              </div>

              <div class="mt-3 rounded-lg bg-slate-50 p-3">
                <p class="text-xs font-medium text-slate-600">Add from URL</p>
                <div class="mt-2 flex flex-wrap items-center gap-2">
                  <label class="sr-only" for="feed-url">List URL</label>
                  <input
                    id="feed-url"
                    v-model="urlRef"
                    type="url"
                    placeholder="https://example.com/cidrs.txt"
                    class="min-w-0 flex-1 rounded-lg border border-slate-300 px-3 py-1.5 text-sm"
                  />
                  <select
                    v-model="urlDirective"
                    aria-label="URL feed directive"
                    class="rounded-lg border border-slate-300 bg-white px-2 py-1.5 text-sm"
                  >
                    <option value="allow">Allow</option>
                    <option value="deny">Deny</option>
                  </select>
                  <button
                    type="button"
                    class="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
                    :disabled="feedBusy"
                    @click="addURL"
                  >
                    Preview URL
                  </button>
                </div>
              </div>
            </div>
          </div>

          <div class="flex items-center justify-end gap-3 border-t border-slate-200 px-6 py-4">
            <button
              class="rounded-lg border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
              :disabled="saving"
              @click="closeModal"
            >
              Cancel
            </button>
            <button
              class="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500 disabled:opacity-50"
              :disabled="saving || feedBusy"
              @click="saveForm"
            >
              {{ saving ? 'Saving…' : modalMode === 'create' ? 'Create' : 'Save Changes' }}
            </button>
          </div>
        </div>
      </div>
    </Teleport>

    <DeleteConfirmDialog
      v-model="showDeleteConfirm"
      title="Delete Access List"
      message="Any proxy hosts using this access list will lose their IP restrictions. This cannot be undone."
      :error="deleteError"
      :busy="deleting"
      @confirm="doDelete"
    />
  </div>
</template>
