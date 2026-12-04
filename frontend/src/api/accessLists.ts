import axios from 'axios'
import type { AccessList, AccessMatchMode } from '@/types'
import client from './client'
import { createResourceClient } from './resourceClient'

export interface AccessListClientInput {
  address: string
  directive: 'allow' | 'deny'
  sort_order: number
}

export interface CreateAccessListInput {
  name: string
  match_mode: AccessMatchMode
  clients: AccessListClientInput[]
}

export interface AccessListProvider {
  id: string
  name: string
  snapshot_count: number
  snapshot_as_of: string
}

export interface AccessListFeedPreview {
  kind: 'provider' | 'url'
  ref: string
  directive: 'allow' | 'deny'
  as_of: string
  ranges: string[]
  added: string[]
  removed: string[]
  count: number
}

export interface FeedPreviewInput {
  kind: 'provider' | 'url'
  ref: string
  directive: 'allow' | 'deny'
  use_snapshot: boolean
  feed_id?: number
}

export interface SaveFeedInput {
  kind: 'provider' | 'url'
  ref: string
  directive: 'allow' | 'deny'
  as_of: string
  ranges: string[]
}

const api = createResourceClient<AccessList, CreateAccessListInput>('/access-lists')

export const listAccessLists = api.list
export const getAccessList = api.get
export const createAccessList = api.create
export const updateAccessList = api.update
export const deleteAccessList = api.delete

export async function listAccessListProviders(): Promise<AccessListProvider[]> {
  const { data } = await client.get<AccessListProvider[]>('/access-lists/providers')
  return data
}

export async function previewAccessListFeed(input: FeedPreviewInput): Promise<AccessListFeedPreview> {
  const { data } = await client.post<AccessListFeedPreview>('/access-lists/feed-preview', input)
  return data
}

export async function refreshAccessListFeed(listID: number, feedID: number): Promise<AccessListFeedPreview> {
  const { data } = await client.post<AccessListFeedPreview>(`/access-lists/${listID}/feeds/${feedID}/refresh`)
  return data
}

export async function createAccessListFeed(listID: number, input: SaveFeedInput): Promise<AccessList> {
  const { data } = await client.post<AccessList>(`/access-lists/${listID}/feeds`, input)
  return data
}

export async function updateAccessListFeed(listID: number, feedID: number, input: SaveFeedInput): Promise<AccessList> {
  const { data } = await client.put<AccessList>(`/access-lists/${listID}/feeds/${feedID}`, input)
  return data
}

export async function deleteAccessListFeed(listID: number, feedID: number): Promise<void> {
  await client.delete(`/access-lists/${listID}/feeds/${feedID}`)
}

// committedAccessList reads a write that reached the database but did not apply
// to Caddy. The editor keeps going so a later feed is not dropped.
export function committedAccessList(error: unknown): { list: AccessList; message: string } | null {
  if (!axios.isAxiosError(error) || error.response?.status !== 502) return null
  const data = error.response.data as { saved?: boolean; error?: string; access_list?: AccessList } | undefined
  if (data?.saved !== true || data.access_list == null) return null
  return {
    list: data.access_list,
    message: data.error ?? 'Configuration saved, but it has not applied.',
  }
}
