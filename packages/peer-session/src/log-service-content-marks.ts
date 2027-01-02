import { type ContentMark, ContentState, decodeRecord } from './log-session-storage.js'
import type { CasNode } from '@chronolog/records'

export const NO_CONTENT: ContentMark = [ContentState.NONE, 0, 0]

/** Whether a log has the node and everything under it. While some node is `lost`, only a leaf shows that by itself. */
export const lostIn = (raw: Uint8Array | null): ReadonlySet<string> => new Set(raw === null ? [] : decodeRecord<readonly string[]>(raw))

export const heldWhole = (state: number, hash: string, lost: ReadonlySet<string>): boolean =>
  state >= (lost.size === 0 ? ContentState.WHOLE : ContentState.LEAF) && !lost.has(hash)

/** Nodes read together while content is dropped. */
export const CONTENT_DROP_PARALLEL = 32

export type NodeRead = CasNode
