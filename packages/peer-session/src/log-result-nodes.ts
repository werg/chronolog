import { declaredContent } from './log-programs.js'
import type { SignedFact } from '@chronolog/kernel'
import { casNodeHashMatches, contentResourceHashes, decodeCasNode, encodeCasNode, type ContentAddressedStore } from '@chronolog/records'

// Live evidence & small CoW diffs (e.g. interactive Wasm/CPython step pages) riding inline over
// WebRTC PeerFactLink (well within PEER_FACT_MAX_MESSAGE_BYTES = 1 MiB).
export const RESULT_BYTES = 512 * 1024
export const RESULT_COUNT = 192
/** Bounds for inline public CAS diffs riding on a live `$log` change notice (fits inside signal frame budget). */
export const NOTICE_RESULT_BYTES = 40 * 1024
export const NOTICE_RESULT_COUNT = 32
export interface ResultNode { readonly hash: string; readonly bytes: Uint8Array }

export function resultRoots(facts: readonly SignedFact[], limit = RESULT_COUNT): string[] {
  const roots = new Set<string>()
  for (const fact of facts) {
    if (fact.label !== 'public') continue
    for (const part of fact.parts) {
      if (part.kind !== 'assertion' || part.relation !== 'claim' || part.tuple[0] !== 'execution') continue
      for (const hash of contentResourceHashes([part.tuple[2], part.tuple[7]])) {
        roots.add(hash)
        if (roots.size === limit) return [...roots]
      }
    }
  }
  return [...roots]
}

// The same declarations govern local reads, peer transfer and historical publication.
function publicRoots(facts: readonly SignedFact[], limit = RESULT_COUNT): string[] {
  const roots = new Set<string>()
  for (const fact of facts) {
    if (fact.label !== 'public') continue
    for (const hash of declaredContent(fact)) {
      roots.add(hash)
      if (roots.size === limit) return [...roots]
    }
  }
  return [...roots]
}

export interface PackResultsOptions {
  /** Subtrees the receiver is already known to hold: skipped without traversing their children. */
  readonly skip?: ReadonlySet<string>
  readonly maxNodes?: number
}

/**
 * BFS-pack newly created public CAS nodes reachable from `facts` up to `budget` bytes and `maxNodes`.
 * Pruning subtrees in `options.skip` lets CoW Merkle diffs of arbitrary depth (VFS edits, dirty
 * Wasm RAM pages, app checkpoints) ride inline with the fact in zero extra round-trips.
 */
export function packResults(
  cas: ContentAddressedStore,
  facts: readonly SignedFact[],
  budget: number,
  options: PackResultsOptions = {},
): ResultNode[] {
  const maxNodes = Math.min(RESULT_COUNT, options.maxNodes ?? RESULT_COUNT)
  const skip = options.skip
  const roots = publicRoots(facts, maxNodes)
  const queue: string[] = []
  const seen = new Set<string>()
  for (const hash of roots) {
    if (skip?.has(hash) || seen.has(hash)) continue
    seen.add(hash)
    queue.push(hash)
  }
  const out: ResultNode[] = []
  let left = Math.min(RESULT_BYTES, budget)
  for (let at = 0; at < queue.length && left > 0 && out.length < maxNodes; at++) {
    const hash = queue[at]!
    const node = cas.getSyncView(hash, 'public')
    if (!node || node.bytes.length > left) continue
    const bytes = encodeCasNode(node.bytes, node.links)
    if (bytes.length > left) continue
    out.push({ hash, bytes })
    left -= bytes.length
    for (const child of node.links) {
      if (seen.size >= maxNodes * 4) break
      if (skip?.has(child) || seen.has(child)) continue
      seen.add(child)
      queue.push(child)
    }
  }
  return out
}

/**
 * Pack public CAS nodes reachable from `facts` out of an in-memory map of freshly-ingested plain
 * encoded CAS nodes (used by `LogService` to attach inline diffs to `$log` notices with zero extra store reads).
 */
export function packResultsFromNodes(
  facts: readonly SignedFact[],
  available: ReadonlyMap<string, Uint8Array>,
  budget = NOTICE_RESULT_BYTES,
  maxNodes = NOTICE_RESULT_COUNT,
): ResultNode[] {
  if (available.size === 0 || budget <= 0 || maxNodes <= 0) return []
  const limit = Math.min(RESULT_COUNT, maxNodes)
  const roots = publicRoots(facts, limit)
  const queue: string[] = []
  const seen = new Set<string>()
  for (const hash of roots) {
    if (!available.has(hash) || seen.has(hash)) continue
    seen.add(hash)
    queue.push(hash)
  }
  const out: ResultNode[] = []
  let left = Math.min(RESULT_BYTES, budget)
  for (let at = 0; at < queue.length && left > 0 && out.length < limit; at++) {
    const hash = queue[at]!
    const bytes = available.get(hash)
    if (!bytes || bytes.byteLength > left) continue
    let links: readonly string[]
    try { links = decodeCasNode(bytes).links } catch { continue }
    out.push({ hash, bytes })
    left -= bytes.byteLength
    for (const child of links) {
      if (seen.size >= limit * 4) break
      if (!available.has(child) || seen.has(child)) continue
      seen.add(child)
      queue.push(child)
    }
  }
  return out
}

// Only newly admitted facts authorize these hints. A bad or omitted hint cannot
// invalidate a signed fact, create a new root, or bypass the usual claim policy.
export async function takeResults(
  cas: ContentAddressedStore,
  facts: readonly SignedFact[],
  nodes: readonly ResultNode[],
  maxBytes = RESULT_BYTES,
  maxNodes = RESULT_COUNT,
): Promise<void> {
  const limit = Math.min(RESULT_COUNT, maxNodes)
  const allowed = new Set(publicRoots(facts, limit))
  const verified = []
  let left = Math.min(RESULT_BYTES, maxBytes)
  for (const { hash, bytes } of nodes.slice(0, limit)) {
    if (!(bytes instanceof Uint8Array)) continue
    left -= bytes.length
    if (left < 0) break
    if (!allowed.delete(hash) || !casNodeHashMatches(hash, bytes)) continue
    let node
    try { node = decodeCasNode(bytes) } catch { continue }
    if (node.bytes.length > cas.maxChunkBytes || node.links.some((v, i) => i > 0 && node.links[i - 1]! >= v)) continue
    for (const child of node.links) allowed.add(child)
    if (!cas.getSyncView(hash, 'public')) verified.push({ hash, bytes, partition: 'public' as const })
  }
  if (verified.length) await cas.putManyVerified(verified)
}
