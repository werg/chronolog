import { claimsIn, sealedClaim } from '@chronolog/derivations'
import { declaredContent } from './log-programs.js'
import type { LogEntry } from '@chronolog/kernel'
import { casNodeHashMatches, contentResourceHashes, decodeCasNode, encodeCasNode, type ContentAddressedStore } from '@chronolog/records'

// Live evidence & small CoW diffs (e.g. interactive Wasm/CPython step pages) riding inline over
// WebRTC PeerFactLink (well within PEER_FACT_MAX_MESSAGE_BYTES = 1 MiB).
export const RESULT_BYTES = 512 * 1024
export const RESULT_COUNT = 192
/** Bounds for inline public CAS diffs riding on a live `$log` change notice (fits inside signal frame budget). */
export const NOTICE_RESULT_BYTES = 40 * 1024
export const NOTICE_RESULT_COUNT = 32
export interface ResultNode { readonly hash: string; readonly bytes: Uint8Array }

/**
 * What the claims of an entry name, by the hashes it lies under for whoever may read the entry: outputs, read sets and advice, in a private domain the sealed
 * copies. It comes when it comes. Whoever looks for it and finds nothing runs the step.
 */
export function claimedContent(entry: LogEntry, label: string): readonly string[] {
  return label === 'public' ? contentResourceHashes(claimsIn(entry).map(({ outputRoot, context }) => [outputRoot, context])) : claimsIn(entry).flatMap(({ context }) => sealedClaim((context as { readonly sealed?: unknown } | null)?.sealed) ?? [])
}

/** Before an entry made here is kept and given to anybody: all content that it names, its claims too, is stored here. Throws `CONTENT_NOT_STORED` where that fails. */
export async function assertNamedStored(cas: Pick<ContentAddressedStore, 'storing' | 'assertStored'>, entry: LogEntry): Promise<void> {
  if (cas.storing) await cas.assertStored([...declaredContent(entry, 'public'), ...claimedContent(entry, 'public')])
}

// All of these take entries of public domains only.

export function resultRoots(entries: readonly LogEntry[], limit = RESULT_COUNT): string[] {
  const roots = new Set<string>()
  for (const entry of entries) {
    for (const { kind, outputRoot, context } of claimsIn(entry)) {
      if (kind !== 'execution') continue
      for (const hash of contentResourceHashes([outputRoot, context])) {
        roots.add(hash)
        if (roots.size === limit) return [...roots]
      }
    }
  }
  return [...roots]
}

// The same declarations govern local reads, peer transfer and historical publication.
function publicRoots(entries: readonly LogEntry[], limit = RESULT_COUNT): string[] {
  const roots = new Set<string>()
  for (const entry of entries) {
    for (const hash of [...declaredContent(entry, 'public'), ...resultRoots([entry], limit)]) {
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
 * BFS-pack newly created public CAS nodes reachable from `entries` up to `budget` bytes and `maxNodes`.
 * Execution-claim roots (`readsRoot`, `outputRoot`) include only themselves and direct leaf children
 * (`links.length === 0`) so interior process checkpoints and Wasm memory trees are never pushed
 * unsolicited into passive lazy replicas. Non-claim declared content (VFS edits, app scenes) still
 * traverses small CoW diffs in zero extra round-trips.
 */
export function packResults(
  cas: ContentAddressedStore,
  entries: readonly LogEntry[],
  budget: number,
  options: PackResultsOptions = {},
): ResultNode[] {
  const maxNodes = Math.min(RESULT_COUNT, options.maxNodes ?? RESULT_COUNT)
  const skip = options.skip
  const claimRoots = new Set(resultRoots(entries, maxNodes))
  const roots = publicRoots(entries, maxNodes)
  const nonClaimRoots = new Set(roots.filter(h => !claimRoots.has(h)))
  const claimLeafOnly = new Set<string>()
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
    const leafOnly = claimLeafOnly.has(hash)
    if (leafOnly && node.links.length > 0) continue
    const bytes = encodeCasNode(node.bytes, node.links)
    if (bytes.length > left) continue
    out.push({ hash, bytes })
    left -= bytes.length
    if (leafOnly) continue
    const fromClaim = claimRoots.has(hash) && !nonClaimRoots.has(hash)
    for (const child of node.links) {
      if (seen.size >= maxNodes * 4) break
      if (skip?.has(child) || seen.has(child)) continue
      if (fromClaim) {
        if (!nonClaimRoots.has(child)) claimLeafOnly.add(child)
      } else {
        claimLeafOnly.delete(child)
      }
      seen.add(child)
      queue.push(child)
    }
  }
  return out
}

/**
 * Pack public CAS nodes reachable from `entries` out of an in-memory map of freshly-ingested plain
 * encoded CAS nodes (used by `LogService` to attach inline diffs to `$log` notices with zero extra store reads).
 */
export function packResultsFromNodes(
  entries: readonly LogEntry[],
  available: ReadonlyMap<string, Uint8Array>,
  budget = NOTICE_RESULT_BYTES,
  maxNodes = NOTICE_RESULT_COUNT,
): ResultNode[] {
  if (available.size === 0 || budget <= 0 || maxNodes <= 0) return []
  const limit = Math.min(RESULT_COUNT, maxNodes)
  const claimRoots = new Set(resultRoots(entries, limit))
  const roots = publicRoots(entries, limit)
  const nonClaimRoots = new Set(roots.filter(h => !claimRoots.has(h)))
  const claimLeafOnly = new Set<string>()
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
    const leafOnly = claimLeafOnly.has(hash)
    if (leafOnly && links.length > 0) continue
    out.push({ hash, bytes })
    left -= bytes.byteLength
    if (leafOnly) continue
    const fromClaim = claimRoots.has(hash) && !nonClaimRoots.has(hash)
    for (const child of links) {
      if (seen.size >= limit * 4) break
      if (!available.has(child) || seen.has(child)) continue
      if (fromClaim) {
        if (!nonClaimRoots.has(child)) claimLeafOnly.add(child)
      } else {
        claimLeafOnly.delete(child)
      }
      seen.add(child)
      queue.push(child)
    }
  }
  return out
}

// Only newly admitted entries authorize these hints. A bad or omitted hint cannot
// invalidate a signed entry, create a new root, or bypass the usual claim policy.
export async function takeResults(
  cas: ContentAddressedStore,
  entries: readonly LogEntry[],
  nodes: readonly ResultNode[],
  maxBytes = RESULT_BYTES,
  maxNodes = RESULT_COUNT,
): Promise<void> {
  const limit = Math.min(RESULT_COUNT, maxNodes)
  const claimRoots = new Set(resultRoots(entries, limit))
  const roots = publicRoots(entries, limit)
  const nonClaimRoots = new Set(roots.filter(h => !claimRoots.has(h)))
  const allowed = new Set(roots)
  const claimLeafOnly = new Set<string>()
  const verified: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
  let left = Math.min(RESULT_BYTES, maxBytes)
  for (const { hash, bytes } of nodes.slice(0, limit)) {
    if (!(bytes instanceof Uint8Array)) continue
    left -= bytes.length
    if (left < 0) break
    if (!allowed.delete(hash) || !casNodeHashMatches(hash, bytes)) continue
    let node
    try { node = decodeCasNode(bytes) } catch { continue }
    if (node.bytes.length > cas.maxChunkBytes || node.links.some((v, i) => i > 0 && node.links[i - 1]! >= v)) continue
    const leafOnly = claimLeafOnly.has(hash)
    if (leafOnly && node.links.length > 0) continue
    if (!leafOnly) {
      const fromClaim = claimRoots.has(hash) && !nonClaimRoots.has(hash)
      for (const child of node.links) {
        if (fromClaim) {
          if (!nonClaimRoots.has(child)) {
            claimLeafOnly.add(child)
            allowed.add(child)
          }
        } else {
          claimLeafOnly.delete(child)
          allowed.add(child)
        }
      }
    }
    if (!cas.getSyncView(hash, 'public')) verified.push({ hash, bytes, partition: 'public' as const })
  }
  if (verified.length) await cas.putManyVerified(verified)
}
