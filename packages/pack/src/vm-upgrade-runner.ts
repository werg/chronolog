/**
 * On-log VM upgrade runners (docs/SOVEREIGN_UPDATES.md §7):
 *  1. Local migration derivation instantiation (`instantiateLocalMigrationDerivation`):
 *     binds an upstream `MigrationProgramSpec` to THIS log's exact pre-migration state root `S_before`.
 *  2. Pure deterministic 3-way template merge (`runDeterministicThreeWayMerge`) for diverged forks.
 *  3. CAS-pinned runtime SDK tree publisher (`publishPinnedSdkTree`) with SHA-256 + SRI hashes.
 */
import { bytesToBase64, bytesToHex, equalBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson } from '@chronolog/protocol'
import {
  casRef,
  parseCasRef,
  putBlobDag,
  putTreeDag,
  type ContentAddressedStore,
} from '@chronolog/records'

import type { instantiateLocalMigrationDerivation as instantiateMigration } from '@chronolog/peer-session'
export type { LocalMigrationDerivation } from '@chronolog/peer-session'

// The packer and its offline CLI commands also run without the optional session peer.
export async function instantiateLocalMigrationDerivation(
  ...args: Parameters<typeof instantiateMigration>
) {
  const session = await import('@chronolog/peer-session')
  return session.instantiateLocalMigrationDerivation(...args)
}

export interface MergeConflictHunk {
  readonly path: string
  readonly reason: 'content_conflict' | 'modify_delete_conflict' | 'both_added_differently'
  readonly baseText: string | null
  readonly localText: string | null
  readonly upstreamText: string | null
}

export interface ThreeWayMergeResult {
  readonly clean: boolean
  readonly mergedFiles: Readonly<Record<string, Uint8Array>>
  readonly conflicts: readonly MergeConflictHunk[]
  readonly summary: {
    readonly unchanged: number
    readonly fromLocal: number
    readonly fromUpstream: number
    readonly autoMerged: number
    readonly deleted: number
    readonly conflicted: number
  }
}

const dec = new TextDecoder('utf-8', { fatal: false })
const strict = new TextDecoder('utf-8', { fatal: true })

/** The file as UTF-8 text, or null when it is not (a binary file is never line-merged). */
function textOf(bytes: Uint8Array): string | null {
  try { return strict.decode(bytes) } catch { return null }
}

function mergeTextLines(base: string, local: string, upstream: string): { readonly ok: true; readonly text: string } | { readonly ok: false } {
  const bLines = base.split('\n')
  const lLines = local.split('\n')
  const uLines = upstream.split('\n')
  // Pure deterministic non-overlapping hunk merge (exact line alignment for equal-length prefix/suffix edits)
  let prefix = 0
  while (prefix < bLines.length && prefix < lLines.length && prefix < uLines.length && bLines[prefix] === lLines[prefix] && bLines[prefix] === uLines[prefix]) {
    prefix++
  }
  let bEnd = bLines.length, lEnd = lLines.length, uEnd = uLines.length
  while (bEnd > prefix && lEnd > prefix && uEnd > prefix && bLines[bEnd - 1] === lLines[lEnd - 1] && bLines[bEnd - 1] === uLines[uEnd - 1]) {
    bEnd--; lEnd--; uEnd--
  }
  const bMid = bLines.slice(prefix, bEnd)
  const lMid = lLines.slice(prefix, lEnd)
  const uMid = uLines.slice(prefix, uEnd)
  // Check if local only changed the start and upstream only changed the end (or vice versa) with unchanged anchor between
  const same = (a: string[], b: string[]) => a.length === b.length && a.every((v, i) => v === b[i])
  if (same(bMid, lMid)) return { ok: true, text: upstream }
  if (same(bMid, uMid)) return { ok: true, text: local }
  if (same(lMid, uMid)) return { ok: true, text: local }
  // Find a split anchor in bMid where left side changed only on one side and right side changed only on the other
  for (let split = 1; split < bMid.length; split++) {
    const anchor = bMid[split]!
    const lIdx = lMid.indexOf(anchor)
    const uIdx = uMid.indexOf(anchor)
    if (lIdx < 0 || uIdx < 0) continue
    const bLeft = bMid.slice(0, split), bRight = bMid.slice(split)
    const lLeft = lMid.slice(0, lIdx), lRight = lMid.slice(lIdx)
    const uLeft = uMid.slice(0, uIdx), uRight = uMid.slice(uIdx)
    if (same(bLeft, lLeft) && same(bRight, uRight)) {
      return { ok: true, text: [...bLines.slice(0, prefix), ...uLeft, ...lRight, ...bLines.slice(bEnd)].join('\n') }
    }
    if (same(bLeft, uLeft) && same(bRight, lRight)) {
      return { ok: true, text: [...bLines.slice(0, prefix), ...lLeft, ...uRight, ...bLines.slice(bEnd)].join('\n') }
    }
  }
  return { ok: false }
}

/**
 * Pure deterministic 3-way template merge (`base`, `local`, `upstream`):
 * - Cleanly merges disjoint file edits and non-overlapping line hunks for in-VM preview builds;
 * - Reports exact structured `MergeConflictHunk`s for coding-agent or CLI handoff on real conflicts.
 */
export function runDeterministicThreeWayMerge(params: {
  readonly baseFiles: Readonly<Record<string, Uint8Array>>
  readonly localFiles: Readonly<Record<string, Uint8Array>>
  readonly upstreamFiles: Readonly<Record<string, Uint8Array>>
}): ThreeWayMergeResult {
  const allPaths = [...new Set([
    ...Object.keys(params.baseFiles),
    ...Object.keys(params.localFiles),
    ...Object.keys(params.upstreamFiles),
  ])].sort()

  const mergedFiles: Record<string, Uint8Array> = {}
  const conflicts: MergeConflictHunk[] = []
  let unchanged = 0, fromLocal = 0, fromUpstream = 0, autoMerged = 0, deleted = 0

  for (const path of allPaths) {
    const base = params.baseFiles[path]
    const local = params.localFiles[path]
    const upstream = params.upstreamFiles[path]

    const localEqBase = base !== undefined && local !== undefined && equalBytes(base, local)
    const upEqBase = base !== undefined && upstream !== undefined && equalBytes(base, upstream)
    const localEqUp = local !== undefined && upstream !== undefined && equalBytes(local, upstream)

    if (localEqUp) {
      mergedFiles[path] = local!
      unchanged++
    } else if (local === undefined && upstream === undefined) {
      deleted++
    } else if (base === undefined) {
      if (local !== undefined && upstream === undefined) { mergedFiles[path] = local; fromLocal++ }
      else if (upstream !== undefined && local === undefined) { mergedFiles[path] = upstream; fromUpstream++ }
      else {
        conflicts.push({ path, reason: 'both_added_differently', baseText: null, localText: dec.decode(local), upstreamText: dec.decode(upstream) })
      }
    } else if (localEqBase) {
      if (upstream !== undefined) { mergedFiles[path] = upstream; fromUpstream++ }
      else deleted++
    } else if (upEqBase) {
      if (local !== undefined) { mergedFiles[path] = local; fromLocal++ }
      else deleted++
    } else if (local === undefined || upstream === undefined) {
      conflicts.push({
        path,
        reason: 'modify_delete_conflict',
        baseText: dec.decode(base),
        localText: local ? dec.decode(local) : null,
        upstreamText: upstream ? dec.decode(upstream) : null,
      })
    } else {
      // Lossy decoding would merge (and rewrite) bytes it replaced with U+FFFD: only valid UTF-8 merges
      const texts = [textOf(base), textOf(local), textOf(upstream)] as const
      const merged = texts[0] === null || texts[1] === null || texts[2] === null
        ? { ok: false } as const
        : mergeTextLines(texts[0], texts[1], texts[2])
      if (merged.ok) {
        mergedFiles[path] = utf8(merged.text)
        autoMerged++
      } else {
        conflicts.push({
          path,
          reason: 'content_conflict',
          baseText: dec.decode(base),
          localText: dec.decode(local),
          upstreamText: dec.decode(upstream),
        })
      }
    }
  }

  return {
    clean: conflicts.length === 0,
    mergedFiles,
    conflicts,
    summary: { unchanged, fromLocal, fromUpstream, autoMerged, deleted, conflicted: conflicts.length },
  }
}

export interface PinnedSdkEntry {
  readonly path: string
  readonly sha256: string
  readonly integrity: string
  readonly blobRef: string
  readonly size: number
}

export interface PinnedSdkTree {
  readonly manifestRef: string
  readonly treeRoot: string
  readonly importMap: Readonly<Record<string, string>>
  readonly integrity: Readonly<Record<string, string>>
  readonly files: readonly PinnedSdkEntry[]
}

/**
 * Publish immutable browser runtime SDK ES modules (`/_tendril/sdk/*`) into a `chronolog-tree/v1`
 * DAG with SHA-256 and SRI `sha256-...` integrity attributes (docs/SOVEREIGN_UPDATES.md §7.4).
 */
export async function publishPinnedSdkTree(
  cas: ContentAddressedStore,
  files: Readonly<Record<string, Uint8Array>>,
  options: { readonly baseUrl?: string; readonly specifiers?: Readonly<Record<string, string>> } = {},
): Promise<PinnedSdkTree> {
  const baseUrl = (options.baseUrl ?? '/_tendril/sdk').replace(/\/+$/u, '')
  const pinnedFiles: PinnedSdkEntry[] = []
  const integrity: Record<string, string> = {}

  const storedTree = await putTreeDag(cas, files, 'public')
  const treeRoot = storedTree.ref
  for (const path of Object.keys(files).sort()) {
    const bytes = files[path]!
    const digest = sha256Sync(bytes)
    const sha256 = bytesToHex(digest)
    const sri = `sha256-${bytesToBase64(digest)}`
    const blobRef = storedTree.tree.entries[path] ?? casRef((await putBlobDag(cas, bytes, 'public')).hash)
    const url = `${baseUrl}/${path.replace(/^\/+/u, '')}`
    integrity[url] = sri
    pinnedFiles.push({ path, sha256, integrity: sri, blobRef, size: bytes.byteLength })
  }

  const importMap: Record<string, string> = {}
  for (const [spec, relPath] of Object.entries(options.specifiers ?? {})) {
    importMap[spec] = `${baseUrl}/${relPath.replace(/^\/+/u, '')}`
  }
  const manifestRef = casRef(await cas.put(
    utf8(canonicalJson({ format: 'chronolog-sdk-tree/v1', treeRoot, importMap, integrity })),
    [parseCasRef(treeRoot)],
    'public',
  ))
  return { manifestRef, treeRoot, importMap, integrity, files: pinnedFiles }
}
