/** What a session needs of a content fetch before one runs: its limits, and the check of a node's name (content-fetch.ts is the traversal). */
import { casNodeHashMatches, computeCasHash } from '@chronolog/records'

/** Local admission limits for one public content-graph traversal, including cached nodes. */
export interface ContentFetchLimits {
  /** Number of supplied roots, before deduplication. */
  readonly maxRoots: number
  /** Number of distinct nodes in the complete reachable graph. */
  readonly maxNodes: number
  /** Sum of canonical encoded node bytes, including payloads and explicit links. */
  readonly maxBytes: number
  /** Sum of explicit links across the distinct visited nodes. */
  readonly maxEdges: number
}

/**
 * Limits for fetching a content tree a reader reads whole (a WASI run's package, drive file or
 * program, `FoldInterruptedError.trees`): toolchains such as clang with its headers or CPython with
 * its standard library are 150 to 300 MB.
 */
export const CONTENT_TREE_FETCH_LIMITS: ContentFetchLimits = Object.freeze({
  maxRoots: 16, maxNodes: 1 << 20, maxBytes: 1024 * 1024 * 1024, maxEdges: 1 << 22,
})

/** Whether `bytes` (a node's encoding, or a raw leaf) hash to `hash`. */
export function casNodeNamed(hash: string, bytes: Uint8Array): boolean {
  if (casNodeHashMatches(hash, bytes)) return true
  try { return computeCasHash(bytes, []) === hash } catch { return false }
}
