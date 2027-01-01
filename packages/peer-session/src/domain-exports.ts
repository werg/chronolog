/**
 * Root-time materialization and `(topicStateKey, exportName)` caching for declarative state-tree
 * exports (`docs/STATE_TREE.md §5`, `docs/CROSS_DOMAIN.md §2.2`).
 *
 * Exports are computed lazily ONLY when a domain's state root is built (checkpoint / vote / show),
 * never during speculative folds. What comes from a topic's own state (`from`) is cached by that state; a
 * `query` runs each time, since it may read other topics.
 */
import { bytesToHex, perfCount, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor, SharedMap, TopicPage, TopicTree, type DomainRows } from '@chronolog/kernel'
import type { ExportData, TopicExportSpec } from '@chronolog/protocol'
import { materializeExportData } from '@chronolog/protocol/export-data'
import { isBatch } from './batch-config.js'
import type { LogProgram } from './log-programs.js'

const MAX_CACHE_ENTRIES = 512

export interface ExportCacheStats {
  readonly hits: number
  readonly misses: number
  readonly size: number
}

/** Bounded LRU cache of materialized exports keyed by `(topicStateKey, exportName)`. */
export class ExportCache {
  readonly #entries = new Map<string, ExportData | null>()
  readonly #objectKeys = new WeakMap<object, string>()
  #hits = 0
  #misses = 0

  stateKey(state: unknown): string {
    if (state === null || state === undefined) return 'null'
    if (typeof state === 'object' && !Array.isArray(state)) {
      const rec = state as Record<string, unknown>
      // Fast path for chronolog/sql / chronolog:sqlite state `{ dbRoot: 'cas:sha256-...' }`
      if (typeof rec['dbRoot'] === 'string' && Object.keys(rec).length === 1) {
        return `db:${rec['dbRoot']}`
      }
      const cached = this.#objectKeys.get(state)
      if (cached !== undefined) return cached
      const hash = bytesToHex(sha256Sync(encodeKernelCbor(state)))
      this.#objectKeys.set(state, hash)
      return hash
    }
    return bytesToHex(sha256Sync(encodeKernelCbor(state)))
  }

  /** Null: that state has too many rows for it (`materializeExportData`). Undefined: it isn't here. */
  get(topicStateKey: string, exportName: string): ExportData | null | undefined {
    const key = `${topicStateKey}\0${exportName}`
    const found = this.#entries.get(key)
    if (found === undefined) {
      this.#misses++
      perfCount('export.cache.miss')
      return undefined
    }
    this.#hits++
    perfCount('export.cache.hit')
    // Refresh LRU position
    this.#entries.delete(key)
    this.#entries.set(key, found)
    return found
  }

  set(topicStateKey: string, exportName: string, data: ExportData | null): void {
    const key = `${topicStateKey}\0${exportName}`
    if (this.#entries.has(key)) this.#entries.delete(key)
    else if (this.#entries.size >= MAX_CACHE_ENTRIES) this.#entries.delete(this.#entries.keys().next().value!)
    this.#entries.set(key, data)
  }

  stats(): ExportCacheStats {
    return { hits: this.#hits, misses: this.#misses, size: this.#entries.size }
  }
}

/**
 * Populate `rows.exports` for all topics in `domain` whose bound program declares `exports`.
 * Zero-cost fast path: when no topic declares exports, returns `rows` untouched. One with too many rows is left out.
 */
export async function materializeDomainExports(
  domain: string,
  rows: DomainRows,
  programOf: (hash: string) => LogProgram | undefined,
  runQuery: (topic: string, queryName: string | null, input: unknown) => Promise<unknown>,
  cache: ExportCache,
): Promise<DomainRows> {
  const work: Array<{ readonly topic: string; readonly hash: string; readonly specs: Readonly<Record<string, TopicExportSpec>> }> = []
  for (const topic of rows.topics) {
    const raw = rows.states.raw(topic)
    if (raw instanceof TopicTree) continue
    const hash = rows.programs.get(topic)
    if (hash === undefined) continue
    const program = programOf(hash)
    if (program === undefined || isBatch(program) || program.exports === undefined) continue
    work.push({ topic, hash, specs: program.exports })
  }
  if (work.length === 0) return rows

  const exportsMap = new SharedMap<ReadonlyMap<string, ExportData>>()
  for (const { topic, hash, specs } of work) {
    const raw = rows.states.raw(topic)
    if (raw instanceof TopicPage && !raw.resident) await raw.hydrate()
    const state = rows.states.get(topic)
    const stateKey = cache.stateKey(state)
    const topicExports = new Map<string, ExportData>()
    for (const [exportName, spec] of Object.entries(specs)) {
      // Query-backed exports may read other topics (`ctx.topic(...)`) or authority state, so they
      // cannot safely reuse a single-topic state cache across mutations elsewhere in the domain.
      const cacheScope = `${domain}\0${topic}\0${hash}\0${exportName}`
      if (spec.query === undefined) {
        const cached = cache.get(stateKey, cacheScope)
        if (cached !== undefined) {
          if (cached !== null) topicExports.set(exportName, cached)
          continue
        }
      }
      const source = spec.query !== undefined
        ? await runQuery(topic, spec.query, spec.input ?? null)
        : state
      const materialized = materializeExportData(spec, source)
      if (spec.query === undefined) cache.set(stateKey, cacheScope, materialized)
      if (materialized !== null) topicExports.set(exportName, materialized)
      else perfCount('export.too-many-rows')
    }
    if (topicExports.size > 0) exportsMap.set(topic, topicExports)
  }

  return { ...rows, exports: exportsMap }
}
