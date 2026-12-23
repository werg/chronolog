import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { TopicPage, decodeKernelCbor, encodeKernelCbor, type CommandOutcomeRecord, type DomainFoldState, type WriteResult } from '@chronolog/kernel'
import { deleteBytesMany, readBytesMany, writeBytesMany, type BytesStore } from '@chronolog/records'
import { checkpointTopicPageHash } from './log-session-checkpoint-format.js'
import { stateDigest, type KeptTopic, type FoldSnapshotPart, type FoldWrite, type LogFoldSnapshot } from './log-session-fold-snapshot.js'

const hashOf = (bytes: Uint8Array) => bytesToHex(sha256Sync(bytes))
const BATCH = 64
const NONE: readonly WriteResult[] = []

/** A row of a table begins with its key. */
type Row = readonly [string, ...unknown[]]

/** Whether a page begins at this key: about one key in 64, so a table cut there keeps its other pages when one row changes. */
function beginsPage(key: string): boolean {
  let hash = 0x811c9dc5
  for (let i = 0; i < key.length; i++) hash = Math.imul(hash ^ key.charCodeAt(i), 0x01000193)
  return ((hash ^ hash >>> 15) & 63) === 0
}

type TablePages = Map<string, { readonly rows: readonly Row[]; readonly hash: string }>

const sameRow = (a: Row, b: Row): boolean => a.length === b.length && a.every((value, i) => value === b[i])

// Local fold pages are scoped to one device store, log and domain. They are
// outside the session prefix so enumerating facts cannot read the page bodies.
export class FoldPages {
  readonly #prefix: string
  readonly #known = new WeakMap<object, string>()
  #held = new Set<string>()
  readonly #pinned = new Map<string, WeakRef<TopicPage>>()
  /** The pages of each table at the last save, by table and first key: one whose rows are the same isn't encoded again. */
  #tables: TablePages = new Map()

  constructor(logId: string, domain: string) {
    this.#prefix = `fold-pages/${logId}/${encodeURIComponent(domain)}/`
  }

  // Capture before the asynchronous write. Only immutable engine values are
  // memoized. Never trust a page from a previous open until it has been checked.
  stage(snapshot: LogFoldSnapshot<FoldWrite>): (store: BytesStore, key: string) => Promise<void> {
    const pages = new Map<string, Uint8Array>()
    const next = new Set<string>()
    const tables: TablePages = new Map()
    const page = (value: unknown) => {
      if (value instanceof TopicPage && this.#held.has(value.digest)) {
        next.add(value.digest)
        return value.digest
      }
      if (value instanceof TopicPage) value = value.read()
      const object = typeof value === 'object' && value !== null ? value : null
      const prior = object && this.#known.get(object)
      if (prior && this.#held.has(prior)) { next.add(prior); return prior }
      const bytes = encodeKernelCbor(value)
      const hash = hashOf(bytes)
      if (object) this.#known.set(object, hash)
      next.add(hash)
      if (!this.#held.has(hash)) pages.set(hash, bytes)
      return hash
    }
    /** The pages of a table whose rows come in the order of their keys. */
    const table = (name: string, rows: readonly Row[]): string[] => {
      const out: string[] = []
      for (let start = 0; start < rows.length;) {
        let end = start + 1
        while (end < rows.length && !beginsPage(rows[end]![0])) end++
        const own = rows.slice(start, end), at = `${name} ${own[0]![0]}`, last = this.#tables.get(at)
        const same = last !== undefined && this.#held.has(last.hash) && last.rows.length === own.length && own.every((row, i) => sameRow(row, last.rows[i]!))
        const kept = same ? last : { rows: own, hash: page(own) }
        next.add(kept.hash)
        tables.set(at, kept)
        out.push(kept.hash)
        start = end
      }
      return out
    }
    const pack = (which: string, { state, outcomes, count, digest }: FoldWrite): FoldSnapshotPart => {
      const lastOps = new Map(state.lastOps), results = new Map(state.results)
      const topics = state.topics.map(([name, binding, value]): KeptTopic => {
        const published = value instanceof TopicPage && !value.resident ? checkpointTopicPageHash(value) : undefined
        return [name, binding, published === undefined ? page(value) : (value as TopicPage).digest, lastOps.get(name) ?? null, results.get(name) ?? NONE, published ?? null]
      })
      const chunks: string[] = []
      for (let i = 0; i < outcomes.length; i += BATCH) chunks.push(page(outcomes.slice(i, i + BATCH)))
      const part = {
        count,
        digest,
        topics: table(`${which} topics`, topics),
        authors: table(`${which} authors`, state.authorLastOps),
        imported: table(`${which} imported`, (state.imported ?? []).map(id => [id] as const)),
        outcomes: chunks,
      }
      return { ...part, stateDigest: stateDigest(part) }
    }
    const manifest = encodeKernelCbor({ ...snapshot, settled: pack('settled', snapshot.settled),
      ...(snapshot.live && { live: pack('live', snapshot.live) }) })
    this.#tables = tables
    // The session serializes these operations and stops at the first failed
    // write. Publish the new manifest before retiring any previous pages.
    const retired = this.#replace(next)
    return async (store, key) => {
      const entries = [...pages].map(([hash, value]) => ({ key: this.#prefix + hash, value }))
      for (let i = 0; i < entries.length; i += BATCH) await writeBytesMany(store, entries.slice(i, i + BATCH))
      await store.put(key, manifest)
      await this.retire(store, retired)
    }
  }

  #replace(next: Set<string>): string[] {
    const retired = [...this.#held].filter(hash => !next.has(hash)).map(hash => this.#prefix + hash)
    this.#held = next
    return retired
  }

  async retire(store: BytesStore, keys: string[]): Promise<void> {
    // A view pinned to the outgoing manifest must remain readable after
    // compaction. Only load retired pages still reachable from such a cut.
    for (const key of keys) {
      const hash = key.slice(this.#prefix.length)
      await this.#pinned.get(hash)?.deref()?.hydrate()
      this.#pinned.delete(hash)
    }
    await deleteBytesMany(store, keys)
  }

  drop(): string[] { return this.#replace(new Set()) }

  async read(
    store: BytesStore,
    part: FoldSnapshotPart,
    resident?: ReadonlySet<string>,
    externalPage?: (casHash: string, digest: string) => TopicPage,
  ): Promise<FoldWrite | null> {
    const values = new Map<string, unknown>()
    /** Reads pages into `values`; false if one is missing or damaged. */
    const load = async (hashes: Iterable<string>): Promise<boolean> => {
      const wanted = [...new Set(hashes)].filter(hash => !values.has(hash))
      for (let i = 0; i < wanted.length; i += BATCH) {
        const batch = wanted.slice(i, i + BATCH)
        const bytes = await readBytesMany(store, batch.map(hash => this.#prefix + hash))
        for (const [j, hash] of batch.entries()) {
          const data = bytes[j]
          if (!data || hashOf(data) !== hash) return false
          values.set(hash, decodeKernelCbor(data))
        }
      }
      return true
    }
    const tables = [...part.topics, ...part.authors, ...part.imported, ...part.outcomes]
    if (!await load(tables)) return null
    const rowsOf = <T>(hashes: readonly string[]): T[] => hashes.flatMap(hash => values.get(hash) as T[])
    const kept = rowsOf<KeptTopic>(part.topics)
    if (!await load(kept.flatMap(([name, , digest, , , published]) => published === null && (!resident || resident.has(name)) ? [digest] : []))) return null
    const pageFor = (hash: string, published: string | null) => {
      if (published !== null) return externalPage?.(published, hash)
      if (values.has(hash)) return values.get(hash)
      const held = this.#pinned.get(hash)?.deref()
      if (held) return held
      const page = new TopicPage(hash, async () => {
        const bytes = await store.get(this.#prefix + hash)
        if (!bytes) throw Error('FOLD_PAGE_MISSING:' + hash)
        return decodeKernelCbor(bytes)
      })
      this.#pinned.set(hash, new WeakRef(page))
      return page
    }
    const topics: (readonly [string, string | null, unknown])[] = [], lastOps: (readonly [string, string])[] = [], results: (readonly [string, readonly WriteResult[]])[] = []
    for (const [name, binding, digest, lastOp, newest, published] of kept) {
      if (published !== null && externalPage === undefined) return null
      topics.push([name, binding, pageFor(digest, published)] as const)
      if (lastOp !== null) lastOps.push([name, lastOp])
      if (newest.length > 0) results.push([name, newest])
    }
    const imported = rowsOf<readonly [string]>(part.imported).map(([id]) => id)
    for (const hash of tables) this.#held.add(hash)
    for (const [, , digest, , , published] of kept) if (published === null) this.#held.add(digest)
    return {
      count: part.count, digest: part.digest, outcomes: rowsOf<CommandOutcomeRecord>(part.outcomes),
      state: { topics, lastOps, authorLastOps: rowsOf<DomainFoldState['authorLastOps'][number]>(part.authors), ...(imported.length > 0 ? { imported } : {}), ...(results.length > 0 ? { results } : {}) },
    }
  }
}
