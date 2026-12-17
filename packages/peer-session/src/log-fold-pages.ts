import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { TopicPage, decodeKernelCbor, encodeKernelCbor, type CommandOutcomeRecord } from '@chronolog/kernel'
import { deleteBytesMany, readBytesMany, writeBytesMany, type BytesStore } from '@chronolog/records'
import { checkpointTopicPageHash } from './log-session-checkpoint-format.js'
import { stateDigest, type FoldSnapshotPart, type FoldWrite, type LogFoldSnapshot } from './log-session-fold-snapshot.js'

const hashOf = (bytes: Uint8Array) => bytesToHex(sha256Sync(bytes))
const BATCH = 64

// Local fold pages are scoped to one device store, log and domain. They are
// outside the session prefix so enumerating facts cannot read the page bodies.
export class FoldPages {
  readonly #prefix: string
  readonly #known = new WeakMap<object, string>()
  #held = new Set<string>()
  readonly #pinned = new Map<string, WeakRef<TopicPage>>()

  constructor(logId: string, domain: string) {
    this.#prefix = `fold-pages/${logId}/${encodeURIComponent(domain)}/`
  }

  // Capture before the asynchronous write. Only immutable engine values are
  // memoized. Never trust a page from a previous open until it has been checked.
  stage(snapshot: LogFoldSnapshot<FoldWrite>): (store: BytesStore, key: string) => Promise<void> {
    const pages = new Map<string, Uint8Array>()
    const next = new Set<string>()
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
    const pack = ({ state, outcomes, count, digest }: FoldWrite): FoldSnapshotPart => {
      const external: Record<string, string> = {}
      const topics = state.topics.map(([name, binding, value]) => {
        if (value instanceof TopicPage && !value.resident) {
          const casHash = checkpointTopicPageHash(value)
          if (casHash !== undefined) {
            external[value.digest] = casHash
            return [name, binding, value.digest] as const
          }
        }
        return [name, binding, page(value)] as const
      })
      const chunks: string[] = []
      for (let i = 0; i < outcomes.length; i += BATCH) chunks.push(page(outcomes.slice(i, i + BATCH)))
      const part = {
        count,
        digest,
        state: { ...state, topics },
        ...(Object.keys(external).length > 0 ? { external } : {}),
        outcomes: chunks,
      }
      return { ...part, stateDigest: stateDigest(part) }
    }
    const manifest = encodeKernelCbor({ ...snapshot, settled: pack(snapshot.settled),
      ...(snapshot.live && { live: pack(snapshot.live) }) })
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
    const ext = part.external ?? {}
    const localHashes = [...new Set([
      ...part.state.topics
        .filter(([name, , hash]) => (!resident || resident.has(name)) && !Object.hasOwn(ext, hash))
        .map(row => row[2]),
      ...part.outcomes,
    ])]
    const values = new Map<string, unknown>()
    for (let i = 0; i < localHashes.length; i += BATCH) {
      const batch = localHashes.slice(i, i + BATCH)
      const bytes = await readBytesMany(store, batch.map(hash => this.#prefix + hash))
      for (const [j, hash] of batch.entries()) {
        const data = bytes[j]
        if (!data || hashOf(data) !== hash) return null
        values.set(hash, decodeKernelCbor(data))
      }
    }
    const pageFor = (hash: string) => {
      if (values.has(hash)) return values.get(hash)
      if (Object.hasOwn(ext, hash)) {
        if (externalPage === undefined) return null
        return externalPage(ext[hash]!, hash)
      }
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
    const topics: (readonly [string, string | null, unknown])[] = []
    for (const [name, binding, hash] of part.state.topics) {
      const resolved = pageFor(hash)
      if (resolved === null && Object.hasOwn(ext, hash)) return null
      topics.push([name, binding, resolved] as const)
    }
    const outcomes: CommandOutcomeRecord[] = []
    for (const hash of part.outcomes) {
      const chunk = values.get(hash)
      if (!Array.isArray(chunk) || chunk.length > BATCH) return null
      outcomes.push(...chunk as CommandOutcomeRecord[])
    }
    for (const [, , hash] of part.state.topics) if (!Object.hasOwn(ext, hash)) this.#held.add(hash)
    for (const hash of localHashes) this.#held.add(hash)
    return { count: part.count, digest: part.digest, state: { ...part.state, topics }, outcomes }
  }
}
