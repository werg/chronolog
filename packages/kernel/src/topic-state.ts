import { bytesToHex, concatBytes, sha256Sync } from '@chronolog/canonical'
import { ProllyMemoryTree, type ProllyEntry } from '@chronolog/prolly'
import { encodeKernelCbor, hasNoEncoding } from './cbor-helper.js'
import { mapText } from './recordable-text.js'
import { SharedMap, SharedSet } from './shared-map.js'

// Only local fold caches can supply these references. They never cross a
// checkpoint, reducer or wire boundary. Cloned cuts share a single load.
export class TopicPage {
  #value?: { data: unknown }
  #pending?: Promise<void> | undefined

  constructor(readonly digest: string, private readonly load: () => Promise<unknown>) {}
  get resident(): boolean { return this.#value !== undefined }
  read(): unknown {
    if (!this.#value) throw new TopicPageMiss(this)
    return this.#value.data
  }
  async hydrate(): Promise<void> {
    if (this.#value) return
    return this.#pending ??= this.load().then(data => {
      if (topicDigest(data) !== this.digest) throw Error('FOLD_PAGE_CORRUPT:' + this.digest)
      this.#value = { data }
    }).finally(() => { this.#pending = undefined })
  }
}

export class TopicPageMiss extends Error {
  constructor(readonly page: TopicPage) { super('TOPIC_NOT_RESIDENT:' + page.digest) }
}

/**
 * The digest of a topic's state: of its encoding, or, where it has none (`hasNoEncoding`), of 0xff
 * and its encoding with every text and key as its JSON text: then only a real number is written with
 * the key `$f64`. No CBOR value begins with 0xff, so the two never meet. Such a state has a root,
 * and so a revision, but still no checkpoint.
 */
export function topicDigest(value: unknown): string {
  if (value instanceof TopicPage) return value.digest
  let bytes: Uint8Array
  try { bytes = encodeKernelCbor(value) } catch (error) {
    if (!hasNoEncoding(error)) throw error
    bytes = concatBytes(Uint8Array.of(0xff), encodeKernelCbor(mapText(value, text => JSON.stringify(text))))
  }
  return bytesToHex(sha256Sync(bytes))
}

/** Every topic's state by name. A copy shares them all (`SharedMap`), and a change reaches only the one it is made in. */
export class TopicState implements ReadonlyMap<string, unknown> {
  #values = new SharedMap<unknown>()
  #copy = false

  snapshot(copyValues = false): TopicState {
    const cut = new TopicState()
    cut.#values = this.#values.copy()
    cut.#copy = copyValues
    return cut
  }

  set(key: string, value: unknown): void { this.#values.set(key, value) }
  get size(): number { return this.#values.size }
  has(key: string): boolean { return this.#values.has(key) }
  raw(key: string): unknown { return this.#values.get(key) }
  get(key: string): unknown {
    const raw = this.raw(key)
    const value = raw instanceof TopicPage ? raw.read() : raw
    return this.#copy ? structuredClone(value) : value
  }
  keys() { return this.#values.keys() }
  /** The topics whose value is another one than `then`, those one of the two lacks included. */
  changedSince(then: TopicState): Generator<string, undefined> { return this.#values.changedSince(then.#values) }
  *values() { for (const key of this.keys()) yield this.get(key); return undefined }
  *entries() { for (const key of this.keys()) yield [key, this.get(key)] as [string, unknown]; return undefined }
  [Symbol.iterator]() { return this.entries() }
  forEach(fn: (value: unknown, key: string, map: ReadonlyMap<string, unknown>) => void, receiver?: unknown): void {
    for (const [key, value] of this) fn.call(receiver, value, key, this)
  }
}

// The same tree commits a fresh fold, an imported checkpoint and an incremental
// update. Fixed-size value digests keep large payloads out of branch updates.
export class FoldCommitment {
  #tree?: ProllyMemoryTree
  #topics = new SharedSet()
  #authors = new SharedSet()
  #imports = new SharedSet()
  #topicHashes = new SharedMap<string>()

  clone(): FoldCommitment {
    const next = new FoldCommitment()
    if (this.#tree) {
      next.#tree = this.#tree
      next.#topics = this.#topics.copy()
      next.#authors = this.#authors.copy()
      next.#imports = this.#imports.copy()
      next.#topicHashes = this.#topicHashes.copy()
    }
    return next
  }

  topic(name: string): void { if (this.#tree) this.#topics.add(name) }
  author(id: string): void { if (this.#tree) this.#authors.add(id) }
  imported(id: string): void { if (this.#tree) this.#imports.add(id) }
  topicHash(name: string): string | null { return this.#topicHashes.get(name) ?? null }
  topicHashes(): SharedMap<string> { return this.#topicHashes.copy() }

  root(topics: ReadonlySet<string>, entry: (topic: string) => unknown,
    authors: ReadonlyMap<string, { opId: string; authorTimestampMs: number }>, imported: ReadonlySet<string>): string {
    if (this.#tree && !(this.#topics.size || this.#authors.size || this.#imports.size)) return this.#tree.root
    const rows: ProllyEntry[] = []
    const add = (kind: string, name: string, value: unknown): Uint8Array => {
      const digest = sha256Sync(encodeKernelCbor(value))
      rows.push({ key: encodeKernelCbor([kind, name]), value: digest })
      return digest
    }
    for (const name of this.#tree ? this.#topics : topics) {
      this.#topicHashes.set(name, bytesToHex(add('topic', name, entry(name))))
    }
    for (const id of this.#tree ? this.#authors : authors.keys()) {
      const head = authors.get(id)!
      add('author', id, [head.opId, head.authorTimestampMs])
    }
    for (const id of this.#tree ? this.#imports : imported) add('import', id, true)
    this.#tree = this.#tree
      ? this.#tree.mutate(rows.map(row => ({ type: 'set' as const, ...row })))
      : ProllyMemoryTree.build(rows, { domain: 'chronolog/domain-state/v1', keyMode: 'order-keyed' })
    this.#topics.clear()
    this.#authors.clear()
    this.#imports.clear()
    return this.#tree.root
  }
}
