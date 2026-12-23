import { bytesToHex, concatBytes, sha256Sync } from '@chronolog/canonical'
import { ProllyMemoryTree, type ProllyEntry } from '@chronolog/prolly'
import { encodeKernelCbor, hasNoEncoding } from './cbor-helper.js'
import { mapText } from './recordable-text.js'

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

/** The state of `topics[name]`, loaded first when it is still in storage. */
export async function loadedTopic(topics: Readonly<Record<string, unknown>>, name: string): Promise<unknown> {
  try { return topics[name] } catch (error) {
    if (!(error instanceof TopicPageMiss)) throw error
    await error.page.hydrate()
    return topics[name]
  }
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

// Reducer hosts can mirror immutable values without invoking the isolation
// getter, which would both copy the value and count a read the VM never made.
const mirrors = new WeakMap<object, Map<string, unknown>>()
/** In a mirror: the fold notes when this topic is read, so its host reads it only when the program does. */
export const READ_WHEN_ASKED = Symbol('chronolog.readWhenAsked')
export function registerTopicMirror(record: object, key: string, value: unknown): void {
  let index = mirrors.get(record)
  if (!index) mirrors.set(record, index = new Map<string, unknown>())
  index.set(key, value)
}
export function topicMirror(record: object): ReadonlyMap<string, unknown> | undefined {
  return mirrors.get(record)
}

// Keys are append-only for the lifetime of a fold. A cut shares the index
// and pages. Updating a value copies one page, adding a key copies the index.
const WIDTH = 64
export class TopicState implements ReadonlyMap<string, unknown> {
  #index = new Map<string, number>()
  #pages: unknown[][] = []
  #owned = new Set<number>()
  #sharedIndex = false
  #copy = false

  snapshot(copyValues = false): TopicState {
    const cut = new TopicState()
    cut.#index = this.#index
    cut.#sharedIndex = this.#sharedIndex = true
    cut.#pages = this.#pages.slice()
    cut.#copy = copyValues
    this.#owned.clear()
    return cut
  }

  set(key: string, value: unknown): void {
    let i = this.#index.get(key)
    if (i === undefined) {
      if (this.#sharedIndex) {
        this.#index = new Map(this.#index)
        this.#sharedIndex = false
      }
      i = this.#index.size
      this.#index.set(key, i)
    }
    const p = Math.floor(i / WIDTH)
    if (!this.#owned.has(p)) {
      this.#pages[p] = this.#pages[p]?.slice() ?? []
      this.#owned.add(p)
    }
    this.#pages[p]![i % WIDTH] = value
  }

  get size(): number { return this.#index.size }
  has(key: string): boolean { return this.#index.has(key) }
  raw(key: string): unknown {
    const i = this.#index.get(key)
    if (i === undefined) return undefined
    return this.#pages[Math.floor(i / WIDTH)]![i % WIDTH]
  }
  get(key: string): unknown {
    const raw = this.raw(key)
    const value = raw instanceof TopicPage ? raw.read() : raw
    return this.#copy ? structuredClone(value) : value
  }
  keys() { return this.#index.keys() }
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
  #topics = new Set<string>()
  #authors = new Set<string>()
  #imports = new Set<string>()
  #topicHashes = new Map<string, string>()

  clone(): FoldCommitment {
    const next = new FoldCommitment()
    if (this.#tree) {
      next.#tree = this.#tree
      next.#topics = new Set(this.#topics)
      next.#authors = new Set(this.#authors)
      next.#imports = new Set(this.#imports)
      next.#topicHashes = new Map(this.#topicHashes)
    }
    return next
  }

  topic(name: string): void { if (this.#tree) this.#topics.add(name) }
  author(id: string): void { if (this.#tree) this.#authors.add(id) }
  imported(id: string): void { if (this.#tree) this.#imports.add(id) }
  topicHash(name: string): string | null { return this.#topicHashes.get(name) ?? null }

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
