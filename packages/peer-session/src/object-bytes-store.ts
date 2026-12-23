/**
 * A log in an object store (R2, S3, GCS, MinIO, any bucket): a `BytesStore` for a `LogService`, records
 * and content alike.
 *
 * What it needs of the bucket: a put of one object that succeeds only if the object is still the one that
 * was read (`onlyIf`), reads that see every finished write, and plain get, put, delete and list.
 *
 * - `<prefix>log-store/manifest` is the only object that ever changes, so one conditional put decides about
 *   a whole commit. It holds the root of a tree, the tail (the changes since the last fold, small content
 *   included) and what commits retired. A commit that fits the tail writes the manifest and nothing else.
 * - `p/<uuid>` are packs of the tree's nodes. A fold moves the tail into the tree and writes the nodes that
 *   changed, up to the root. A node is read by its byte range.
 * - `b/<uuid>` are values over 64 KiB, written before the manifest that names them.
 * - Commits through one `ObjectLog` that arrive while a put is under way share the next one, since a bucket
 *   takes few puts of one object a second (R2: one). A bucket that is busy (429) is waited for.
 * - Nothing is deleted but what the manifest in force lists as retired, longer than the grace period for
 *   readers of an older manifest. Commits do that as they go. A pack is written anew without what the log no
 *   longer holds, and what a process left that ended in the middle of a commit is found, by `sweep`: a host
 *   runs it now and then, and after a deletion.
 */
import { utf8 } from '@chronolog/canonical'
import { BYTES_STORE_CONDITIONAL_BATCH_LIMIT, type BytesStore } from '@chronolog/records'

export interface ObjectStorageObject {
  readonly etag?: string
  arrayBuffer(): Promise<ArrayBuffer>
  json<T = unknown>(): Promise<T>
  text(): Promise<string>
}

export interface ObjectStorageListedObject {
  readonly key: string
  readonly uploaded: Date
  readonly size: number
}

export interface ObjectStorageListResult {
  readonly objects: readonly ObjectStorageListedObject[]
  readonly truncated: boolean
  readonly cursor?: string
}

export interface ObjectStorageGetOptions {
  /** Only these bytes. A bucket without ranges may answer with the whole object. */
  readonly range?: { readonly offset: number; readonly length: number }
}

export interface ObjectStoragePutOptions {
  readonly onlyIf?: {
    readonly etagMatches?: string
    readonly etagDoesNotMatch?: string
  }
}

/** What this store asks of a bucket: Cloudflare's `R2Bucket` as it is, or a small adapter over S3, GCS or a disk. */
export interface ObjectStorageBucket {
  get(key: string, options?: ObjectStorageGetOptions): Promise<ObjectStorageObject | null>
  /** Null when `onlyIf` does not hold (S3: 412, and 409). A bucket that is busy throws (`status` 429 or 503). */
  put(key: string, value: Uint8Array | ArrayBuffer | string, options?: ObjectStoragePutOptions): Promise<unknown>
  delete(keys: string | string[]): Promise<void>
  list(options?: { readonly prefix?: string; readonly cursor?: string }): Promise<ObjectStorageListResult>
}

/** What a commit cost, in milliseconds and objects: manifest (m), nodes (l), values of their own (b), objects staged (s). */
export interface ObjectStoreTransactStats {
  mgetMs: number
  lgetMs: number
  lgetN: number
  bgetMs: number
  bgetN: number
  sputMs: number
  sputN: number
  mputMs: number
  tries: number
  /** Transactions that shared the commit. */
  shared: number
}

export interface ObjectLogOptions {
  /** Optional limit of the bytes a log holds. */
  readonly maxBytes?: number
  /** Optional custom error factory when `maxBytes` is exceeded. */
  readonly onStorageLimit?: (projectedBytes: number, maxBytes: number) => Error
  /** Optional custom error factory when the patience is used up. */
  readonly onContention?: () => Error
  /** How long a commit goes on while other processes commit first or the bucket is busy (default 30 s). */
  readonly patienceMs?: number
  /** How much of the newest changes the manifest carries (default `OBJECT_STORE_TAIL_BYTES`). With 0 every commit writes packs. */
  readonly tailBytes?: number
  /** How long what a commit retired stays for readers of an older manifest (default 10 min). */
  readonly readerGraceMs?: number
  /** Called once per commit, with what it cost, also when it failed. */
  readonly onStats?: (stats: ObjectStoreTransactStats) => void
}

type Value = { readonly data: string } | { readonly object: string; readonly size: number }
type Row = readonly [key: string, value: Value]
/** A change the tree does not hold yet (null: deleted). */
type TailRow = readonly [key: string, value: Value | null]
/** A node: its pack and the bytes it takes there. */
type Part = readonly [pack: string, offset: number, length: number]
/**
 * No key of the node is less than `first`. `changes`: tail rows a leaf got since it was written, so that one
 * row does not write its neighbours again. `over`: some of them replace or delete a row of the leaf.
 */
type Child = readonly [first: string, node: Part, changes?: Part, over?: 1]
type Gone = readonly [name: string, retiredAtMs: number]
interface Manifest {
  /** Tells a commit whose answer was lost that the manifest in force is its own. */
  readonly id: string
  /** Bytes of the values in the tree. */
  readonly bytes: number
  /** The root's children: leaves (level 0), or nodes one level down. */
  readonly level: number
  readonly root: readonly Child[]
  readonly tail?: readonly TailRow[]
  /** Packs and values earlier commits retired, not deleted yet. */
  readonly gone?: readonly Gone[]
  /** Bytes of nodes replaced since a sweep went through the packs. */
  readonly stale?: number
  /** Since then the log dropped rows, which packs still hold. */
  readonly dropped?: true
  /** More was retired than `gone` takes: the next sweep looks through all values. */
  readonly unlisted?: true
}

/** Values up to this size stand in the tree, so that what a page opens with comes in a few reads; larger ones are objects of their own. */
export const OBJECT_STORE_INLINE_BYTES = 64 * 1024
export const OBJECT_STORE_STAGE_WRITE_PARALLEL = 12
export const OBJECT_STORE_PAGE_READ_PARALLEL = 12
/** The changes a manifest carries before a commit folds them into the tree. */
export const OBJECT_STORE_TAIL_BYTES = 64 * 1024

const VALUE_READ_PARALLEL = 16
const LEAF_BYTES = 256 * 1024
const LEAF_ROWS = 512
const CHILDREN = 64
const PACK_BYTES = 512 * 1024
const CACHE_BYTES = 32 * 1024 * 1024
const READER_GRACE_MS = 10 * 60_000
/** An object that no manifest names is a commit's under way for this long, then a leftover. */
const STAGING_MS = 60 * 60_000
const MAX_GONE = 1024
/** Replaced nodes a sweep goes through the packs for, if they are a quarter of the log too. */
const STALE_BYTES = 256 * 1024
/** Packs one sweep writes anew. */
const SWEEP_PACKS = 64
const PATIENCE_MS = 30_000
/** So long after a bucket was busy, a process leaves a second between its puts of the manifest. */
const PACED_MS = 60_000
const SECOND = 1000

const emptyStats = (): ObjectStoreTransactStats => ({
  mgetMs: 0, lgetMs: 0, lgetN: 0, bgetMs: 0, bgetN: 0, sputMs: 0, sputN: 0, mputMs: 0, tries: 0, shared: 0,
})

const storageLimitError = (projectedBytes: number, maxBytes: number): Error =>
  Object.assign(new Error(`Object log storage limit exceeded (${projectedBytes} > ${maxBytes})`), { code: 'OBJECT_STORE_LIMIT' })
const contentionError = (): Error => Object.assign(new Error('Concurrent log writes; retry'), { code: 'OBJECT_STORE_BUSY' })

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const sleep = (ms: number): Promise<void> => new Promise(resolve => { setTimeout(resolve, ms) })

/** The bucket asks to come back later. R2 says so in the message only (10058). */
function isBusy(error: unknown): boolean {
  const e = error as { status?: unknown; code?: unknown; message?: unknown } | null
  return e?.status === 429 || e?.status === 503 || e?.code === 10058 || /\b(429|10058|SlowDown|TooManyRequests|too many requests)\b/i.test(error instanceof Error ? error.message : '')
}

async function patiently<T>(call: () => Promise<T>): Promise<T> {
  const until = Date.now() + PATIENCE_MS
  for (let wait = SECOND; ; wait = Math.min(wait * 2, 8 * SECOND)) {
    try {
      return await call()
    } catch (error) {
      if (!isBusy(error) || Date.now() + wait > until) throw error
      await sleep(wait * (1 + Math.random() / 2))
    }
  }
}

/** Objects that never change, by name, the ones used last. */
class ObjectCache {
  readonly #held = new Map<string, { readonly value: unknown; readonly bytes: number }>()
  #bytes = 0
  get<T>(name: string): T | undefined {
    const hit = this.#held.get(name)
    if (hit === undefined) return undefined
    this.#held.delete(name)
    this.#held.set(name, hit)
    return hit.value as T
  }
  set(name: string, value: unknown, bytes: number): void {
    this.#bytes += bytes - (this.#held.get(name)?.bytes ?? 0)
    this.#held.delete(name)
    this.#held.set(name, { value, bytes })
    for (const [oldest, held] of this.#held) {
      if (this.#bytes <= CACHE_BYTES) break
      this.#held.delete(oldest)
      this.#bytes -= held.bytes
    }
  }
}

let caches = new WeakMap<ObjectStorageBucket, ObjectCache>()
function cacheOf(bucket: ObjectStorageBucket): ObjectCache {
  let cache = caches.get(bucket)
  if (!cache) caches.set(bucket, cache = new ObjectCache())
  return cache
}

/** Clear the process-wide caches of objects (between test runs). */
export function clearObjectStoreCaches(): void {
  caches = new WeakMap()
}

function decodeBase64(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function encodeBase64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 8192) {
    bin += String.fromCharCode(...bytes.subarray(i, Math.min(bytes.length, i + 8192)))
  }
  return btoa(bin)
}

const base64Length = (data: string): number => data.length / 4 * 3 - (data.endsWith('==') ? 2 : data.endsWith('=') ? 1 : 0)
const sizeOf = (value: Value | null | undefined): number => (!value ? 0 : 'data' in value ? base64Length(value.data) : value.size)
const bytesEqual = (a: Uint8Array | null, b: Uint8Array | null): boolean =>
  a === null || b === null ? a === b : a.length === b.length && a.every((v, i) => v === b[i])

/** What a change costs the manifest (an upper bound of its JSON, for keys and values as this store writes them). */
const rowCost = ([key, value]: TailRow): number => 2 * key.length + 24 + (value === null ? 0 : 'data' in value ? value.data.length : 80)

/** The child a key belongs to: the last that starts at it or before, else the first. */
function slot(node: readonly (readonly [string, ...unknown[]])[], key: string): number {
  let lo = 0, hi = node.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (node[mid]![0] <= key) lo = mid + 1
    else hi = mid
  }
  return Math.max(0, lo - 1)
}

function findRow<T extends Value | null>(rows: readonly (readonly [string, T])[], key: string): T | undefined {
  const row = rows[slot(rows, key)]
  return row?.[0] === key ? row[1] : undefined
}

/** Read nodes and values of one log. What one tick asks for from one pack is read together. */
class Reader {
  readonly #bucket: ObjectStorageBucket
  readonly #base: string
  readonly #stats: ObjectStoreTransactStats | undefined
  readonly #loading = new Map<string, Promise<unknown>>()
  #asked: { readonly part: Part; readonly resolve: (node: unknown) => void; readonly reject: (error: unknown) => void }[] = []
  constructor(bucket: ObjectStorageBucket, base: string, stats?: ObjectStoreTransactStats) {
    this.#bucket = bucket
    this.#base = base
    this.#stats = stats
  }

  static partName(base: string, [pack, offset]: Part): string {
    return `${base}p/${pack}#${offset}`
  }

  node<T>(part: Part): Promise<T> {
    const name = Reader.partName(this.#base, part)
    const hit = cacheOf(this.#bucket).get<T>(name)
    if (hit !== undefined) return Promise.resolve(hit)
    let loading = this.#loading.get(name)
    if (!loading) {
      loading = new Promise<unknown>((resolve, reject) => {
        if (this.#asked.push({ part, resolve, reject }) === 1) void Promise.resolve().then(() => undefined).then(() => this.#load())
      }).finally(() => { this.#loading.delete(name) })
      this.#loading.set(name, loading)
    }
    return loading as Promise<T>
  }

  #load(): void {
    const asked = this.#asked.sort((a, b) => cmp(a.part[0], b.part[0]) || a.part[1] - b.part[1])
    this.#asked = []
    for (let i = 0; i < asked.length;) {
      const [pack, offset] = asked[i]!.part
      let end = offset, next = i
      while (next < asked.length && asked[next]!.part[0] === pack && asked[next]!.part[1] <= end + LEAF_BYTES) {
        end = Math.max(end, asked[next]!.part[1] + asked[next]!.part[2])
        next++
      }
      const group = asked.slice(i, next)
      i = next
      void this.#read(pack, offset, end - offset).then(bytes => {
        for (const { part, resolve } of group) {
          const own = bytes.subarray(part[1] - offset, part[1] - offset + part[2])
          const node = JSON.parse(new TextDecoder().decode(own)) as unknown
          cacheOf(this.#bucket).set(Reader.partName(this.#base, part), node, 2 * own.length)
          resolve(node)
        }
      }).catch(error => { for (const { reject } of group) reject(error) })
    }
  }

  async #read(pack: string, offset: number, length: number): Promise<Uint8Array> {
    const started = performance.now()
    const object = await patiently(() => this.#bucket.get(`${this.#base}p/${pack}`, { range: { offset, length } }))
    if (!object) throw new Error('Missing object-store node')
    const bytes = new Uint8Array(await object.arrayBuffer())
    if (this.#stats) { this.#stats.lgetN += 1; this.#stats.lgetMs += performance.now() - started }
    return bytes.length === length ? bytes : bytes.subarray(offset, offset + length)
  }

  async leaf([, node, changes]: Child): Promise<readonly Row[]> {
    if (!changes) return this.node<Row[]>(node)
    const [rows, newer] = await Promise.all([this.node<Row[]>(node), this.node<TailRow[]>(changes)])
    return [...new Map<string, Value | null>([...rows, ...newer])].filter((row): row is [string, Value] => row[1] !== null).sort(([a], [b]) => cmp(a, b))
  }

  async value(value: Value): Promise<Uint8Array> {
    if ('data' in value) return decodeBase64(value.data)
    const started = performance.now()
    const object = await patiently(() => this.#bucket.get(`${this.#base}b/${value.object}`))
    if (!object) throw new Error('Missing object-store value')
    const bytes = new Uint8Array(await object.arrayBuffer())
    if (this.#stats) { this.#stats.bgetN += 1; this.#stats.bgetMs += performance.now() - started }
    return bytes
  }
}

export interface ObjectLogSnapshot {
  readonly store: BytesStore
  /** Bytes of the values the log holds. */
  size(): Promise<number>
  /** The greatest key with this prefix, as of the last commit. */
  lastKey(prefix: string): Promise<string | null>
}

/** A log as of one manifest, with the changes staged on it. */
class Snapshot implements ObjectLogSnapshot {
  readonly store: BytesStore
  readonly manifest: Manifest | null
  readonly etag: string | undefined
  readonly reader: Reader
  readonly #root: readonly Child[]
  readonly #level: number
  readonly tail: ReadonlyMap<string, Value | null>
  /** Changes of the transactions that went through, and of the one that runs. */
  readonly dirty = new Map<string, Uint8Array | null>()
  #own = new Map<string, Uint8Array | null>()
  /** Where the last scan of a prefix stands, and how far ahead it reads. */
  readonly #scanned = new Map<string, { readonly from: string; readonly to: string; readonly width: number }>()

  constructor(manifest: Manifest | null, etag: string | undefined, reader: Reader) {
    this.manifest = manifest
    this.etag = etag
    this.reader = reader
    this.#root = manifest?.root ?? []
    this.#level = manifest?.level ?? 0
    this.tail = new Map(manifest?.tail ?? [])
    this.store = this.#view()
  }

  static async open(bucket: ObjectStorageBucket, base: string, stats?: ObjectStoreTransactStats): Promise<Snapshot> {
    const started = performance.now()
    const object = await patiently(() => bucket.get(base + 'manifest'))
    const manifest = object ? await object.json<Manifest>() : null
    if (stats) stats.mgetMs += performance.now() - started
    return new Snapshot(manifest, object?.etag, new Reader(bucket, base, stats))
  }

  /** What the tree holds for a key, without the tail. */
  async inTree(key: string): Promise<Value | undefined> {
    let node = this.#root
    for (let level = this.#level; node.length > 0; level--) {
      const child = node[slot(node, key)]!
      if (level === 0) {
        const [rows, changes = []] = await Promise.all([this.reader.node<Row[]>(child[1]), child[2] && this.reader.node<TailRow[]>(child[2])])
        const newer = findRow(changes, key)
        return newer === undefined ? findRow(rows, key) : newer ?? undefined
      }
      node = await this.reader.node<Child[]>(child[1])
    }
    return undefined
  }

  async #find(key: string): Promise<Value | Uint8Array | null> {
    const staged = this.#own.has(key) ? this.#own.get(key) : this.dirty.get(key)
    if (staged !== undefined) return staged
    const newer = this.tail.get(key)
    return newer !== undefined ? newer : await this.inTree(key) ?? null
  }

  #read(value: Value | Uint8Array): Promise<Uint8Array> {
    return value instanceof Uint8Array ? Promise.resolve(value.slice()) : this.reader.value(value)
  }

  /** Bytes the log holds with these changes. Reads what the tree holds for the keys that changed. */
  async #sizeWith(changes: ReadonlyMap<string, Uint8Array | null>): Promise<number> {
    const sizes = new Map<string, number>()
    for (const [key, value] of this.tail) sizes.set(key, sizeOf(value))
    for (const [key, value] of changes) sizes.set(key, value?.length ?? 0)
    const before = await Promise.all([...sizes.keys()].map(async key => sizeOf(await this.inTree(key))))
    return [...sizes.values()].reduce((sum, size, i) => sum + size - before[i]!, this.manifest?.bytes ?? 0)
  }
  size(): Promise<number> {
    return this.#sizeWith(new Map([...this.dirty, ...this.#own]))
  }

  /** Run one transaction: its changes stay if it returns and what the log then holds is allowed, else they go. */
  async run<T>(fn: (snapshot: ObjectLogSnapshot) => Promise<T>, options: ObjectLogOptions): Promise<T> {
    this.#own = new Map()
    try {
      const out = await fn(this)
      const { maxBytes } = options, both = new Map([...this.dirty, ...this.#own])
      if (maxBytes !== undefined && this.#own.size > 0) {
        // Counts what it replaces too: only a log near its limit is looked at closely
        const most = [...this.tail.values()].reduce((sum, value) => sum + sizeOf(value), this.manifest?.bytes ?? 0)
          + [...both.values()].reduce((sum, value) => sum + (value?.length ?? 0), 0)
        if (most > maxBytes) {
          const size = await this.#sizeWith(both)
          if (size > maxBytes && size > await this.#sizeWith(this.dirty)) throw (options.onStorageLimit ?? storageLimitError)(size, maxBytes)
        }
      }
      for (const [key, value] of this.#own) this.dirty.set(key, value)
      return out
    } finally {
      this.#own = new Map()
    }
  }

  /** The leaves that may hold keys in a range, in order. */
  async *#leaves(node: readonly Child[], level: number, low: string, past: (first: string) => boolean): AsyncGenerator<Child> {
    const first = slot(node, low)
    for (let i = first; i < node.length; i++) {
      const child = node[i]!
      if (i > first && past(child[0])) return
      if (level === 0) yield child
      else yield* this.#leaves(await this.reader.node<Child[]>(child[1]), level - 1, low, past)
    }
  }

  /** The keys of a range with their values, in order, as many at a time as are at hand. */
  async *#scan(prefix: string, range: { readonly after?: string | undefined; readonly before?: string | undefined; readonly limit?: number | undefined } = {}): AsyncGenerator<[string, Value | Uint8Array][]> {
    const { after, before } = range
    const inRange = (key: string): boolean => key.startsWith(prefix) && (after === undefined || key > after) && (before === undefined || key < before)
    const newer = [...new Map<string, Value | Uint8Array | null>([...this.tail, ...this.dirty, ...this.#own])].filter(([key]) => inRange(key)).sort(([a], [b]) => cmp(a, b))
    const leaves = this.#leaves(this.#root, this.#level, after !== undefined && after > prefix ? after : prefix,
      first => (before !== undefined && first >= before) || (first > prefix && !first.startsWith(prefix)))
    const ahead: Promise<readonly Row[]>[] = []
    let left = range.limit ?? Infinity, at = 0, ended = false
    // One leaf, then more and more ahead: a reader may stop early. One that comes back page by page goes on as it was
    const page = this.#scanned.get(prefix)
    for (let width = page && after !== undefined && after >= page.from && after <= page.to ? page.width : 1; left > 0; width = Math.min(2 * width, OBJECT_STORE_PAGE_READ_PARALLEL)) {
      while (!ended && ahead.length < width) {
        const next = await leaves.next()
        if (next.done) { ended = true; break }
        const leaf = this.reader.leaf(next.value)
        leaf.catch(() => undefined)
        ahead.push(leaf)
      }
      const leaf = ahead.shift()
      const rows = leaf ? (await leaf).filter(([key]) => inRange(key)) : []
      const batch: [string, Value | Uint8Array][] = []
      const take = (key: string, value: Value | Uint8Array | null): void => {
        if (value === null || left <= 0) return
        batch.push([key, value])
        left--
      }
      for (const [key, value] of rows) {
        while (at < newer.length && newer[at]![0] < key) take(...newer[at++]!)
        if (newer[at]?.[0] === key) take(...newer[at++]!)
        else take(key, value)
      }
      if (leaf === undefined) while (at < newer.length) take(...newer[at++]!)
      if (batch.length) {
        this.#scanned.set(prefix, { from: batch[0]![0], to: batch.at(-1)![0], width: Math.min(2 * width, OBJECT_STORE_PAGE_READ_PARALLEL) })
        yield batch
      }
      if (leaf === undefined) return
    }
  }

  async lastKey(prefix: string): Promise<string | null> {
    const last = async (node: readonly Child[], level: number): Promise<string | undefined> => {
      for (let i = slot(node, prefix + '\uffff'); node.length > 0 && i >= slot(node, prefix); i--) {
        const key = level === 0
          ? (await this.reader.leaf(node[i]!)).findLast(([key]) => key.startsWith(prefix) && this.tail.get(key) !== null)?.[0]
          : await last(await this.reader.node<Child[]>(node[i]![1]), level - 1)
        if (key !== undefined) return key
      }
      return undefined
    }
    const found = [await last(this.#root, this.#level), ...[...this.tail].map(([key, value]) => value && key.startsWith(prefix) ? key : undefined)]
    return found.filter(key => key !== undefined).sort(cmp).at(-1) ?? null
  }

  #view(): BytesStore {
    const get = async (key: string): Promise<Uint8Array | null> => {
      const value = await this.#find(key)
      return value && this.#read(value)
    }
    const set = (key: string, value: Uint8Array | null): void => { this.#own.set(key, value?.slice() ?? null) }
    const scan = this.#scan.bind(this), read = this.#read.bind(this), find = this.#find.bind(this)
    return {
      get,
      async getMany(keys) {
        const values = await Promise.all(keys.map(find)), out: (Uint8Array | null)[] = []
        for (let i = 0; i < keys.length; i += VALUE_READ_PARALLEL) {
          out.push(...await Promise.all(values.slice(i, i + VALUE_READ_PARALLEL).map(async value => value && read(value))))
        }
        return out
      },
      async keys(prefix = '') {
        const out: string[] = []
        for await (const batch of scan(prefix)) for (const [key] of batch) out.push(key)
        return out
      },
      async put(key, value) { set(key, value) },
      async putMany(entries) { for (const { key, value } of entries) set(key, value) },
      async delete(key) { set(key, null) },
      async deleteMany(keys) { for (const key of keys) set(key, null) },
      async compareAndSwap(key, expected, value) {
        if (!bytesEqual(await get(key), expected)) return false
        set(key, value)
        return true
      },
      async conditionalBatch(condition, changes) {
        if ((condition && changes.length > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) || new Set(changes.map(c => c.key)).size !== changes.length) throw new Error('Invalid conditional batch')
        if (condition && !bytesEqual(await get(condition.key), condition.expected)) return false
        for (const { key, value } of changes) set(key, value)
        return true
      },
      async *iteratePrefix(prefix, range) {
        for await (const batch of scan(prefix, range)) {
          for (let i = 0; i < batch.length;) {
            // Several at a time, but not more large values than one: a reader may stop
            let end = i + 1
            const large = (value: Value | Uint8Array): boolean => 'object' in value
            while (!large(batch[i]![1]) && end < batch.length && end - i < OBJECT_STORE_PAGE_READ_PARALLEL && !large(batch[end]![1])) end++
            const values = await Promise.allSettled(batch.slice(i, end).map(([, value]) => read(value)))
            for (const result of values) {
              if (result.status === 'rejected') throw result.reason
              yield { key: batch[i++]![0], value: result.value }
            }
          }
        }
      },
    }
  }
}

interface Job {
  readonly fn: (snapshot: ObjectLogSnapshot) => Promise<unknown>
  readonly resolve: (value: unknown) => void
  readonly reject: (error: unknown) => void
}

/** An object to write before the manifest. */
interface Staged { readonly name: string; readonly bytes: Uint8Array }

/** Builds the tree a fold leaves: the nodes that change, and what it replaces. */
class Fold {
  readonly staged: Staged[] = []
  readonly nodes: { readonly part: Part; readonly node: unknown }[] = []
  /** Values (names under `b/`) no row holds any more. */
  readonly retired: string[] = []
  bytes = 0
  stale = 0
  dropped = false
  readonly #reader: Reader
  #pack: { readonly id: string; readonly parts: Uint8Array[]; size: number } | null = null
  constructor(reader: Reader) { this.#reader = reader }

  async tree(level: number, root: readonly Child[], rows: readonly TailRow[]): Promise<{ readonly level: number; readonly root: readonly Child[] }> {
    let children = await this.#update(level, root, rows)
    while (children.length > CHILDREN) {
      children = this.#inner(children)
      level++
    }
    while (level > 0 && children.length === 1) {
      this.stale += children[0]![1][2]
      children = await this.#node(children[0]![1])
      level--
    }
    this.#flush()
    return { level: children.length ? level : 0, root: children }
  }

  /** Nodes this fold wrote are not in the bucket yet. */
  async #node(part: Part): Promise<readonly Child[]> {
    const own = this.nodes.find(n => n.part === part)
    return own ? own.node as readonly Child[] : this.#reader.node<Child[]>(part)
  }

  async #update(level: number, node: readonly Child[], rows: readonly TailRow[]): Promise<readonly Child[]> {
    const changes = new Map<number, TailRow[]>()
    for (const row of rows) {
      const at = slot(node, row[0]), held = changes.get(at)
      if (held) held.push(row)
      else changes.set(at, [row])
    }
    // Read together, then build in order: a pack is filled by one node after the other
    const read = ([, part, more]: Child): Promise<unknown> => Promise.all([this.#reader.node(part), more && this.#reader.node(more)])
    await Promise.all([...changes.keys()].map(async i => node[i] && read(node[i])))
    const next: Child[] = []
    // Neighbours that are written anew are cut together, and a small rest takes in the node after it
    let anew: (Row | Child)[] = []
    const small = (): boolean => anew.length > 0 && (level > 0 ? anew.length < CHILDREN / 4 : (anew as Row[]).reduce((sum, row) => sum + rowCost(row), 0) < LEAF_BYTES / 4)
    const cut = (last: boolean): void => {
      if (anew.length > 0) next.push(...level > 0 ? this.#inner(anew as Child[]) : this.#leaves(anew as Row[], last))
      anew = []
    }
    for (const [i, child] of node.entries()) {
      const mine = changes.get(i) ?? []
      const kept = small() ? null : mine.length === 0 ? child : level > 0 ? null : await this.#change(child, mine)
      if (kept) {
        cut(false)
        next.push(kept)
        continue
      }
      this.stale += child[1][2] + (child[2]?.[2] ?? 0)
      if (level > 0) anew.push(...await this.#update(level - 1, await this.#reader.node<Child[]>(child[1]), mine))
      else anew.push(...this.#apply(await this.#reader.leaf(child), mine))
    }
    if (node.length === 0) anew = this.#apply([], rows)
    cut(true)
    return next
  }

  /** The rows of a leaf with these changes, counted. */
  #apply(held: readonly Row[], changes: readonly TailRow[]): Row[] {
    if (changes.length === 0) return [...held]
    const rows = new Map<string, Value>(held)
    for (const [key, value] of changes) {
      const old = rows.get(key)
      this.bytes += sizeOf(value) - sizeOf(old)
      if (old && 'object' in old && !(value && 'object' in value && value.object === old.object)) this.retired.push(old.object)
      if (old && value === null) this.dropped = true
      if (value === null) rows.delete(key)
      else rows.set(key, value)
    }
    return [...rows].sort(([a], [b]) => cmp(a, b))
  }

  /** The leaf as it was, with these changes beside it; null if they are too many. */
  async #change(child: Child, mine: readonly TailRow[]): Promise<Child | null> {
    const written = new Set((await this.#reader.node<Row[]>(child[1])).map(([key]) => key))
    const before = child[2] ? await this.#reader.node<TailRow[]>(child[2]) : []
    const changes = [...new Map([...before, ...mine])].filter(([key, value]) => value !== null || written.has(key)).sort(([a], [b]) => cmp(a, b))
    const json = utf8(JSON.stringify(changes))
    if (changes.length > LEAF_ROWS / 4 || json.length > Math.min(LEAF_BYTES, 2 * child[1][2]) / 4) return null
    this.#apply(await this.#reader.leaf(child), mine)
    this.stale += child[2]?.[2] ?? 0
    if (changes.length === 0) return [child[0], child[1]]
    const first = changes[0]![0] < child[0] ? changes[0]![0] : child[0]
    const node = this.#write(changes, json)
    return changes.some(([key]) => written.has(key)) ? [first, child[1], node, 1] : [first, child[1], node]
  }

  /** Cut rows into leaves: full ones where rows are appended, else even ones. */
  #leaves(rows: readonly Row[], append: boolean): Child[] {
    const total = rows.reduce((sum, row) => sum + rowCost(row), 0), most = append ? LEAF_BYTES : total / Math.ceil(total / LEAF_BYTES)
    const out: Child[] = []
    for (let i = 0; i < rows.length;) {
      let end = i, size = 0
      while (end < rows.length && end - i < LEAF_ROWS && (end === i || size + rowCost(rows[end]!) / 2 <= most)) size += rowCost(rows[end++]!)
      const leaf = rows.slice(i, end)
      out.push([leaf[0]![0], this.#write(leaf, utf8(JSON.stringify(leaf)))])
      i = end
    }
    return out
  }

  /**
   * The same tree with nothing in these packs, and with `merge` no row that is replaced or deleted. `moved`:
   * leaves an earlier try wrote already, by their old place.
   */
  async move(level: number, node: readonly Child[], packs: ReadonlySet<string>, merge: boolean, moved: Map<string, Child>): Promise<readonly Child[]> {
    const out = await this.#move(level, node, packs, merge, moved)
    this.#flush()
    return out
  }
  async #move(level: number, node: readonly Child[], packs: ReadonlySet<string>, merge: boolean, moved: Map<string, Child>): Promise<readonly Child[]> {
    const place = ([, part, changes]: Child): string => JSON.stringify([part, changes])
    const old = (child: Child): boolean => packs.has(child[1][0]) || (child[2] !== undefined && packs.has(child[2][0])) || (merge && child[3] === 1)
    const held = await Promise.all(node.map(async child => level > 0 ? this.#reader.node<Child[]>(child[1]) : old(child) && !moved.has(place(child)) ? this.#reader.leaf(child) : null))
    const out: Child[] = []
    for (const [i, child] of node.entries()) {
      let next = child
      if (level > 0) {
        const before = held[i] as readonly Child[], after = await this.#move(level - 1, before, packs, merge, moved)
        if (old(child) || after.some((c, j) => c !== before[j])) next = [child[0], this.#write(after, utf8(JSON.stringify(after)))]
      } else if (old(child)) {
        next = moved.get(place(child)) ?? [child[0], this.#write(held[i], utf8(JSON.stringify(held[i])))]
        moved.set(place(child), next)
      }
      out.push(next)
    }
    return out
  }

  #inner(children: readonly Child[]): Child[] {
    const out: Child[] = [], count = Math.ceil(children.length / CHILDREN), size = Math.ceil(children.length / count)
    for (let i = 0; i < children.length; i += size) {
      const node = children.slice(i, i + size)
      out.push([node[0]![0], this.#write(node, utf8(JSON.stringify(node)))])
    }
    return out
  }

  #write(node: unknown, json: Uint8Array): Part {
    if (this.#pack && this.#pack.size + json.length > PACK_BYTES) this.#flush()
    this.#pack ??= { id: crypto.randomUUID(), parts: [], size: 0 }
    const part: Part = [this.#pack.id, this.#pack.size, json.length]
    this.#pack.parts.push(json)
    this.#pack.size += json.length
    this.nodes.push({ part, node })
    return part
  }

  #flush(): void {
    if (!this.#pack) return
    const bytes = new Uint8Array(this.#pack.size)
    let at = 0
    for (const json of this.#pack.parts) { bytes.set(json, at); at += json.length }
    this.staged.push({ name: `p/${this.#pack.id}`, bytes })
    this.#pack = null
  }
}

/**
 * A log in a bucket. What goes through one `ObjectLog` at the same time shares its commits, so a process
 * keeps one for each log it writes. Where requests must not wait for each other's work (a Cloudflare Worker,
 * outside a Durable Object), each request makes its own; then every commit is a put of its own.
 */
export class ObjectLog {
  /** Each write is a transaction of its own, each read sees the newest commit. */
  readonly store: BytesStore
  readonly #bucket: ObjectStorageBucket
  readonly #base: string
  readonly #options: ObjectLogOptions
  #jobs: Job[] = []
  /** Sweeps, between two commits. */
  readonly #turns: (() => Promise<void>)[] = []
  #working = false
  /** Values written for a manifest that did not come into force, by name: used again, or retired by the next commit. */
  readonly #values = new Map<string, { readonly key: string; readonly bytes: Uint8Array; readonly at: number }>()
  #lastPut = 0
  #pacedUntil = 0
  constructor(bucket: ObjectStorageBucket, prefix: string, options: ObjectLogOptions = {}) {
    this.#bucket = bucket
    this.#base = `${prefix.length === 0 || prefix.endsWith('/') ? prefix : `${prefix}/`}log-store/`
    this.#options = options
    const read = async <T>(fn: (store: BytesStore) => Promise<T>): Promise<T> => fn((await this.snapshot()).store)
    const write = <T>(fn: (store: BytesStore) => Promise<T>): Promise<T> => this.transact(snapshot => fn(snapshot.store))
    const snapshot = (): Promise<ObjectLogSnapshot> => this.snapshot()
    this.store = {
      get: k => read(s => s.get(k)),
      getMany: ks => read(s => s.getMany!(ks)),
      keys: p => read(s => s.keys!(p)),
      async *iteratePrefix(p, o) { yield* (await snapshot()).store.iteratePrefix!(p, o) },
      put: (k, v) => write(s => s.put(k, v)),
      putMany: es => write(s => s.putMany!(es)),
      delete: k => write(s => s.delete!(k)),
      deleteMany: ks => write(s => s.deleteMany!(ks)),
      compareAndSwap: (k, e, v) => write(s => s.compareAndSwap!(k, e, v)),
      conditionalBatch: (c, ms) => write(s => s.conditionalBatch!(c, ms)),
    }
  }

  /** The log as of now. */
  snapshot(): Promise<ObjectLogSnapshot> {
    return Snapshot.open(this.#bucket, this.#base)
  }

  /** A read-only store over the log as of its first read (a parent log's content, for the length of a request). */
  readOnly(): BytesStore {
    let opened: Promise<ObjectLogSnapshot> | null = null
    const store = async (): Promise<BytesStore> => (await (opened ??= this.snapshot())).store
    const refuse = (): Promise<never> => Promise.reject(new Error('OBJECT_LOG_STORE_READ_ONLY'))
    return {
      get: async k => (await store()).get(k),
      getMany: async ks => (await store()).getMany!(ks),
      keys: async p => (await store()).keys!(p),
      async *iteratePrefix(p, o) { yield* (await store()).iteratePrefix!(p, o) },
      put: refuse,
      putMany: refuse,
      delete: refuse,
      deleteMany: refuse,
    }
  }

  /**
   * Run `fn` on the log and commit what it wrote, or nothing if it throws. It runs again when another process
   * commits first, so it must do nothing else that lasts; and it must not wait for another transaction of
   * this `ObjectLog`, which comes after it.
   */
  transact<T>(fn: (snapshot: ObjectLogSnapshot) => Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      this.#jobs.push({ fn, resolve: resolve as (value: unknown) => void, reject })
      this.#start()
    })
  }

  /**
   * Tidy the log up. It deletes what was retired longer than `readerGraceMs` ago and writes packs anew that
   * hold what the log dropped, or that are mostly replaced; those go with the next sweep after the grace. A log
   * with nothing to do costs one read. `all` also looks for what a process left that ended in the middle of a
   * commit: it reads the whole tree.
   */
  sweep(options: { readonly now?: number; readonly all?: boolean } = {}): Promise<ObjectLogSweep> {
    return this.#sweep(options.now ?? Date.now(), this.#options.readerGraceMs ?? READER_GRACE_MS, options.all === true)
  }

  #start(): void {
    if (this.#working) return
    this.#working = true
    void this.#work()
  }

  /** Never throws: what fails, fails its own caller. */
  async #work(): Promise<void> {
    // What the same tick asks for goes together
    await Promise.resolve()
    while (this.#jobs.length > 0 || this.#turns.length > 0) {
      // More can arrive while it waits, and nobody else has committed on what it reads afterwards
      const wait = this.#lastPut + SECOND - Date.now()
      if (Date.now() < this.#pacedUntil && wait > 0) await sleep(wait)
      const jobs = this.#jobs
      this.#jobs = []
      if (jobs.length > 0) await this.#commitTogether(jobs)
      await this.#turns.shift()?.()
    }
    this.#working = false
  }

  async #commitTogether(jobs: readonly Job[]): Promise<void> {
    const options = this.#options, stats = options.onStats ? { ...emptyStats(), shared: jobs.length } : undefined
    const until = Date.now() + (options.patienceMs ?? PATIENCE_MS)
    let settle: (() => void)[] | null = null
    try {
      for (let attempt = 0; settle === null && (attempt === 0 || Date.now() < until); attempt++) {
        if (attempt > 0) await sleep(Date.now() < this.#pacedUntil ? this.#pause(until) : Math.random() * Math.min(SECOND, 4 << Math.min(attempt, 8)))
        if (stats) stats.tries = attempt + 1
        const snapshot = await Snapshot.open(this.#bucket, this.#base, stats)
        // An answer holds once the manifest it was given on is in force: until then a job may run again
        const answers: (() => void)[] = []
        for (const job of jobs) {
          try {
            const out = await snapshot.run(job.fn, options)
            answers.push(() => job.resolve(out))
          } catch (error) {
            answers.push(() => job.reject(error))
          }
        }
        if (await this.#commit(snapshot, until, stats)) settle = answers
      }
      settle ??= jobs.map(job => () => job.reject((options.onContention ?? contentionError)()))
    } catch (error) {
      settle = jobs.map(job => () => job.reject(isBusy(error) ? (options.onContention ?? contentionError)() : error))
    }
    try { options.onStats?.(stats!) } catch { /* the commit stands */ }
    for (const done of settle) done()
  }

  /** Write what the snapshot stages. False: another commit came first. */
  async #commit(snapshot: Snapshot, until: number, stats?: ObjectStoreTransactStats): Promise<boolean> {
    const now = Date.now(), options = this.#options, rows = new Map(snapshot.tail)
    const retired: string[] = [], staged: Staged[] = []
    const used = new Set<string>()
    let changed = false
    const missing = new Set((await Promise.all([...snapshot.dirty].map(async ([key, value]) =>
      value === null && !rows.get(key) && (rows.has(key) || !await snapshot.inTree(key)) ? [key] : []))).flat())
    for (const [key, bytes] of snapshot.dirty) {
      if (missing.has(key)) continue
      const old = rows.get(key)
      let value: Value | null = null
      if (bytes && bytes.length <= OBJECT_STORE_INLINE_BYTES) {
        value = { data: encodeBase64(bytes) }
        if (old && 'data' in old && old.data === value.data) continue
      } else if (bytes) {
        // Not one so old that a sweep may take it for a leftover before the manifest names it
        let name = [...this.#values].find(([, held]) => held.key === key && held.at > now - STAGING_MS / 4 && bytesEqual(held.bytes, bytes))?.[0]
        if (name === undefined) {
          name = crypto.randomUUID()
          staged.push({ name: `b/${name}`, bytes })
          this.#values.set(name, { key, bytes, at: now })
        }
        used.add(name)
        // The manifest of an earlier try, thought lost, is in force
        if (old && 'object' in old && old.object === name) continue
        value = { object: name, size: bytes.length }
      }
      changed = true
      if (old && 'object' in old) retired.push(old.object)
      rows.set(key, value)
    }
    if (!changed) return true
    // Values of a commit that lost, unless its manifest came into force after all
    for (const [name, { key }] of this.#values) {
      if (used.has(name)) continue
      const newer = snapshot.tail.get(key), named = newer !== undefined ? newer : await snapshot.inTree(key)
      if (!(named && 'object' in named && named.object === name)) retired.push(name)
    }

    const next = await this.#fold(snapshot, rows, staged, [...rows].reduce((sum, row) => sum + rowCost(row), 0) > (options.tailBytes ?? OBJECT_STORE_TAIL_BYTES))
    let gone = [...snapshot.manifest?.gone ?? [], ...[...retired, ...next.retired].map((name): Gone => [`b/${name}`, now])]
    if (next.folded) gone = await this.#deleteDue(gone, now - (options.readerGraceMs ?? READER_GRACE_MS))
    if (!await this.#stage(staged, now, stats) || !await this.#putManifest({ ...next.manifest, ...listed(gone) }, snapshot, until, stats)) return false
    this.#values.clear()
    return true
  }

  /** The manifest with these rows in the tail, or in the tree. */
  async #fold({ manifest, reader }: Snapshot, rows: ReadonlyMap<string, Value | null>, staged: Staged[], folded: boolean): Promise<{ readonly manifest: Omit<Manifest, 'gone'>; readonly retired: readonly string[]; readonly folded: boolean }> {
    const { gone: _gone, tail: _tail, ...rest } = manifest ?? { id: '', bytes: 0, level: 0, root: [] }
    const id = crypto.randomUUID(), sorted = [...rows].sort(([a], [b]) => cmp(a, b))
    if (!folded) return { manifest: { ...rest, id, ...(sorted.length ? { tail: sorted } : {}) }, retired: [], folded }
    const fold = new Fold(reader), tree = await fold.tree(rest.level, rest.root, sorted)
    this.#take(fold, staged)
    const stale = (rest.stale ?? 0) + fold.stale
    return {
      manifest: { ...rest, ...tree, id, bytes: rest.bytes + fold.bytes, ...(stale ? { stale } : {}), ...(fold.dropped ? { dropped: true as const } : {}) },
      retired: fold.retired, folded,
    }
  }

  #take(fold: Fold, staged: Staged[]): void {
    staged.push(...fold.staged)
    for (const { part, node } of fold.nodes) cacheOf(this.#bucket).set(Reader.partName(this.#base, part), node, 2 * part[2])
  }

  /** Write objects a manifest is to name. False: it took so long that a sweep may take them for leftovers. */
  async #stage(staged: readonly Staged[], since: number, stats?: ObjectStoreTransactStats): Promise<boolean> {
    const started = performance.now()
    for (let i = 0; i < staged.length; i += OBJECT_STORE_STAGE_WRITE_PARALLEL) {
      const results = await Promise.allSettled(staged.slice(i, i + OBJECT_STORE_STAGE_WRITE_PARALLEL).map(({ name, bytes }) =>
        patiently(() => this.#bucket.put(this.#base + name, bytes))))
      const failed = results.find(result => result.status === 'rejected')
      if (failed) throw failed.reason
    }
    if (stats) { stats.sputN += staged.length; stats.sputMs += performance.now() - started }
    return Date.now() - since < STAGING_MS / 2
  }

  /** Put a manifest in the place of the snapshot's. False: another commit came first. */
  async #putManifest(manifest: Manifest, snapshot: Snapshot, until: number, stats?: ObjectStoreTransactStats): Promise<boolean> {
    const name = this.#base + 'manifest', json = JSON.stringify(manifest), started = performance.now()
    const { etag } = snapshot, onlyIf = snapshot.manifest === null ? { etagDoesNotMatch: '*' } : etag !== undefined ? { etagMatches: etag } : {}
    const inForce = async (): Promise<string | undefined> => (await Snapshot.open(this.#bucket, this.#base)).manifest?.id
    let won: boolean | null = null
    while (won === null) {
      try {
        won = await this.#bucket.put(name, json, { onlyIf }) !== null
        // A client that repeats a put by itself reports a conflict with the manifest it wrote
        if (!won) won = await inForce() === manifest.id
      } catch (error) {
        if (!isBusy(error)) {
          // The answer may have been lost on the way back
          if (await inForce().catch(() => undefined) !== manifest.id) throw error
          won = true
          break
        }
        this.#pacedUntil = Date.now() + PACED_MS
        if (Date.now() >= until) throw error
        await sleep(this.#pause(until))
        // Somebody else may have committed: a put that must fail would only take the next one's turn
        if (await inForce() !== snapshot.manifest?.id) won = false
      }
    }
    this.#lastPut = Date.now()
    if (stats) stats.mputMs += performance.now() - started
    return won
  }

  /** A wait of a length of its own, so that processes don't meet again; shorter the longer it has waited. */
  #pause(until: number): number {
    return Math.random() * SECOND * Math.min(1, Math.max(0.05, 1 - 3 * (1 - (until - Date.now()) / PATIENCE_MS)))
  }

  /** Delete what is retired since before `before`; returns what stays listed. */
  async #deleteDue(gone: readonly Gone[], before: number): Promise<Gone[]> {
    const due = gone.filter(([, at]) => at < before)
    for (let i = 0; i < due.length; i += 1000) {
      const names = due.slice(i, i + 1000).map(([name]) => this.#base + name)
      if (!await patiently(() => this.#bucket.delete(names)).then(() => true, () => false)) return [...due.slice(i), ...gone.filter(([, at]) => at >= before)]
    }
    return gone.filter(([, at]) => at >= before)
  }

  /** Objects of a kind, and which of them nothing names. `young`: of some, a commit under way may still name them. */
  async #look(kind: 'p/' | 'b/', named: { has(name: string): boolean }, gone: readonly Gone[], now: number): Promise<{ readonly sizes: ReadonlyMap<string, number>; readonly unnamed: readonly Gone[]; readonly young: boolean }> {
    const known = new Set(gone.map(([name]) => name)), sizes = new Map<string, number>(), unnamed: Gone[] = []
    let young = false, cursor: string | undefined
    do {
      const page = await patiently(() => this.#bucket.list({ prefix: this.#base + kind, ...(cursor !== undefined ? { cursor } : {}) }))
      for (const { key, uploaded, size } of page.objects) {
        const name = key.slice(this.#base.length)
        if (named.has(name.slice(2))) sizes.set(name.slice(2), size)
        else if (known.has(name)) continue
        else if (uploaded.getTime() < now - STAGING_MS) unnamed.push([name, now])
        else young = true
      }
      cursor = page.truncated ? page.cursor : undefined
    } while (cursor !== undefined)
    return { sizes, unnamed, young }
  }

  /**
   * The first try goes on beside this process's commits; if one of them came first, the next takes its turn
   * among them, and the leaves written so far stay good.
   */
  async #sweep(now: number, graceMs: number, all: boolean): Promise<ObjectLogSweep> {
    const moved = new Map<string, Child>(), since = Date.now()
    const attempt = async (): Promise<ObjectLogSweep | null> => {
      const snapshot = await Snapshot.open(this.#bucket, this.#base), staged: Staged[] = []
      if (snapshot.manifest === null) return { deleted: 0, done: true }
      const before = snapshot.manifest.gone ?? []
      const next = await this.#fold(snapshot, snapshot.tail, staged, snapshot.tail.size > 0 && (all || [...snapshot.tail.values()].includes(null)))
      let { stale = 0, dropped = false, unlisted = false, ...rest } = next.manifest
      const packs = all || dropped || stale > Math.max(STALE_BYTES, rest.bytes / 4), values = all || unlisted
      const gone = await this.#deleteDue(before, now - graceMs)
      const deleted = before.length - gone.length
      if (!deleted && !next.folded && !packs && !values) return { deleted, done: gone.length === 0 }
      gone.push(...next.retired.map((name): Gone => [`b/${name}`, now]))
      if (values) {
        const found = await this.#look('b/', await valuesOf(snapshot.reader, rest), gone, now)
        gone.push(...found.unnamed)
        unlisted = found.young
      }
      if (packs) {
        const merge = all || dropped, live = await packsOf(snapshot.reader, rest.level, rest.root, merge)
        const found = await this.#look('p/', live, gone, now)
        gone.push(...found.unnamed)
        // What was dropped leaves every pack, else only those go that are half empty
        const old = [...found.sizes].filter(([pack, size]) => live.get(pack)! < (merge ? size : size / 2))
        const fold = new Fold(snapshot.reader), some = new Set(old.slice(0, SWEEP_PACKS).map(([pack]) => pack))
        rest = { ...rest, root: await fold.move(rest.level, rest.root, some, merge, moved) }
        this.#take(fold, staged)
        gone.push(...[...some].map((pack): Gone => [`p/${pack}`, now]))
        if (!found.young && old.length <= SWEEP_PACKS) { stale = 0; dropped = false }
      }
      const won = await this.#stage(staged, since) && await this.#putManifest({
        ...rest, ...(stale ? { stale } : {}), ...(dropped ? { dropped } : {}), ...(unlisted ? { unlisted } : {}), ...listed(gone),
      }, snapshot, since + PATIENCE_MS)
      return won ? { deleted, done: gone.length === 0 && !dropped && !unlisted } : null
    }
    let done = await attempt()
    for (let tries = 0; done === null && tries < 8; tries++) done = await this.#inTurn(attempt)
    return done ?? { deleted: 0, done: false }
  }

  #inTurn<T>(fn: () => Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      this.#turns.push(() => fn().then(resolve, reject))
      this.#start()
    })
  }
}

export interface ObjectLogSweep {
  /** How many objects it deleted. */
  readonly deleted: number
  /** Nothing is left for a sweep. If not, sweep again after the grace: then a quiet log keeps no waste. */
  readonly done: boolean
}

/** `gone` as far as a manifest takes it. */
const listed = (gone: readonly Gone[]): Pick<Manifest, 'gone' | 'unlisted'> => ({
  ...(gone.length ? { gone: gone.slice(-MAX_GONE) } : {}), ...(gone.length > MAX_GONE ? { unlisted: true as const } : {}),
})

/** The packs a tree uses, and how many bytes of each; with `merge` not those of leaves `move` merges. */
async function packsOf(reader: Reader, level: number, node: readonly Child[], merge: boolean, packs = new Map<string, number>()): Promise<ReadonlyMap<string, number>> {
  for (const [, part, changes, over] of node) {
    for (const [pack, , length] of changes ? [part, changes] : [part]) packs.set(pack, (packs.get(pack) ?? 0) + (merge && over ? 0 : length))
  }
  if (level > 0) for (const child of await Promise.all(node.map(([, part]) => reader.node<Child[]>(part)))) await packsOf(reader, level - 1, child, merge, packs)
  return packs
}

/** The names of all values that are objects. */
async function valuesOf(reader: Reader, { level, root, tail = [] }: Pick<Manifest, 'level' | 'root' | 'tail'>): Promise<Set<string>> {
  const names = new Set<string>()
  const add = (rows: readonly TailRow[]): void => { for (const [, value] of rows) if (value && 'object' in value) names.add(value.object) }
  const walk = async (at: number, node: readonly Child[]): Promise<void> => {
    if (at > 0) for (const [, part] of node) await walk(at - 1, await reader.node<Child[]>(part))
    else for (const rows of await Promise.all(node.map(child => reader.leaf(child)))) add(rows)
  }
  await walk(level, root)
  add(tail)
  return names
}
