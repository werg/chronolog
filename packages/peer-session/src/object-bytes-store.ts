/**
 * Storage-agnostic object-store `BytesStore` for hosting a Chronolog `LogService` on any
 * S3/R2/GCS/MinIO/blob bucket with atomic conditional puts (`onlyIf.etagMatches`).
 *
 * Object stores charge for each put, so an ordinary commit is one conditional put:
 * - `<prefix>log-store/manifest` holds a B-tree's index over immutable packs, and a bounded tail: the
 *   changes since the last fold, small public content included. A commit that fits the tail writes the
 *   manifest and nothing else; one that does not folds the tail into packs first.
 * - Values over 12 KiB are objects of their own, staged before the manifest that names them.
 * - Content (`casStore`) leaves the tail in batches, into 512 KiB packs under
 *   `<prefix>log-cas-store/manifest`. A Bloom filter in that manifest, cached per isolate, answers
 *   misses without a read. (`<prefix>log-cas-kv/` is only read: logs written before content was packed.)
 * - The manifest also lists what commits retired. Readers of an older manifest get a grace period; a
 *   later fold or `sweepObjectLogGarbage` then deletes it.
 */
import type { BytesStore } from '@chronolog/records'

export interface ObjectStorageObject {
  readonly etag?: string
  arrayBuffer(): Promise<ArrayBuffer>
  json<T = unknown>(): Promise<T>
  text(): Promise<string>
}

export interface ObjectStorageListedObject {
  readonly key: string
  readonly uploaded: Date
}

export interface ObjectStorageListResult {
  readonly objects: readonly ObjectStorageListedObject[]
  readonly truncated: boolean
  readonly cursor?: string
}

export interface ObjectStoragePutOptions {
  readonly onlyIf?: {
    readonly etagMatches?: string
    readonly etagDoesNotMatch?: string
  }
}

/** Minimal object-bucket contract satisfied directly by Cloudflare R2Bucket, S3/GCS adapters, or in-memory buckets. */
export interface ObjectStorageBucket {
  get(key: string): Promise<ObjectStorageObject | null>
  put(key: string, value: Uint8Array | ArrayBuffer | string, options?: ObjectStoragePutOptions): Promise<unknown>
  delete(keys: string | string[]): Promise<void>
  list(options?: { readonly prefix?: string; readonly cursor?: string }): Promise<ObjectStorageListResult>
}

export interface ObjectStoreTransactStats {
  mgetMs: number
  lgetMs: number
  lgetN: number
  bgetMs: number
  bgetN: number
  cgetMs: number
  cgetN: number
  cputMs: number
  cputN: number
  sputMs: number
  sputN: number
  mputMs: number
  tries: number
}

export interface ObjectLogStoreOptions {
  /** Optional total byte limit across log + CAS writes. */
  readonly maxBytes?: number
  /** Optional custom error factory when `maxBytes` is exceeded. */
  readonly onStorageLimit?: (projectedBytes: number, maxBytes: number) => Error
  /** Optional custom error factory when optimistic CAS retries are exhausted. */
  readonly onContention?: (kind: 'log' | 'cas') => Error
  /** Maximum optimistic retry attempts on ETag contention (default 8). */
  readonly maxAttempts?: number
  /**
   * How much of the newest changes the manifest carries (default `OBJECT_STORE_TAIL_BYTES`). With 0 every
   * commit writes packs; a tail already stored is read and folded all the same.
   */
  readonly tailBytes?: number
  /** Reader grace window before retired packs/bodies are deleted by `sweepObjectLogGarbage` (default 10 min). */
  readonly readerGraceMs?: number
  /** Optional stats callback invoked after each transaction completes or fails. */
  readonly onStats?: (stats: ObjectStoreTransactStats) => void
}

type Value = { readonly data: string } | { readonly object: string; readonly size: number }
type Leaf = [string, Value][]
/** A change the index does not hold yet (null: deleted). */
type TailRow = readonly [key: string, value: Value | null]
/** `key`: where a body was the value, so what is about to be deleted can be looked up once more. */
type Gone = readonly [name: string, retiredAtMs: number, key?: string]
type Part = [pack: string, offset: number]
type Boundary = [first: string, pack: string, offset: number, additions?: Part]
type Manifest = {
  readonly bytes: number
  readonly leaves?: Boundary[]
  /** The index of a manifest with a tail: under another name, so a host that knows no tails fails instead of losing one. */
  readonly tree?: Boundary[]
  readonly tail?: readonly TailRow[]
  /** Packs and bodies earlier commits retired, not deleted yet. */
  readonly gone?: readonly Gone[]
  /** No `retired/` record exists: only a manifest that never spilled `gone`, or was swept since, says so. */
  readonly swept?: true
  readonly bloom?: string
  /** No content of this log is under `log-cas-kv/`. */
  readonly packedOnly?: boolean
}

/** Pack small records (including 4 KiB WASI RAM pages and ML-DSA-65 signed facts) inline in index packs. */
export const OBJECT_STORE_INLINE_BYTES = 12288
export const OBJECT_STORE_STAGE_WRITE_PARALLEL = 12
export const OBJECT_STORE_PAGE_READ_PARALLEL = 12
export const OBJECT_STORE_CAS_IO_PARALLEL = 16
/** The changes a manifest carries before a commit folds them into packs. */
export const OBJECT_STORE_TAIL_BYTES = 64 * 1024
export const OBJECT_STORE_CAS_BLOOM_BYTES = 4096

const LEAF_PAYLOAD = 48 * 1024
const INDEX_PACK_BYTES = 384 * 1024
const CAS_LEAF_PAYLOAD = 128 * 1024
const CAS_INDEX_PACK_BYTES = 512 * 1024
const READER_GRACE_MS = 10 * 60_000
const MAX_CACHED_BODY = 64 * 1024
/** Retired names a manifest lists before they move to a `retired/` record. */
const MAX_GONE = 1024
const CONTENT = 'c:'

const emptyStats = (): ObjectStoreTransactStats => ({
  mgetMs: 0, lgetMs: 0, lgetN: 0, bgetMs: 0, bgetN: 0,
  cgetMs: 0, cgetN: 0, cputMs: 0, cputN: 0, sputMs: 0, sputN: 0, mputMs: 0, tries: 0,
})

const defaultStorageLimitError = (projectedBytes: number, maxBytes: number): Error =>
  Object.assign(new Error(`Object log storage limit exceeded (${projectedBytes} > ${maxBytes})`), { code: 'OBJECT_STORE_LIMIT' })

const defaultContentionError = (kind: 'log' | 'cas'): Error =>
  Object.assign(new Error(kind === 'cas' ? 'Concurrent CAS pack writes; retry' : 'Concurrent log writes; retry'), { code: 'OBJECT_STORE_BUSY' })

class ScopedTtlCache<V> {
  readonly #values = new Map<string, { value: V; until: number; scope?: object }>()
  readonly #inflight = new Map<string, Promise<V>>()
  readonly #ttlMs: number
  readonly #maxEntries: number
  constructor(ttlMs: number, maxEntries: number) {
    this.#ttlMs = ttlMs
    this.#maxEntries = maxEntries
  }
  peek(key: string, scope?: object): V | undefined {
    const entry = this.#values.get(key)
    if (!entry) return undefined
    if (entry.until <= Date.now() || (scope !== undefined && entry.scope !== scope)) {
      this.#values.delete(key)
      return undefined
    }
    this.#values.delete(key)
    this.#values.set(key, entry)
    return entry.value
  }
  set(key: string, value: V, scope?: object): void {
    this.#values.delete(key)
    this.#values.set(key, { value, until: Date.now() + this.#ttlMs, ...(scope !== undefined ? { scope } : {}) })
    while (this.#values.size > this.#maxEntries) {
      const oldest = this.#values.keys().next().value
      if (oldest === undefined) break
      this.#values.delete(oldest)
    }
  }
  delete(key: string): void {
    this.#values.delete(key)
  }
  async get(key: string, load: () => Promise<V>, scope?: object): Promise<V> {
    const hit = this.peek(key, scope)
    if (hit !== undefined) return hit
    let pending = this.#inflight.get(key)
    if (!pending) {
      pending = load().then(value => {
        this.set(key, value, scope)
        return value
      }).finally(() => { this.#inflight.delete(key) })
      this.#inflight.set(key, pending)
    }
    return pending
  }
  clear(): void {
    this.#values.clear()
    this.#inflight.clear()
  }
}

// Scoped to their bucket instance; callers always receive private byte copies.
const indexes = new ScopedTtlCache<Leaf[]>(60_000, 4096)
const bodies = new ScopedTtlCache<Uint8Array>(60_000, 2048)
const casValues = new ScopedTtlCache<Uint8Array>(60_000, 4096)
const packedManifests = new ScopedTtlCache<Manifest & { readonly exists: boolean }>(60_000, 512)

/** Clear isolate-wide immutable object caches (useful between isolated test runs). */
export function clearObjectStoreCaches(): void {
  indexes.clear()
  bodies.clear()
  casValues.clear()
  packedManifests.clear()
}

function referencedPacks(leaves: readonly Boundary[]): Set<string> {
  const ids = new Set<string>()
  for (const [, id, , extra] of leaves) {
    ids.add(id)
    if (extra) ids.add(extra[0])
  }
  return ids
}

function bloomHashes(key: string): [number, number] {
  let h1 = 0x811c9dc5
  let h2 = 0x9e3779b1
  for (let i = 0; i < key.length; i++) {
    const c = key.charCodeAt(i)
    h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b) >>> 0
  }
  return [h1, h2 | 1]
}

function bloomAdd(bits: Uint8Array, key: string): void {
  const mask = bits.length * 8 - 1
  const [h1, h2] = bloomHashes(key)
  for (let i = 0; i < 4; i++) {
    const bit = (h1 + i * h2) & mask
    bits[bit >>> 3]! |= 1 << (bit & 7)
  }
}

function bloomMayContain(bits: Uint8Array, key: string): boolean {
  const mask = bits.length * 8 - 1
  const [h1, h2] = bloomHashes(key)
  for (let i = 0; i < 4; i++) {
    const bit = (h1 + i * h2) & mask
    if ((bits[bit >>> 3]! & (1 << (bit & 7))) === 0) return false
  }
  return true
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

const valueLength = (v?: Value): number => (!v ? 0 : 'size' in v ? v.size : atob(v.data).length)
const bytesEqual = (a: Uint8Array | null, b: Uint8Array | null): boolean =>
  a === null || b === null ? a === b : a.length === b.length && a.every((v, i) => v === b[i])
const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

function findInLeaf(rows: Leaf, key: string): Value | undefined {
  let lo = 0, hi = rows.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1
    const k = rows[mid]![0]
    if (k === key) return rows[mid]![1]
    if (k < key) lo = mid + 1
    else hi = mid - 1
  }
  return undefined
}

/** What a change costs the manifest (an upper bound of its JSON, for keys and values as this store writes them). */
const inlineCost = (key: string, bytes: number): number => 2 * key.length + 24 + (bytes > OBJECT_STORE_INLINE_BYTES ? 128 : 4 * Math.ceil(bytes / 3))
const rowCost = ([key, value]: TailRow): number => 2 * key.length + 24 + (value === null ? 0 : 'data' in value ? value.data.length : 128)

function normalizePrefix(prefix: string): string {
  return prefix.length === 0 || prefix.endsWith('/') ? prefix : `${prefix}/`
}

interface BtreeOptions {
  readonly base: string
  readonly bodyBase?: string
  readonly leafPayload: number
  readonly indexPackBytes: number
  readonly maxLeafRows: number
  readonly maxBytes?: number | undefined
  readonly onStorageLimit?: ((projectedBytes: number, maxBytes: number) => Error) | undefined
  readonly stats?: ObjectStoreTransactStats | undefined
  readonly isCas?: boolean
  readonly useManifestCache?: boolean
  readonly tailBytes?: number
  readonly readerGraceMs?: number | undefined
}

async function openBtree(bucket: ObjectStorageBucket, opts: BtreeOptions) {
  const { base, leafPayload, indexPackBytes, maxLeafRows, maxBytes, onStorageLimit, stats, isCas, useManifestCache, tailBytes = 0 } = opts
  const head = base + 'manifest'
  const cachedManifest = useManifestCache ? packedManifests.peek(head, bucket) : undefined
  let object: ObjectStorageObject | null = null
  let manifest: Manifest
  let exists: boolean
  if (cachedManifest !== undefined) {
    manifest = cachedManifest
    exists = cachedManifest.exists
  } else {
    const tMget = performance.now()
    object = await bucket.get(head)
    manifest = object ? await object.json<Manifest>() : { leaves: [], bytes: 0, swept: true }
    exists = object !== null
    if (stats) {
      if (isCas) { stats.cgetN += 1; stats.cgetMs += performance.now() - tMget }
      else stats.mgetMs += performance.now() - tMget
    }
    if (isCas) packedManifests.set(head, { ...manifest, exists }, bucket)
  }
  const { bytes } = manifest
  const leaves = manifest.tree ?? manifest.leaves ?? []
  const tail = new Map<string, Value | null>(manifest.tail ?? [])
  const bloomBytes = typeof manifest.bloom === 'string' ? decodeBase64(manifest.bloom) : null
  const graceMs = opts.readerGraceMs ?? READER_GRACE_MS
  const dirty = new Map<string, Uint8Array | null>()
  const cached = new Map<string, Promise<Leaf[]>>()

  const part = async (id: string, offset: number): Promise<Leaf> => {
    let p = cached.get(id)
    if (!p) {
      p = indexes.get(base + id, async () => {
        const t0 = performance.now()
        const obj = await bucket.get(base + id)
        if (stats) {
          if (isCas) { stats.cgetN += 1; stats.cgetMs += performance.now() - t0 }
          else { stats.lgetN += 1; stats.lgetMs += performance.now() - t0 }
        }
        if (!obj) throw new Error('Missing object-store index leaf')
        return obj.json<Leaf[]>()
      }, bucket)
      cached.set(id, p)
    }
    const rows = (await p)[offset]
    if (!rows) throw new Error('Missing object-store index range')
    return rows
  }
  /** What the index holds for a leaf, without the tail. */
  async function packed(boundary: Boundary | undefined): Promise<Leaf> {
    if (!boundary) return []
    const [, id, offset, extra] = boundary
    if (!extra) return part(id, offset)
    const [existing, additions] = await Promise.all([part(id, offset), part(...extra)])
    return existing.concat(additions).sort(([a], [b]) => cmp(a, b))
  }
  let tailBySlot: Map<number, TailRow[]> | undefined
  /** Leaf `i` as of this manifest: the tail's rows over the index's. */
  async function leaf(i: number): Promise<Leaf> {
    if (!tailBySlot) {
      tailBySlot = new Map()
      for (const row of tail) {
        const at = slot(row[0]), rows = tailBySlot.get(at)
        if (rows) rows.push(row)
        else tailBySlot.set(at, [row])
      }
    }
    const rows = await packed(leaves[i]), newer = tailBySlot.get(i)
    if (!newer) return rows
    const merged = new Map<string, Value>(rows)
    for (const [key, value] of newer) {
      if (value === null) merged.delete(key)
      else merged.set(key, value)
    }
    return [...merged].sort(([a], [b]) => cmp(a, b))
  }
  async function lookup(key: string): Promise<Value | undefined> {
    const newer = tail.get(key)
    if (newer !== undefined) return newer ?? undefined
    const boundary = leaves[slot(key)]
    return boundary && lookupPacked(boundary, key)
  }
  async function lookupPacked([, id, offset, extra]: Boundary, key: string): Promise<Value | undefined> {
    const added = extra ? findInLeaf(await part(...extra), key) : undefined
    return added ?? findInLeaf(await part(id, offset), key)
  }
  function slot(key: string): number {
    let lo = 0, hi = leaves.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (leaves[mid]![0] <= key) lo = mid + 1
      else hi = mid
    }
    return Math.max(0, lo - 1)
  }
  async function readValue(v: Value): Promise<Uint8Array> {
    if ('data' in v) return decodeBase64(v.data)
    const load = async (): Promise<Uint8Array> => {
      const t0 = performance.now()
      const body = await bucket.get(v.object)
      if (stats) {
        if (isCas) { stats.cgetN += 1; stats.cgetMs += performance.now() - t0 }
        else { stats.bgetN += 1; stats.bgetMs += performance.now() - t0 }
      }
      if (!body) throw new Error('Missing object-store value')
      return new Uint8Array(await body.arrayBuffer())
    }
    if (v.size > MAX_CACHED_BODY) return load()
    return (await bodies.get(v.object, load, bucket)).slice()
  }
  async function get(key: string): Promise<Uint8Array | null> {
    if (dirty.has(key)) return dirty.get(key)?.slice() ?? null
    const v = await lookup(key)
    if (!v) return null
    return readValue(v)
  }
  function view(ns: string): BytesStore {
    async function* rangeEntries(prefix = '', after?: string, before?: string, limit = Infinity, width = 1) {
      const p = ns + prefix
      const first = slot(after !== undefined && ns + after > p ? ns + after : p)
      const staged = new Map<number, string[]>()
      for (const k of dirty.keys()) {
        if (!k.startsWith(p)) continue
        const i = slot(k)
        const keys = staged.get(i)
        if (keys) keys.push(k)
        else staged.set(i, [k])
      }
      const totalLeaves = Math.max(1, leaves.length)
      let endLeaf = totalLeaves - 1
      if (before !== undefined && leaves.length > 0) {
        endLeaf = Math.min(endLeaf, slot(ns + before))
      }
      const prefetched = new Map<number, Promise<Leaf>>()
      const getLeaf = (idx: number): Promise<Leaf> => {
        const hit = prefetched.get(idx)
        if (hit) return hit
        if ((before !== undefined || limit > 4) && endLeaf > first) {
          const upto = Math.min(endLeaf, idx + OBJECT_STORE_PAGE_READ_PARALLEL - 1)
          for (let j = idx; j <= upto; j++) {
            if (j > first && !leaves[j]![0].startsWith(p)) break
            if (!prefetched.has(j)) prefetched.set(j, leaf(j))
          }
          return prefetched.get(idx) ?? leaf(idx)
        }
        return leaf(idx)
      }
      for (let i = first; i <= endLeaf && limit > 0; i++) {
        if (i > first && leaves[i] && !leaves[i]![0].startsWith(p)) break
        const existing = await getLeaf(i)
        const values = new Map(existing)
        const keys = [...values.keys()]
        let batch: { name: string; fullKey: string; value?: Value | undefined }[] = []
        const changes = staged.get(i)
        for (const k of changes ? [...new Set([...keys, ...changes])].sort() : keys) {
          if (!k.startsWith(p)) continue
          const name = k.slice(ns.length)
          if (before !== undefined && name >= before) {
            if (batch.length) yield batch
            return
          }
          if ((after !== undefined && name <= after) || dirty.get(k) === null) continue
          const value = dirty.has(k) ? undefined : values.get(k)
          const large = value !== undefined && 'size' in value && value.size > MAX_CACHED_BODY
          if (large && batch.length) { yield batch; batch = [] }
          batch.push({ name, fullKey: k, value })
          limit--
          if (large || batch.length >= width || limit <= 0) { yield batch; batch = [] }
          if (limit <= 0) return
        }
        if (batch.length) yield batch
      }
    }
    async function keys(prefix = ''): Promise<string[]> {
      const result: string[] = []
      for await (const batch of rangeEntries(prefix)) {
        for (const item of batch) result.push(item.name)
      }
      return result
    }
    const read = (k: string) => get(ns + k)
    return {
      get: read,
      getMany: ks => Promise.all(ks.map(read)),
      keys,
      async put(k, v) { dirty.set(ns + k, v.slice()) },
      async putMany(es) { for (const e of es) dirty.set(ns + e.key, e.value.slice()) },
      async delete(k) { dirty.set(ns + k, null) },
      async deleteMany(ks) { for (const k of ks) dirty.set(ns + k, null) },
      async compareAndSwap(k, expected, v) {
        if (!bytesEqual(await read(k), expected)) return false
        dirty.set(ns + k, v.slice())
        return true
      },
      async conditionalBatch(cond, changes) {
        if (changes.length > 128 || new Set(changes.map(c => c.key)).size !== changes.length) {
          throw new Error('Invalid conditional batch')
        }
        if (!bytesEqual(await read(cond.key), cond.expected)) return false
        for (const c of changes) dirty.set(ns + c.key, c.value?.slice() ?? null)
        return true
      },
      async *iteratePrefix(p, iterOpts) {
        const width = (Number.isFinite(iterOpts?.limit) || iterOpts?.before !== undefined) ? OBJECT_STORE_PAGE_READ_PARALLEL : 1
        for await (const batch of rangeEntries(p, iterOpts?.after, iterOpts?.before, iterOpts?.limit, width)) {
          const results = await Promise.allSettled(batch.map(async item => {
            if (dirty.has(item.fullKey)) return dirty.get(item.fullKey)!.slice()
            if (item.value !== undefined) return readValue(item.value)
            return get(item.fullKey)
          }))
          for (const [index, result] of results.entries()) {
            if (result.status === 'rejected') throw result.reason
            yield { key: batch[index]!.name, value: result.value! }
          }
        }
      },
    }
  }
  async function commit(extraBytes = 0): Promise<boolean> {
    let total = bytes
    const now = Date.now()
    const retired: Gone[] = []
    const replacement = new Map<number, Boundary[]>()
    const staged: Gone[] = []
    const pending: { name: string; value: Uint8Array | string; index?: Leaf[]; key?: string }[] = []
    let next = leaves
    let gone = manifest.gone ?? []
    let swept = manifest.swept === true
    const rows = new Map(tail)
    try {
      const touched = [...new Set([...dirty.keys()].map(slot))]
      for (let at = 0; at < touched.length; at += OBJECT_STORE_PAGE_READ_PARALLEL) {
        await Promise.all(touched.slice(at, at + OBJECT_STORE_PAGE_READ_PARALLEL).map(i => packed(leaves[i])))
      }
      let changes = 0
      for (const [k, v] of dirty) {
        const old = await lookup(k)
        if (!v && !old) continue
        const inline = v && v.length <= OBJECT_STORE_INLINE_BYTES ? encodeBase64(v) : undefined
        if (inline !== undefined && old && 'data' in old && old.data === inline) continue
        changes++
        if (old && 'object' in old) retired.push([old.object, now, k])
        total += (v?.length ?? 0) - valueLength(old)
        if (!v) {
          const boundary = leaves[slot(k)]
          if (boundary && await lookupPacked(boundary, k)) rows.set(k, null)
          else rows.delete(k)
        }
        else if (inline !== undefined) rows.set(k, { data: inline })
        else {
          const name = (opts.bodyBase ?? base) + crypto.randomUUID()
          pending.push({ name, value: v, key: k })
          rows.set(k, { object: name, size: v.length })
        }
      }
      if (!changes) return true
      if (maxBytes !== undefined && total + extraBytes > maxBytes && total > bytes) {
        throw (onStorageLimit ?? defaultStorageLimitError)(total + extraBytes, maxBytes)
      }
      if ([...rows].reduce((sum, row) => sum + rowCost(row), 0) > tailBytes) await fold()
      // The record names only what the manifest in force retired: whether this commit's comes into force is open
      if (gone.length && gone.length + retired.length > MAX_GONE) {
        pending.push({ name: base + 'retired/' + crypto.randomUUID(), value: JSON.stringify(gone) })
        gone = []
        swept = false
      }
      gone = [...gone, ...retired]
      for (let i = 0; i < pending.length; i += OBJECT_STORE_STAGE_WRITE_PARALLEL) {
        const batch = pending.slice(i, i + OBJECT_STORE_STAGE_WRITE_PARALLEL)
        staged.push(...batch.map(({ name, key }): Gone => key === undefined ? [name, now] : [name, now, key]))
        const t0 = performance.now()
        const results = await Promise.allSettled(batch.map(async ({ name, value }) => bucket.put(name, value)))
        if (stats) {
          if (isCas) { stats.cputN += batch.length; stats.cputMs += performance.now() - t0 }
          else { stats.sputN += batch.length; stats.sputMs += performance.now() - t0 }
        }
        const failed = results.find(result => result.status === 'rejected')
        if (failed) throw failed.reason
      }
    } catch (e) {
      await deleteNames(staged.map(([name]) => name))
      throw e
    }

    /** Move the tail into the index: stage the packs it needs and set `next`. Also delete what is past the grace period. */
    async function fold(): Promise<void> {
      const changed = new Map<number, Map<string, Value>>()
      const touched = [...new Set([...rows.keys()].map(slot))].sort((a, b) => a - b)
      for (let at = 0; at < touched.length; at += OBJECT_STORE_PAGE_READ_PARALLEL) {
        const batch = touched.slice(at, at + OBJECT_STORE_PAGE_READ_PARALLEL)
        const held = await Promise.all(batch.map(i => packed(leaves[i])))
        batch.forEach((i, j) => changed.set(i, new Map(held[j])))
      }
      for (const [k, value] of rows) {
        // Content is looked for in the tail and in its own packs, never here
        if (!isCas && k.startsWith(CONTENT)) throw new Error('Content must leave the tail before a fold')
        const held = changed.get(slot(k))!
        if (value === null) held.delete(k)
        else held.set(k, value)
      }
      rows.clear()
      let pack: Leaf[] = [], encoded: string[] = [], size = 2
      let id = 'index/' + crypto.randomUUID()
      const flush = () => {
        if (!pack.length) return
        pending.push({ name: base + id, value: '[' + encoded.join(',') + ']', index: pack })
        pack = []
        encoded = []
        size = 2
        id = 'index/' + crypto.randomUUID()
      }
      const encoder = new TextEncoder()
      function stage(index: Leaf, json: string, len: number): Part {
        if (size + len > indexPackBytes) flush()
        const ref: Part = [id, pack.length]
        pack.push(index)
        encoded.push(json)
        size += len
        return ref
      }
      for (const [i, rows] of changed) {
        const boundary = leaves[i]
        if (boundary) {
          const [, original, offset] = boundary
          const existing = await part(original, offset)
          const substantial = existing.length >= 8 || existing.some(([, v]) => 'data' in v && v.data.length >= 1024)
          if (substantial && rows.size <= existing.length + 32 &&
              existing.every(([key, value]) => rows.get(key) === value)) {
            const keys = new Set(existing.map(([key]) => key))
            const extra = [...rows].filter(([key]) => !keys.has(key)).sort(([a], [b]) => cmp(a, b))
            if (!extra.length) {
              replacement.set(i, [[existing[0]![0], original, offset]])
              continue
            }
            const json = JSON.stringify(extra)
            const cost = encoder.encode(json).length + 1
            if (cost <= leafPayload / 4) {
              const first = extra[0]![0] < existing[0]![0] ? extra[0]![0] : existing[0]![0]
              replacement.set(i, [[first, original, offset, stage(extra, json, cost)]])
              continue
            }
          }
        }
        const sorted = [...rows].sort(([a], [b]) => cmp(a, b))
        const ranges: Boundary[] = []
        for (let j = 0; j < sorted.length;) {
          let end = j, payload = 0
          while (end < sorted.length && end - j < maxLeafRows) {
            const value = sorted[end]![1]
            payload += 'data' in value ? value.data.length : 0
            if (end > j && payload > leafPayload) break
            end++
          }
          const index = sorted.slice(j, end)
          const json = JSON.stringify(index)
          const len = encoder.encode(json).length + 1
          ranges.push([sorted[j]![0], ...stage(index, json, len)])
          j = end
        }
        replacement.set(i, ranges)
      }
      flush()
      next = leaves.length ? leaves.flatMap((b, i) => replacement.get(i) ?? [b]) : (replacement.get(0) ?? [])
      const unused = referencedPacks(leaves)
      for (const name of referencedPacks(next)) unused.delete(name)
      for (const name of unused) retired.push([base + name, now])
      const due = gone.filter(([, at]) => at + graceMs < now)
      if (due.length) {
        await deleteNames(due.map(([name]) => name))
        gone = gone.filter(([, at]) => at + graceMs >= now)
      }
    }

    let nextBloom: string | undefined
    if (isCas) {
      const nextBloomBytes = bloomBytes
        ? bloomBytes.slice()
        : (leaves.length === 0 ? new Uint8Array(OBJECT_STORE_CAS_BLOOM_BYTES) : null)
      if (nextBloomBytes) {
        for (const [k, v] of dirty) if (v !== null) bloomAdd(nextBloomBytes, k)
        nextBloom = encodeBase64(nextBloomBytes)
      }
    }
    const nextPackedOnly = manifest.packedOnly === true || !exists
    const nextManifest: Manifest = {
      bytes: total,
      ...(rows.size ? { tree: next, tail: [...rows].sort(([a], [b]) => cmp(a, b)) } : { leaves: next }),
      ...(gone.length ? { gone } : {}),
      ...(swept ? { swept: true as const } : {}),
      ...(nextBloom !== undefined ? { bloom: nextBloom } : {}),
      ...(nextPackedOnly ? { packedOnly: true } : {}),
    }
    const tMput = performance.now()
    const won = await bucket.put(head, JSON.stringify(nextManifest), {
      onlyIf: object ? (object.etag !== undefined ? { etagMatches: object.etag } : {}) : { etagDoesNotMatch: '*' },
    })
    if (stats) {
      if (isCas) { stats.cputN += 1; stats.cputMs += performance.now() - tMput }
      else stats.mputMs += performance.now() - tMput
    }
    if (!won) {
      // A bucket client that repeats a put by itself reports a conflict although the manifest arrived:
      // what the manifest in force names stays
      const current = await openBtree(bucket, { ...opts, useManifestCache: false })
      await deleteNames(await current.unnamed(staged))
      return false
    }
    if (isCas) packedManifests.set(head, { ...nextManifest, exists: true }, bucket)
    for (const { name, value, index } of pending) {
      if (index) indexes.set(name, index, bucket)
      else if (value instanceof Uint8Array && value.length <= MAX_CACHED_BODY) bodies.set(name, value.slice(), bucket)
    }
    return true
  }

  async function deleteNames(names: readonly string[]): Promise<void> {
    for (let i = 0; i < names.length; i += 1000) await bucket.delete(names.slice(i, i + 1000))
  }
  /** Of these names, those this manifest does not use. */
  async function unnamed(candidates: readonly Gone[]): Promise<string[]> {
    const packs = referencedPacks(leaves), out: string[] = []
    for (let i = 0; i < candidates.length; i += OBJECT_STORE_PAGE_READ_PARALLEL) {
      await Promise.all(candidates.slice(i, i + OBJECT_STORE_PAGE_READ_PARALLEL).map(async ([name, , key]) => {
        const value = key === undefined ? undefined : await lookup(key)
        const used = key === undefined ? name.startsWith(base) && packs.has(name.slice(base.length)) : value !== undefined && 'object' in value && value.object === name
        if (!used) out.push(name)
      }))
    }
    return out
  }

  return {
    exists,
    unnamed,
    deleteNames,
    fromCache: cachedManifest !== undefined,
    packedOnly: manifest.packedOnly === true,
    mayContain: (key: string) => bloomBytes === null || bloomMayContain(bloomBytes, key),
    leaves,
    bytes,
    dirty,
    view,
    commit,
    /** The tail's rows under a namespace. */
    tailRows: (ns: string): [key: string, value: Value | null][] =>
      [...tail].filter(([key]) => key.startsWith(ns)).map(([key, value]) => [key.slice(ns.length), value]),
    tailValue: (key: string) => tail.get(key),
    /** How much more the tail takes, after the changes staged so far, before a commit folds it. */
    room: (): number => tailBytes - [...tail].reduce((sum, row) => sum + rowCost(row), 0)
      - [...dirty].reduce((sum, [key, value]) => sum + inlineCost(key, value?.length ?? 0), 0),
    /** Delete what this manifest lists as retired before `before`. */
    async deleteGone(before: number): Promise<number> {
      const due = await unnamed((manifest.gone ?? []).filter(([, at]) => at < before))
      await deleteNames(due)
      return due.length
    },
    /** No commit followed the one this was opened at. */
    async current(): Promise<boolean> {
      return (await bucket.get(head))?.etag === object?.etag
    },
    swept: manifest.swept === true,
    /** Say in the manifest that no `retired/` record is left (a manifest that moved on meanwhile is left alone). */
    async markSwept(): Promise<void> {
      if (object?.etag === undefined) return
      await bucket.put(head, JSON.stringify({ ...manifest, swept: true }), { onlyIf: { etagMatches: object.etag } })
    },
    async lastKey(prefix: string): Promise<string | null> {
      const p = 'l:' + prefix
      for (let i = slot(p + '\uffff'); i >= slot(p); i--) {
        const key = (await leaf(i)).findLast(([k]) => k.startsWith(p))?.[0]
        if (key) return key.slice(2)
      }
      return null
    },
  }
}

async function commitPackedCasBatch(
  bucket: ObjectStorageBucket,
  rootPrefix: string,
  puts: readonly { readonly key: string; readonly value: Uint8Array }[],
  deletes: readonly string[],
  logBytes: number,
  options: ObjectLogStoreOptions,
  stats?: ObjectStoreTransactStats,
): Promise<void> {
  const casPackBase = `${rootPrefix}log-cas-store/`
  const maxAttempts = options.maxAttempts ?? 8
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    const packed = await openBtree(bucket, {
      base: casPackBase,
      bodyBase: `${rootPrefix}log-cas/`,
      leafPayload: CAS_LEAF_PAYLOAD,
      indexPackBytes: CAS_INDEX_PACK_BYTES,
      maxLeafRows: 256,
      maxBytes: options.maxBytes,
      onStorageLimit: options.onStorageLimit,
      stats,
      isCas: true,
      readerGraceMs: options.readerGraceMs,
    })
    const view = packed.view(CONTENT)
    if (puts.length) await view.putMany!(puts)
    if (deletes.length && packed.exists) await view.deleteMany!(deletes)
    if (await packed.commit(logBytes)) return
    await new Promise(resolve => setTimeout(resolve, (1 + Math.random()) * (1 << attempt)))
  }
  throw (options.onContention ?? defaultContentionError)('cas')
}

export interface ObjectLogSnapshot {
  readonly store: BytesStore
  readonly casStore: BytesStore
  readonly bytes: number
  lastKey(prefix: string): Promise<string | null>
  commit(): Promise<boolean>
}

/** Open one pinned optimistic snapshot of `<prefix>log-store/` and the content beside it. */
export async function openObjectLogSnapshot(
  bucket: ObjectStorageBucket,
  prefix: string,
  options: ObjectLogStoreOptions = {},
  stats?: ObjectStoreTransactStats,
  writtenCas?: Set<string>,
): Promise<ObjectLogSnapshot> {
  const rootPrefix = normalizePrefix(prefix)
  const base = `${rootPrefix}log-store/`
  const casBase = `${rootPrefix}log-cas-kv/`
  const casPackBase = `${rootPrefix}log-cas-store/`
  const main = await openBtree(bucket, {
    base,
    bodyBase: base,
    leafPayload: LEAF_PAYLOAD,
    indexPackBytes: INDEX_PACK_BYTES,
    maxLeafRows: 96,
    maxBytes: options.maxBytes,
    onStorageLimit: options.onStorageLimit,
    stats,
    tailBytes: options.tailBytes ?? OBJECT_STORE_TAIL_BYTES,
    readerGraceMs: options.readerGraceMs,
  })
  const casDirty = new Map<string, Uint8Array | null>()

  let packedPromise: Promise<Awaited<ReturnType<typeof openBtree>>> | null = null
  let freshPackedPromise: Promise<Awaited<ReturnType<typeof openBtree>>> | null = null
  const openPacked = (useManifestCache: boolean) => openBtree(bucket, {
    base: casPackBase,
    bodyBase: `${rootPrefix}log-cas/`,
    leafPayload: CAS_LEAF_PAYLOAD,
    indexPackBytes: CAS_INDEX_PACK_BYTES,
    maxLeafRows: 256,
    maxBytes: options.maxBytes,
    onStorageLimit: options.onStorageLimit,
    stats,
    isCas: true,
    useManifestCache,
  })
  const loadPacked = (bypassCache = false) => {
    if (bypassCache) {
      if (!freshPackedPromise) {
        packedManifests.delete(casPackBase + 'manifest')
        freshPackedPromise = openPacked(false)
        packedPromise = freshPackedPromise
      }
      return freshPackedPromise
    }
    packedPromise ??= openPacked(true)
    return packedPromise
  }

  let casIoActive = 0
  const casIoQueue: (() => void)[] = []
  const limitCasIo = async <T>(fn: () => Promise<T>): Promise<T> => {
    if (casIoActive >= OBJECT_STORE_CAS_IO_PARALLEL) {
      await new Promise<void>(resolve => casIoQueue.push(resolve))
    }
    casIoActive += 1
    try {
      return await fn()
    } finally {
      casIoActive -= 1
      const next = casIoQueue.shift()
      if (next) next()
    }
  }

  async function casGet(k: string): Promise<Uint8Array | null> {
    if (casDirty.has(k)) return casDirty.get(k)?.slice() ?? null
    const hit = casValues.peek(casBase + k, bucket)
    if (hit !== undefined) return hit.slice()
    const recent = main.tailValue(CONTENT + k)
    if (recent && 'data' in recent) return decodeBase64(recent.data)
    const packed = await loadPacked()
    if (packed.exists && packed.mayContain(CONTENT + k)) {
      const fromPack = await packed.view(CONTENT).get(k)
      if (fromPack !== null) {
        if (fromPack.length <= MAX_CACHED_BODY) casValues.set(casBase + k, fromPack.slice(), bucket)
        return fromPack
      }
    }
    if (!packed.packedOnly && !main.packedOnly) {
      const obj = await limitCasIo(async () => {
        const t0 = performance.now()
        const got = await bucket.get(casBase + k)
        if (stats) { stats.cgetN += 1; stats.cgetMs += performance.now() - t0 }
        return got
      })
      if (obj) {
        const value = new Uint8Array(await obj.arrayBuffer())
        if (value.length <= MAX_CACHED_BODY) casValues.set(casBase + k, value, bucket)
        return value.slice()
      }
    }
    if (packed.fromCache) {
      const freshPacked = await loadPacked(true)
      if (freshPacked.exists && freshPacked.mayContain(CONTENT + k)) {
        const fromPack = await freshPacked.view(CONTENT).get(k)
        if (fromPack !== null) {
          if (fromPack.length <= MAX_CACHED_BODY) casValues.set(casBase + k, fromPack.slice(), bucket)
          return fromPack
        }
      }
    }
    return null
  }
  async function casGetMany(ks: readonly string[]): Promise<(Uint8Array | null)[]> {
    const out = new Array<Uint8Array | null>(ks.length)
    for (let i = 0; i < ks.length; i += OBJECT_STORE_CAS_IO_PARALLEL) {
      const slice = ks.slice(i, i + OBJECT_STORE_CAS_IO_PARALLEL)
      const batch = await Promise.all(slice.map(casGet))
      for (let j = 0; j < batch.length; j++) out[i + j] = batch[j]!
    }
    return out
  }
  async function casKeys(keyPrefix = '', after?: string, before?: string, limit = Infinity): Promise<string[]> {
    const found = new Set<string>()
    for (const [name] of main.tailRows(CONTENT + keyPrefix)) {
      const key = keyPrefix + name
      if (after !== undefined && key <= after) continue
      if (before !== undefined && key >= before) continue
      if (casDirty.get(key) === null) continue
      found.add(key)
    }
    const packed = await loadPacked()
    if (packed.exists) {
      for (const name of await packed.view(CONTENT).keys!(keyPrefix)) {
        if (after !== undefined && name <= after) continue
        if (before !== undefined && name >= before) continue
        if (casDirty.get(name) === null) continue
        found.add(name)
      }
    }
    for (const [name, val] of casDirty) {
      if (!name.startsWith(keyPrefix)) continue
      if (after !== undefined && name <= after) continue
      if (before !== undefined && name >= before) continue
      if (val === null) found.delete(name)
      else found.add(name)
    }
    const sorted = [...found].sort(cmp)
    return Number.isFinite(limit) ? sorted.slice(0, Math.max(0, limit)) : sorted
  }
  const casStore: BytesStore = {
    // The log and its content are two manifests: no one step deletes content and what names it
    keepsContent: true,
    get: casGet,
    getMany: casGetMany,
    keys: (p = '') => casKeys(p),
    async put(k, v) { casDirty.set(k, v.slice()) },
    async putMany(es) { for (const e of es) casDirty.set(e.key, e.value.slice()) },
    async delete(k) {
      casDirty.set(k, null)
    },
    async deleteMany(ks) {
      for (const k of ks) {
        casDirty.set(k, null)
      }
    },
    async compareAndSwap(k, expected, v) {
      if (!bytesEqual(await casGet(k), expected)) return false
      casDirty.set(k, v.slice())
      return true
    },
    async conditionalBatch(cond, changes) {
      if (changes.length > 128 || new Set(changes.map(c => c.key)).size !== changes.length) {
        throw new Error('Invalid conditional batch')
      }
      if (!bytesEqual(await casGet(cond.key), cond.expected)) return false
      for (const c of changes) {
        casDirty.set(c.key, c.value?.slice() ?? null)
      }
      return true
    },
    async *iteratePrefix(p, iterOpts) {
      const ks = await casKeys(p, iterOpts?.after, iterOpts?.before, iterOpts?.limit)
      for (let i = 0; i < ks.length; i += OBJECT_STORE_PAGE_READ_PARALLEL) {
        const slice = ks.slice(i, i + OBJECT_STORE_PAGE_READ_PARALLEL)
        const results = await Promise.allSettled(slice.map(casGet))
        for (const [idx, r] of results.entries()) {
          if (r.status === 'rejected') throw r.reason
          if (r.value !== null) yield { key: slice[idx]!, value: r.value }
        }
      }
    },
  }

  return {
    store: main.view('l:'),
    casStore,
    bytes: main.bytes,
    lastKey: p => main.lastKey(p),
    async commit(): Promise<boolean> {
      const puts: { key: string; value: Uint8Array }[] = []
      const deletes: string[] = []
      let added = 0
      for (const [key, value] of casDirty) {
        if (value === null) deletes.push(key)
        else if (!writtenCas?.has(key) && !bytesEqual(casValues.peek(casBase + key, bucket) ?? null, value)) {
          puts.push({ key, value })
          added += value.length
        }
      }
      if (options.maxBytes !== undefined && added > 0 && main.bytes + added > options.maxBytes) {
        throw (options.onStorageLimit ?? defaultStorageLimitError)(main.bytes + added, options.maxBytes)
      }
      const recent = main.tailRows(CONTENT)
      // Small content travels in the log's own manifest, so it and the records that need it are one put
      const inline = puts.every(({ value }) => value.length <= OBJECT_STORE_INLINE_BYTES)
        && puts.reduce((sum, { key, value }) => sum + inlineCost(CONTENT + key, value.length), 0) <= main.room()
      const forget = new Set(deletes)
      for (const [key] of recent) if (forget.has(key)) main.dirty.set(CONTENT + key, null)
      if (inline) for (const { key, value } of puts) main.dirty.set(CONTENT + key, value)
      else {
        // No room: this content is packed, and the tail's with it. A commit that then loses the race left
        // content no record names yet, which the next attempt finds written.
        // Content written here a second time is not among `puts`: its row in the tail moves like any other.
        const packing = new Set(puts.map(({ key }) => key))
        const moved = recent.flatMap(([key, value]) => {
          main.dirty.set(CONTENT + key, null)
          return value && 'data' in value && !forget.has(key) && !packing.has(key) && !writtenCas?.has(key) ? [{ key, value: decodeBase64(value.data) }] : []
        })
        if (moved.length || puts.length) await commitPackedCasBatch(bucket, rootPrefix, [...moved, ...puts], [], main.bytes, options, stats)
        for (const { key, value } of [...moved, ...puts]) {
          writtenCas?.add(key)
          if (value.length <= MAX_CACHED_BODY) casValues.set(casBase + key, value.slice(), bucket)
        }
      }
      if (deletes.length) {
        // A commit since may need this content: the next attempt decides again
        if (!await main.current()) return false
        const packed = await loadPacked()
        if (!packed.packedOnly && !main.packedOnly) for (let i = 0; i < deletes.length; i += 1000) await bucket.delete(deletes.slice(i, i + 1000).map(key => casBase + key))
        if (packed.exists) await commitPackedCasBatch(bucket, rootPrefix, [], deletes, main.bytes, options, stats)
        for (const key of deletes) {
          writtenCas?.delete(key)
          casValues.delete(casBase + key)
        }
      }
      if (!await main.commit()) return false
      if (inline) for (const { key, value } of puts) casValues.set(casBase + key, value.slice(), bucket)
      return true
    },
  }
}

/** Run an optimistic transaction against `<prefix>` on `bucket`, retrying on manifest ETag contention. */
export async function transactObjectLogStore<T>(
  bucket: ObjectStorageBucket,
  prefix: string,
  fn: (snapshot: ObjectLogSnapshot) => Promise<T>,
  options: ObjectLogStoreOptions = {},
): Promise<T> {
  const stats = options.onStats ? emptyStats() : undefined
  const writtenCas = new Set<string>()
  const maxAttempts = options.maxAttempts ?? 8
  for (let attempt = 0; attempt < maxAttempts; attempt++) {
    if (stats) stats.tries = attempt + 1
    const snap = await openObjectLogSnapshot(bucket, prefix, options, stats, writtenCas)
    const out = await fn(snap)
    if (await snap.commit()) {
      options.onStats?.(stats!)
      return out
    }
    await new Promise(resolve => setTimeout(resolve, (1 + Math.random()) * (1 << attempt)))
  }
  options.onStats?.(stats!)
  throw (options.onContention ?? defaultContentionError)('log')
}

/** Standalone `BytesStore` over `bucket` + `prefix` using the same optimistic transaction protocol. */
export function createObjectLogStore(
  bucket: ObjectStorageBucket,
  prefix: string,
  part: 'store' | 'casStore' = 'store',
  options: ObjectLogStoreOptions = {},
): BytesStore {
  const run = <T>(fn: (s: BytesStore) => Promise<T>) => transactObjectLogStore(bucket, prefix, s => fn(s[part]), options)
  return {
    ...(part === 'casStore' ? { keepsContent: true } : {}),
    get: k => run(s => s.get(k)),
    getMany: ks => run(s => s.getMany!(ks)),
    put: (k, v) => run(s => s.put(k, v)),
    putMany: es => run(s => s.putMany!(es)),
    delete: k => run(s => s.delete!(k)),
    deleteMany: ks => run(s => s.deleteMany!(ks)),
    compareAndSwap: (k, e, v) => run(s => s.compareAndSwap!(k, e, v)),
    conditionalBatch: (c, ms) => run(s => s.conditionalBatch!(c, ms)),
    keys: p => run(s => s.keys!(p)),
    async *iteratePrefix(p, o) {
      yield* (await openObjectLogSnapshot(bucket, prefix, options))[part].iteratePrefix!(p, o)
    },
  }
}

/**
 * Request-scoped read-only `BytesStore` over `bucket` + `prefix`: lazily opens one
 * `ObjectLogSnapshot` on first read and reuses it across all `get`/`getMany`/`keys`/`iteratePrefix`
 * calls without transaction commit overhead or repeated manifest loads (ideal for public parent
 * lineage CAS read-through).
 */
export function createReadOnlyObjectLogStore(
  bucket: ObjectStorageBucket,
  prefix: string,
  part: 'store' | 'casStore' = 'casStore',
  options: ObjectLogStoreOptions = {},
): BytesStore {
  let snapPromise: Promise<ObjectLogSnapshot> | null = null
  const snap = (): Promise<ObjectLogSnapshot> => (snapPromise ??= openObjectLogSnapshot(bucket, prefix, options))
  const readOnly = (): Promise<never> => Promise.reject(new Error('OBJECT_LOG_STORE_READ_ONLY'))
  return {
    get: async k => (await snap())[part].get(k),
    getMany: async ks => (await snap())[part].getMany!(ks),
    put: readOnly,
    putMany: readOnly,
    delete: readOnly,
    deleteMany: readOnly,
    keys: async p => (await snap())[part].keys!(p),
    async *iteratePrefix(p, o) {
      yield* (await snap())[part].iteratePrefix!(p, o)
    },
  }
}

/** Delete the packs and bodies commits retired longer than `readerGraceMs` ago. A log with none costs two reads. */
export async function sweepObjectLogGarbage(
  bucket: ObjectStorageBucket,
  prefix: string,
  options: { readonly now?: number; readonly readerGraceMs?: number } = {},
): Promise<number> {
  const rootPrefix = normalizePrefix(prefix)
  const before = (options.now ?? Date.now()) - (options.readerGraceMs ?? READER_GRACE_MS)
  let deleted = 0
  for (const isCas of [false, true]) {
    const base = `${rootPrefix}${isCas ? 'log-cas-store' : 'log-store'}/`
    const open = () => openBtree(bucket, {
      base,
      leafPayload: isCas ? CAS_LEAF_PAYLOAD : LEAF_PAYLOAD,
      indexPackBytes: isCas ? CAS_INDEX_PACK_BYTES : INDEX_PACK_BYTES,
      maxLeafRows: isCas ? 256 : 96,
    })
    const state = await open()
    if (!state.exists) continue
    // Listed in the manifest until its next fold, which deletes them once more: a name is never used again
    deleted += await state.deleteGone(before)
    if (state.swept) continue
    let cursor: string | undefined, waiting = false
    do {
      const batch = await bucket.list({ prefix: base + 'retired/', ...(cursor !== undefined ? { cursor } : {}) })
      for (const q of batch.objects) {
        if (q.uploaded.getTime() >= before) { waiting = true; continue }
        const record = await bucket.get(q.key)
        if (!record) continue
        const current = await open()
        const expired = await current.unnamed(await record.json<Gone[]>())
        await current.deleteNames(expired)
        await bucket.delete(q.key)
        deleted += expired.length
      }
      cursor = batch.truncated ? batch.cursor : undefined
    } while (cursor)
    if (!waiting) await state.markSwept()
  }
  return deleted
}
