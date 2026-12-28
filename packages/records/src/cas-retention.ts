import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import {
  BYTES_STORE_CONDITIONAL_BATCH_LIMIT,
  type BytesStore,
  type BytesStoreEntry,
  type BytesStoreMutation,
  type BytesStoreWriteOptions,
} from './bytes-store.js'

/** Local availability metadata. These records are never consensus or authorization inputs. */
export interface CasRetentionRevision { readonly revision: bigint; readonly sweep: bigint }
export interface CasRetentionOwner {
  readonly owner: string
  readonly roots: readonly string[]
  readonly parent: string | null
  readonly released: boolean
}
export type CasRetentionChange =
  | { readonly owner: string; readonly roots: readonly string[]; readonly mode?: 'replace' | 'union'; readonly parent?: string; readonly create?: true }
  | { readonly owner: string; readonly release: true }
export interface CasRetentionUpdate {
  readonly owners?: readonly CasRetentionChange[]
  /** Data and references are published in the same transaction as their ownership. */
  readonly writes?: readonly BytesStoreMutation[]
  readonly requireActive?: readonly string[]
}
export interface CasRetentionSnapshot {
  readonly revision: CasRetentionRevision
  readonly roots: readonly string[]
  readonly owners: readonly CasRetentionOwner[]
  /** Retired publication children, safe to prune without guessing writer liveness. */
  readonly obsoleteOwners: readonly string[]
}
export interface CasRetentionNode { readonly hash: string; readonly partition: 'public' | 'private' }

export const CAS_RETENTION_MAX_ROOTS = 65_536
/** Trees remembered to be whole (`CasRetention.whole`), those found last. */
export const CAS_RETENTION_MAX_WHOLE = 4096
const NAMESPACE = 'cas-retention/v1/'
const MAX_RETRIES = 128
const MAX_BACKOFF_MS = 50
const MAX_U64 = (1n << 64n) - 1n
const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const HEX = /^[0-9a-f]{64}$/
const ALLOCATED = /^@([0-9a-f]{16})\/.+$/u
const zero = Object.freeze({ revision: 0n, sweep: 0n })
const equalRevision = (a: CasRetentionRevision, b: CasRetentionRevision): boolean => a.revision === b.revision && a.sweep === b.sweep

function validName(value: string): string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 512 || [...value].some(character => character.charCodeAt(0) < 32) ||
    encoder.encode(value).length > 512 || decoder.decode(encoder.encode(value)) !== value) throw new Error('CAS_RETENTION_NAME_INVALID')
  return value
}
function ownerGeneration(owner: string): bigint | null {
  if (!owner.startsWith('@')) return null
  const match = ALLOCATED.exec(owner)
  if (match === null) throw new Error('CAS_RETENTION_OWNER_INVALID')
  const generation = BigInt('0x' + match[1]!)
  if (generation === 0n) throw new Error('CAS_RETENTION_OWNER_INVALID')
  return generation
}
/** Allocate inside the transaction guarded by this revision; labels distinguish a batch's owners. */
export function casRetentionOwner(revision: CasRetentionRevision, label: string): string {
  revisionBytes(revision)
  if (revision.revision === MAX_U64) throw new Error('CAS_RETENTION_REVISION_EXHAUSTED')
  return validName('@' + (revision.revision + 1n).toString(16).padStart(16, '0') + '/' + validName(label))
}
function rootsOf(roots: readonly string[]): readonly string[] {
  if (!Array.isArray(roots) || roots.length > CAS_RETENTION_MAX_ROOTS || roots.some(root => typeof root !== 'string' || !HEX.test(root))) throw new Error('CAS_RETENTION_ROOTS_INVALID')
  return Object.freeze([...new Set<string>(roots)].sort())
}
function revisionBytes(value: CasRetentionRevision): Uint8Array | null {
  if (typeof value.revision !== 'bigint' || typeof value.sweep !== 'bigint' || value.revision < 0n || value.revision > MAX_U64 ||
    value.sweep < 0n || value.sweep > value.revision) throw new Error('CAS_RETENTION_REVISION_INVALID')
  if (value.revision === 0n) return null
  const bytes = new Uint8Array(20), view = new DataView(bytes.buffer)
  bytes.set([67, 82, 82, 1]); view.setBigUint64(4, value.revision); view.setBigUint64(12, value.sweep)
  return bytes
}
function decodeRevision(bytes: Uint8Array | null): CasRetentionRevision {
  if (bytes === null) return zero
  if (bytes.length !== 20 || bytes[0] !== 67 || bytes[1] !== 82 || bytes[2] !== 82 || bytes[3] !== 1) throw new Error('CAS_RETENTION_REVISION_CORRUPT')
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const result = Object.freeze({ revision: view.getBigUint64(4), sweep: view.getBigUint64(12) })
  if (result.revision === 0n || result.sweep > result.revision) throw new Error('CAS_RETENTION_REVISION_CORRUPT')
  return result
}
/**
 * Pause before retry `retry` (1-based) of a guard lost to another handle or process: none before
 * the first retry, which runs exclusively in this handle's lanes, then a jittered 1 ms doubling
 * to MAX_BACKOFF_MS, so handles that keep outrunning each other spread out instead of spinning.
 */
function contentionPause(retry: number): Promise<void> | null {
  if (retry < 2) return null
  const ceiling = Math.min(MAX_BACKOFF_MS, 2 ** (retry - 2))
  return new Promise(resolve => setTimeout(resolve, ceiling * (0.5 + Math.random() / 2)))
}
function nextRevision(before: CasRetentionRevision, sweep: boolean): CasRetentionRevision {
  if (before.revision === MAX_U64) throw new Error('CAS_RETENTION_REVISION_EXHAUSTED')
  return Object.freeze({ revision: before.revision + 1n, sweep: before.sweep + (sweep ? 1n : 0n) })
}
function encodeOwner(owner: CasRetentionOwner): Uint8Array {
  const parent = encoder.encode(owner.parent ?? '')
  const bytes = new Uint8Array(11 + parent.length + 32 * owner.roots.length), view = new DataView(bytes.buffer)
  bytes.set([67, 82, 77, 1]); bytes[4] = owner.released ? 1 : 0
  view.setUint16(5, parent.length); view.setUint32(7, owner.roots.length); bytes.set(parent, 11)
  let offset = 11 + parent.length
  for (const hash of owner.roots) {
    bytes.set(hexToBytes(hash), offset)
    offset += 32
  }
  return bytes
}
function decodeOwner(owner: string, bytes: Uint8Array): CasRetentionOwner {
  if (bytes.length < 11 || bytes[0] !== 67 || bytes[1] !== 82 || bytes[2] !== 77 || bytes[3] !== 1 || bytes[4]! > 1) throw new Error('CAS_RETENTION_OWNER_CORRUPT')
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength), parentLength = view.getUint16(5), count = view.getUint32(7)
  if (parentLength > 512 || count > CAS_RETENTION_MAX_ROOTS || bytes.length !== 11 + parentLength + 32 * count) throw new Error('CAS_RETENTION_OWNER_CORRUPT')
  let parent: string | null
  try { parent = parentLength === 0 ? null : validName(decoder.decode(bytes.subarray(11, 11 + parentLength))) } catch { throw new Error('CAS_RETENTION_OWNER_CORRUPT') }
  const roots: string[] = []
  let offset = 11 + parentLength
  for (let index = 0; index < count; index++) {
    const hash = bytesToHex(bytes.subarray(offset, offset + 32))
    offset += 32
    if (index > 0 && hash <= roots[index - 1]!) throw new Error('CAS_RETENTION_OWNER_CORRUPT')
    roots.push(hash)
  }
  if (parent === owner || (bytes[4] === 1 && (count !== 0 || ownerGeneration(owner) !== null))) throw new Error('CAS_RETENTION_OWNER_CORRUPT')
  return Object.freeze({ owner, parent, roots: Object.freeze(roots), released: bytes[4] === 1 })
}
function captureUpdate(update: CasRetentionUpdate, limit: number): Required<CasRetentionUpdate> {
  const seen = new Set<string>()
  const owners = (update.owners ?? []).map(change => {
    const owner = validName(change.owner)
    const generation = ownerGeneration(owner)
    if (seen.has(owner)) throw new Error('CAS_RETENTION_DUPLICATE_OWNER')
    seen.add(owner)
    if ('release' in change) {
      if (change.release !== true) throw new Error('CAS_RETENTION_CHANGE_INVALID')
      return { owner, release: true } as const
    }
    if (change.create !== undefined && (change.create !== true || generation === null)) throw new Error('CAS_RETENTION_CREATE_INVALID')
    if (change.mode !== undefined && change.mode !== 'replace' && change.mode !== 'union') throw new Error('CAS_RETENTION_CHANGE_INVALID')
    return { owner, roots: rootsOf(change.roots), ...(change.create === undefined ? {} : { create: change.create }), ...(change.mode === undefined ? {} : { mode: change.mode }),
      ...(change.parent === undefined ? {} : { parent: validName(change.parent) }) }
  })
  const writes = (update.writes ?? []).map(({ key, value }) => {
    if (typeof key !== 'string' || key.startsWith(NAMESPACE) || (value !== null && !(value instanceof Uint8Array))) throw new Error('CAS_RETENTION_WRITE_INVALID')
    return { key, value }
  })
  if (owners.length + writes.length + 1 > limit) throw new Error('BYTES_STORE_BATCH_LIMIT')
  return { owners, writes, requireActive: (update.requireActive ?? []).map(validName) }
}

/**
 * One catalogue per store/CAS namespace. Publication and collection contend on one revision,
 * while node bytes remain unchanged. Allocated owners have one lifetime; durable named owners
 * union roots. One-level child holds make publications cancellable without liveness guesses.
 */
export class CasRetention {
  readonly supported: boolean
  /** The most mutations one commit takes, its owners and the revision among them. */
  readonly batchLimit: number
  readonly #store: BytesStore
  readonly #casPrefix: string
  readonly #prefix: string
  readonly #revisionKey: string
  #automaticTail: Promise<void> = Promise.resolve()
  #allocationTail: Promise<void> = Promise.resolve()
  #revisionHint: CasRetentionRevision | null = null
  constructor(store: BytesStore, options: { readonly casPrefix?: string } = {}) {
    this.#store = store
    this.#casPrefix = validName(options.casPrefix ?? 'cas/')
    if (this.#casPrefix.startsWith(NAMESPACE)) throw new Error('CAS_RETENTION_NAME_INVALID')
    this.#prefix = NAMESPACE + encodeURIComponent(this.#casPrefix) + '/'
    this.#revisionKey = this.#prefix + 'revision'
    this.batchLimit = store.conditionalBatchLimit ?? BYTES_STORE_CONDITIONAL_BATCH_LIMIT
    this.supported = store.conditionalBatch !== undefined && (store.keys !== undefined || store.iteratePrefix !== undefined || store.entries !== undefined)
  }
  #assertSupported(): void { if (!this.supported) throw new Error('CAS_RETENTION_UNSUPPORTED') }
  #enqueue<T>(task: () => Promise<T>, lane: 'commit' | 'allocation' = 'commit'): Promise<T> {
    // New commits yield to allocations already queued when their turn starts. Keep
    // separate lanes: a read hold must publish while an existing-root write is paused.
    const result = lane === 'allocation'
      ? this.#allocationTail.then(task)
      : this.#automaticTail.then(async () => { await this.#allocationTail; return task() })
    const settled = result.then(() => {}, () => {})
    if (lane === 'allocation') this.#allocationTail = settled
    else this.#automaticTail = settled
    return result
  }
  #ownerKey(owner: string): string { return this.#prefix + 'owners/' + encodeURIComponent(owner) }
  /** Always fresh; only automatic mutations may optimistically reuse the last observed guard. */
  async revision(): Promise<CasRetentionRevision> {
    try { return this.#revisionHint = decodeRevision(await this.#store.get(this.#revisionKey)) }
    catch (error) { this.#revisionHint = null; throw error }
  }
  async #writeRevision(
    expected: Uint8Array | null,
    next: CasRetentionRevision,
    mutations: readonly BytesStoreMutation[],
    options?: BytesStoreWriteOptions,
  ): Promise<CasRetentionRevision | null> {
    try {
      const written = await this.#store.conditionalBatch!({ key: this.#revisionKey, expected }, mutations, options)
      this.#revisionHint = written ? next : null
      return this.#revisionHint
    } catch (error) {
      // A lost acknowledgement may follow a commit. Discard the hint, preserving the original
      // error; this action must not retry or allocate another owner on an uncertain outcome.
      this.#revisionHint = null
      throw error
    }
  }
  async #entries(prefix: string): Promise<readonly BytesStoreEntry[]> {
    if (this.#store.iteratePrefix !== undefined) {
      const entries: BytesStoreEntry[] = []
      for await (const entry of this.#store.iteratePrefix(prefix)) entries.push(entry)
      return entries
    }
    if (this.#store.keys !== undefined) {
      const entries: BytesStoreEntry[] = []
      for (const key of await this.#store.keys(prefix)) {
        const value = await this.#store.get(key)
        if (value !== null) entries.push({ key, value })
      }
      return entries
    }
    if (this.#store.entries !== undefined) return (await this.#store.entries()).filter(entry => entry.key.startsWith(prefix))
    throw new Error('CAS_RETENTION_UNSUPPORTED')
  }
  async #assertEmptyUninitialized(): Promise<void> {
    if (this.#store.keys !== undefined) {
      if ((await this.#store.keys(this.#casPrefix)).length !== 0) throw new Error('CAS_RETENTION_UNINITIALIZED')
    } else if ((await this.#entries(this.#casPrefix)).length !== 0) throw new Error('CAS_RETENTION_UNINITIALIZED')
  }
  /** Stable cross-log ownership snapshot; any concurrent publication invalidates its guard. */
  async snapshot(): Promise<CasRetentionSnapshot> {
    this.#assertSupported()
    for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
      const pause = contentionPause(attempt)
      if (pause !== null) await pause
      const revision = await this.revision()
      try {
        if (revision.revision === 0n) await this.#assertEmptyUninitialized()
        const prefix = this.#prefix + 'owners/', owners = new Map<string, CasRetentionOwner>()
        for (const { key, value } of await this.#entries(prefix)) {
          let owner: string
          try { owner = validName(decodeURIComponent(key.slice(prefix.length))) } catch { throw new Error('CAS_RETENTION_OWNER_CORRUPT') }
          if (key !== this.#ownerKey(owner) || owners.has(owner)) throw new Error('CAS_RETENTION_OWNER_CORRUPT')
          if ((ownerGeneration(owner) ?? 0n) > revision.revision) throw new Error('CAS_RETENTION_OWNER_CORRUPT')
          owners.set(owner, decodeOwner(owner, value))
        }
        if (revision.revision === 0n && owners.size !== 0) throw new Error('CAS_RETENTION_REVISION_CORRUPT')
        const roots = new Set<string>(), obsoleteOwners: string[] = []
        for (const owner of owners.values()) {
          const parent = owner.parent === null ? null : owners.get(owner.parent)
          if ((parent === undefined && ownerGeneration(owner.parent!) === null) || (parent != null && parent.parent !== null)) throw new Error('CAS_RETENTION_OWNER_CORRUPT')
          if (parent !== null && (parent === undefined || parent.released)) {
            if (ownerGeneration(owner.owner) !== null) obsoleteOwners.push(owner.owner)
          } else if (!owner.released) for (const hash of owner.roots) roots.add(hash)
        }
        if (!equalRevision(revision, await this.revision())) continue
        return Object.freeze({ revision, roots: Object.freeze([...roots].sort()), owners: Object.freeze([...owners.values()].sort((a, b) => a.owner < b.owner ? -1 : 1)), obsoleteOwners: Object.freeze(obsoleteOwners.sort()) })
      } catch (error) {
        if (!equalRevision(revision, await this.revision())) continue
        throw error
      }
    }
    throw new Error('CAS_RETENTION_CONTENTION')
  }
  /**
   * Trees said to be here whole, each node and all it links in public, as of `sweep`: nothing was deleted since. The latest last.
   * Whoever opens a large tree again reads this instead of thousands of its nodes.
   */
  async whole(sweep: bigint): Promise<readonly string[]> {
    if (!this.supported) return []
    const bytes = await this.#store.get(this.#prefix + 'whole')
    if (bytes === null || bytes.length < 8 || bytes.length % 32 !== 8 || new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(0) !== sweep) return []
    return Array.from({ length: (bytes.length - 8) / 32 }, (_, i) => bytesToHex(bytes.subarray(8 + i * 32, 40 + i * 32)))
  }
  /** Says so of `roots`, whose nodes are all stored, for those who open this store later. `sweep`: the last deletion that whoever found them whole knew of. */
  async noteWhole(roots: readonly string[], sweep: bigint): Promise<void> {
    if (!this.supported || (await this.revision()).revision === 0n) return
    const kept = [...new Set([...roots].reverse())].slice(0, CAS_RETENTION_MAX_WHOLE).reverse(), bytes = new Uint8Array(8 + kept.length * 32)
    new DataView(bytes.buffer).setBigUint64(0, sweep)
    kept.forEach((hash, i) => { bytes.set(hexToBytes(hash), 8 + i * 32) })
    await this.#store.put(this.#prefix + 'whole', bytes, { durability: 'relaxed' })
  }
  /** Return null on contention. Callers can rebuild prepared writes if the sweep epoch changed. */
  async tryCommit(revision: CasRetentionRevision, update: CasRetentionUpdate, options?: BytesStoreWriteOptions): Promise<CasRetentionRevision | null> {
    this.#assertSupported()
    return this.#tryCommit(Object.freeze({ ...revision }), captureUpdate(update, this.batchLimit), options)
  }
  async #tryCommit(revision: CasRetentionRevision, update: Required<CasRetentionUpdate>, options?: BytesStoreWriteOptions): Promise<CasRetentionRevision | null> {
    const expected = revisionBytes(revision), next = nextRevision(revision, false)
    let mutations: BytesStoreMutation[]
    try {
      if (revision.revision === 0n) await this.#assertEmptyUninitialized()
      if (update.owners.length === 0 && update.requireActive.length === 0) {
        mutations = [...update.writes, { key: this.#revisionKey, value: revisionBytes(next) }]
      } else {
        const read = new Map<string, CasRetentionOwner | null>(), changed = new Map<string, CasRetentionOwner | null>()
        const getPrior = async (owner: string): Promise<CasRetentionOwner | null> => {
          if (!read.has(owner)) {
            const value = await this.#store.get(this.#ownerKey(owner))
            read.set(owner, value === null ? null : decodeOwner(owner, value))
          }
          return read.get(owner)!
        }
        const get = async (owner: string): Promise<CasRetentionOwner | null> => changed.has(owner) ? changed.get(owner)! : await getPrior(owner)
        for (const change of update.owners) {
          const generation = ownerGeneration(change.owner)
          if ('release' in change) {
            if (generation !== null) {
              if (generation > revision.revision) throw new Error('CAS_RETENTION_CREATE_INVALID')
              // Allocated release is an idempotent deletion. requireActive below still checks
              // the prior record when the caller needs proof that this owner was live.
              changed.set(change.owner, null)
            } else {
              const prior = await get(change.owner)
              changed.set(change.owner, { owner: change.owner, parent: prior?.parent ?? null, roots: [], released: true })
            }
          } else {
            const prior = await get(change.owner)
            if (change.create === true) {
              if (generation !== next.revision || prior !== null) throw new Error('CAS_RETENTION_CREATE_INVALID')
            } else if (generation !== null && prior === null) throw new Error('CAS_RETENTION_OWNER_RELEASED')
            if (prior?.released === true) throw new Error('CAS_RETENTION_OWNER_RELEASED')
            if (generation === null && change.mode === 'replace' && update.writes.length === 0) throw new Error('CAS_RETENTION_REPLACEMENT_UNGUARDED')
            const parent = change.parent ?? prior?.parent ?? null
            if (parent === change.owner || (prior !== null && parent !== prior.parent)) throw new Error('CAS_RETENTION_PARENT_INVALID')
            const union = change.mode === 'union' || (generation === null && change.mode === undefined)
            const roots = union ? rootsOf([...new Set([...(prior?.roots ?? []), ...change.roots])]) : change.roots
            changed.set(change.owner, { owner: change.owner, parent, roots, released: false })
          }
        }
        for (const owner of changed.values()) if (owner !== null && !owner.released && owner.parent !== null) {
          const parent = await get(owner.parent)
          if (parent === null || parent.parent !== null) throw new Error('CAS_RETENTION_PARENT_INVALID')
          if (parent.released) throw new Error('CAS_RETENTION_OWNER_RELEASED')
        }
        for (const name of update.requireActive) {
          const owner = await getPrior(name)
          if (owner === null || owner.released) throw new Error('CAS_RETENTION_OWNER_RELEASED')
          if (owner.parent !== null && (await getPrior(owner.parent))?.released !== false) throw new Error('CAS_RETENTION_OWNER_RELEASED')
        }
        mutations = [...update.writes,
          ...[...changed].map(([name, owner]) => ({ key: this.#ownerKey(name), value: owner === null ? null : encodeOwner(owner) })),
          { key: this.#revisionKey, value: revisionBytes(next) }]
      }
    } catch (error) {
      if (!equalRevision(revision, await this.revision())) return null
      throw error
    }
    return this.#writeRevision(expected, next, mutations, options)
  }
  /** Convenience retry for fixed writes/root changes. */
  async commit(update: CasRetentionUpdate, options?: BytesStoreWriteOptions): Promise<CasRetentionRevision> {
    this.#assertSupported()
    const captured = captureUpdate(update, this.batchLimit)
    if (captured.owners.some(change => !('release' in change) && ownerGeneration(change.owner) === null && change.mode === 'replace')) throw new Error('CAS_RETENTION_REPLACEMENT_UNGUARDED')
    return this.#guarded(revision => this.#tryCommit(revision, captured, options))
  }
  /**
   * Retry a guarded transaction whose writes are prepared against the guard (a CAS write merges
   * stored private envelopes and names its publication child from it). `attempt` returns null
   * on a definite stale guard and is then called again with a fresh one; a throw (including an
   * uncertain acknowledgement) ends the retry. The attempt must not wait on this catalogue's
   * other mutations: a retry holds both lanes.
   *
   * The first attempt runs in the commit lane, beside allocations, as every commit does. A lost
   * attempt retries in the allocation lane too, so no mutation queued on this handle commits
   * inside the retry's window. Before, CAS writes retried outside both lanes: a write's window
   * (envelope reads, child owner checks, one batch) is longer than a hold's, so a steady stream
   * of holds and releases won every round and the write ran out of retries
   * (CAS_RETENTION_CONTENTION) while the catalogue kept advancing. Now a
   * retry loses only to another handle or process on the same store, or to an explicit unqueued
   * guard (`tryCommit`, `prune`, `sweep`): bounded commits that are the catalogue's progress.
   * From the second retry on, a jittered backoff (1 ms doubling to 50 ms) spaces the attempts.
   */
  async commitGuarded<T>(attempt: (revision: CasRetentionRevision) => Promise<T | null>): Promise<T> {
    this.#assertSupported()
    return this.#guarded(attempt)
  }
  #guarded<T>(attempt: (revision: CasRetentionRevision) => Promise<T | null>): Promise<T> {
    return this.#enqueue(async () => {
      const first = await attempt(this.#revisionHint ?? await this.revision())
      if (first !== null) return first
      for (let retry = 1; retry < MAX_RETRIES; retry++) {
        // Outside the allocation lane: holds still publish while this retry waits
        const pause = contentionPause(retry)
        if (pause !== null) await pause
        const committed = await this.#enqueue(async () => attempt(this.#revisionHint ?? await this.revision()), 'allocation')
        if (committed !== null) return committed
      }
      throw new Error('CAS_RETENTION_CONTENTION')
    })
  }
  /** One-shot allocation convenience. A failed guard chooses a fresh generation, never reopens a token.
   * Allocations serialize with each other, independently of existing-owner updates. A read capture
   * can therefore publish its hold while a live-root transition is paused; the shared revision CAS
   * still makes both operations atomic and forces the paused transition to retry its stale guard.
   */
  async createOwner(input: { readonly label: string; readonly roots: readonly string[]; readonly parent?: string; readonly writes?: readonly BytesStoreMutation[] }, options?: BytesStoreWriteOptions): Promise<{ readonly owner: string; readonly revision: CasRetentionRevision }> {
    this.#assertSupported()
    const label = validName(input.label), roots = rootsOf(input.roots), parent = input.parent === undefined ? undefined : validName(input.parent)
    const writes = captureUpdate(input.writes === undefined ? {} : { writes: input.writes }, this.batchLimit).writes
    if (writes.length + 2 > this.batchLimit) throw new Error('BYTES_STORE_BATCH_LIMIT')
    return this.#enqueue(async () => {
      for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
        const pause = contentionPause(attempt)
        if (pause !== null) await pause
        const revision = this.#revisionHint ?? await this.revision(), owner = casRetentionOwner(revision, label)
        const committed = await this.#tryCommit(revision, { owners: [{ owner, create: true, roots, ...(parent === undefined ? {} : { parent }) }], writes, requireActive: [] }, options)
        if (committed !== null) return Object.freeze({ owner, revision: committed })
      }
      throw new Error('CAS_RETENTION_CONTENTION')
    }, 'allocation')
  }
  /** Reclaim retired ephemeral child metadata; its missing/closed parent blocks stale recreation. */
  async prune(revision: CasRetentionRevision, owners: readonly string[], options?: BytesStoreWriteOptions): Promise<CasRetentionRevision | null> {
    this.#assertSupported()
    const expected = revisionBytes(revision), names = owners.map(validName)
    if (names.length + 1 > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) throw new Error('BYTES_STORE_BATCH_LIMIT')
    const writes: BytesStoreMutation[] = []
    if (names.length > 0 && revision.revision === 0n) throw new Error('CAS_RETENTION_UNINITIALIZED')
    try {
      for (const name of names) {
        if (ownerGeneration(name) === null) throw new Error('CAS_RETENTION_PRUNE_INVALID')
        const bytes = await this.#store.get(this.#ownerKey(name))
        if (bytes === null) continue
        const owner = decodeOwner(name, bytes)
        if (owner.parent === null) throw new Error('CAS_RETENTION_PRUNE_INVALID')
        const parent = await this.#store.get(this.#ownerKey(owner.parent))
        if (parent === null ? ownerGeneration(owner.parent) === null : !decodeOwner(owner.parent, parent).released) throw new Error('CAS_RETENTION_PRUNE_INVALID')
        writes.push({ key: this.#ownerKey(name), value: null })
      }
      if (writes.length === 0) return equalRevision(revision, await this.revision()) ? revision : null
    } catch (error) {
      if (!equalRevision(revision, await this.revision())) return null
      throw error
    }
    const next = nextRevision(revision, false)
    writes.push({ key: this.#revisionKey, value: revisionBytes(next) })
    return this.#writeRevision(expected, next, writes, options)
  }
  /** Delete only CAS keys and advance the sweep epoch, fenced by the mark snapshot's revision. */
  async sweep(revision: CasRetentionRevision, nodes: readonly CasRetentionNode[], options?: BytesStoreWriteOptions): Promise<CasRetentionRevision | null> {
    this.#assertSupported()
    const expected = revisionBytes(revision)
    if (nodes.length + 1 > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) throw new Error('BYTES_STORE_BATCH_LIMIT')
    const writes: BytesStoreMutation[] = nodes.map(({ hash, partition }) => {
      if (!HEX.test(hash) || (partition !== 'public' && partition !== 'private')) throw new Error('CAS_RETENTION_NODE_INVALID')
      return { key: this.#casPrefix + (partition === 'public' ? 'pub/' : 'priv/') + hash, value: null }
    })
    if (nodes.length === 0) return equalRevision(revision, await this.revision()) ? revision : null
    if (revision.revision === 0n) throw new Error('CAS_RETENTION_UNINITIALIZED')
    const next = nextRevision(revision, true)
    writes.push({ key: this.#revisionKey, value: revisionBytes(next) })
    return this.#writeRevision(expected, next, writes, options)
  }
}
