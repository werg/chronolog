import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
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
export interface CasLegacyBootstrapOptions {
  /** Pure, repeatable host exclusion check, called only for legacy stores and before mutation. */
  readonly beforePrepare?: () => void
  /**
   * Trusted maintenance only: freeze the old store's per-log evidence without writing application
   * records or CAS. Concurrent new-runtime initializers select exactly one returned payload.
   * All legacy-runtime writers must already be stopped (including other tabs/processes).
   */
  readonly prepare: (nodes: readonly CasRetentionNode[]) => Uint8Array | Promise<Uint8Array>
}

export const CAS_RETENTION_MAX_ROOTS = 65_536
const NAMESPACE = 'cas-retention/v1/'
const MAX_RETRIES = 32
const MAX_U64 = (1n << 64n) - 1n
const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { fatal: true })
const HEX = /^[0-9a-f]{64}$/
const ALLOCATED = /^@([0-9a-f]{16})\/.+$/u
const LEGACY_NODE_CHUNK = 512
const LEGACY_PAYLOAD_CHUNK = 65_536
const LEGACY_MAX_PAYLOAD = 256 * 1024 * 1024
const LEGACY_MAX_HEADER = 4 * 1024 * 1024
interface LegacyManifest {
  readonly payloadBytes: number
  readonly payloadHash: string
  readonly payloadChunks: readonly string[]
  readonly nodeCount: number
  readonly nodeChunks: readonly string[]
}
type LegacyBootstrapState = { readonly kind: 'preparing' } | { readonly kind: 'installing'; readonly manifest: string; readonly next: number }
const zero = Object.freeze({ revision: 0n, sweep: 0n })
const equalRevision = (a: CasRetentionRevision, b: CasRetentionRevision): boolean => a.revision === b.revision && a.sweep === b.sweep
const legacyHash = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))
const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, index) => byte === b[index])

function legacyState(bytes: Uint8Array | null): LegacyBootstrapState | null {
  if (bytes === null || bytes.length < 4 || bytes[0] !== 67 || bytes[1] !== 82 || bytes[2] !== 85 || bytes[3] !== 1) return null
  if (bytes.length === 5 && bytes[4] === 0) return { kind: 'preparing' }
  if (bytes.length === 41 && bytes[4] === 1) return {
    kind: 'installing', manifest: bytesToHex(bytes.subarray(5, 37)), next: new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(37),
  }
  throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
}
function legacyStateBytes(state: LegacyBootstrapState): Uint8Array {
  if (state.kind === 'preparing') return Uint8Array.of(67, 82, 85, 1, 0)
  const bytes = new Uint8Array(41)
  bytes.set([67, 82, 85, 1, 1]); bytes.set(hexToBytes(state.manifest), 5)
  new DataView(bytes.buffer).setUint32(37, state.next)
  return bytes
}
function legacyManifestBytes(manifest: LegacyManifest): Uint8Array {
  return encoder.encode(JSON.stringify({ payloadBytes: manifest.payloadBytes, payloadHash: manifest.payloadHash,
    payloadChunks: manifest.payloadChunks, nodeCount: manifest.nodeCount, nodeChunks: manifest.nodeChunks }))
}
function decodeLegacyManifest(bytes: Uint8Array): LegacyManifest {
  try {
    if (bytes.length > LEGACY_MAX_HEADER) throw new Error()
    const value = JSON.parse(decoder.decode(bytes)) as LegacyManifest
    const hashes = (array: unknown): array is readonly string[] => Array.isArray(array) && array.every(hash => typeof hash === 'string' && HEX.test(hash))
    if (value === null || typeof value !== 'object' || !Number.isSafeInteger(value.payloadBytes) || value.payloadBytes < 0 || value.payloadBytes > LEGACY_MAX_PAYLOAD ||
      typeof value.payloadHash !== 'string' || !HEX.test(value.payloadHash) || !hashes(value.payloadChunks) ||
      value.payloadChunks.length !== Math.ceil(value.payloadBytes / LEGACY_PAYLOAD_CHUNK) ||
      !Number.isSafeInteger(value.nodeCount) || value.nodeCount <= 0 || !hashes(value.nodeChunks) ||
      value.nodeChunks.length !== Math.ceil(value.nodeCount / LEGACY_NODE_CHUNK) ||
      !sameBytes(bytes, legacyManifestBytes(value))) throw new Error()
    return value
  } catch { throw new Error('CAS_RETENTION_LEGACY_CORRUPT') }
}
function legacyNodeKey(node: CasRetentionNode): string { return (node.partition === 'public' ? 'pub/' : 'priv/') + node.hash }
function legacyNodeBytes(nodes: readonly CasRetentionNode[]): Uint8Array {
  const bytes = new Uint8Array(nodes.length * 33)
  nodes.forEach((node, index) => { bytes[index * 33] = node.partition === 'public' ? 0 : 1; bytes.set(hexToBytes(node.hash), index * 33 + 1) })
  return bytes
}
function decodeLegacyNodes(bytes: Uint8Array, count: number): readonly CasRetentionNode[] {
  if (bytes.length !== count * 33) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
  const nodes: CasRetentionNode[] = []
  for (let index = 0; index < count; index++) {
    const partition = bytes[index * 33]
    if (partition !== 0 && partition !== 1) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
    const node: CasRetentionNode = { partition: partition === 0 ? 'public' : 'private', hash: bytesToHex(bytes.subarray(index * 33 + 1, index * 33 + 33)) }
    if (index > 0 && legacyNodeKey(nodes[index - 1]!) >= legacyNodeKey(node)) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
    nodes.push(node)
  }
  return nodes
}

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
  if (legacyState(bytes) !== null) throw new Error('CAS_RETENTION_LEGACY_IN_PROGRESS')
  if (bytes.length !== 20 || bytes[0] !== 67 || bytes[1] !== 82 || bytes[2] !== 82 || bytes[3] !== 1) throw new Error('CAS_RETENTION_REVISION_CORRUPT')
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength)
  const result = Object.freeze({ revision: view.getBigUint64(4), sweep: view.getBigUint64(12) })
  if (result.revision === 0n || result.sweep > result.revision) throw new Error('CAS_RETENTION_REVISION_CORRUPT')
  return result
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
function captureUpdate(update: CasRetentionUpdate): Required<CasRetentionUpdate> {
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
    return { key, value: value === null ? null : Uint8Array.from(value) }
  })
  if (owners.length + writes.length + 1 > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) throw new Error('BYTES_STORE_BATCH_LIMIT')
  return { owners, writes, requireActive: (update.requireActive ?? []).map(validName) }
}

/**
 * One catalogue per store/CAS namespace. Publication and collection contend on one revision,
 * while node bytes remain unchanged. Allocated owners have one lifetime; durable named owners
 * union roots. One-level child holds make publications cancellable without liveness guesses.
 */
export class CasRetention {
  readonly supported: boolean
  readonly #store: BytesStore
  readonly #casPrefix: string
  readonly #prefix: string
  readonly #revisionKey: string
  #automaticTail: Promise<void> = Promise.resolve()
  #revisionHint: CasRetentionRevision | null = null
  constructor(store: BytesStore, options: { readonly casPrefix?: string } = {}) {
    this.#store = store
    this.#casPrefix = validName(options.casPrefix ?? 'cas/')
    if (this.#casPrefix.startsWith(NAMESPACE)) throw new Error('CAS_RETENTION_NAME_INVALID')
    this.#prefix = NAMESPACE + encodeURIComponent(this.#casPrefix) + '/'
    this.#revisionKey = this.#prefix + 'revision'
    this.supported = store.conditionalBatch !== undefined && (store.keys !== undefined || store.iteratePrefix !== undefined || store.entries !== undefined)
  }
  #assertSupported(): void { if (!this.supported) throw new Error('CAS_RETENTION_UNSUPPORTED') }
  #enqueue<T>(task: () => Promise<T>): Promise<T> {
    const result = this.#automaticTail.then(task)
    this.#automaticTail = result.then(() => {}, () => {})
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
  async #legacyInventory(): Promise<readonly CasRetentionNode[]> {
    const keys = this.#store.keys !== undefined ? await this.#store.keys(this.#casPrefix) : (await this.#entries(this.#casPrefix)).map(entry => entry.key)
    const nodes = keys.map(key => {
      const local = key.slice(this.#casPrefix.length), partition = local.startsWith('pub/') ? 'public' : local.startsWith('priv/') ? 'private' : null
      const hash = local.slice(partition === 'public' ? 4 : 5)
      if (!key.startsWith(this.#casPrefix) || partition === null || !HEX.test(hash)) throw new Error('CAS_RETENTION_LEGACY_NODE_INVALID')
      return Object.freeze({ hash, partition })
    }).sort((a, b) => legacyNodeKey(a) < legacyNodeKey(b) ? -1 : 1)
    for (let index = 1; index < nodes.length; index++) if (legacyNodeKey(nodes[index - 1]!) === legacyNodeKey(nodes[index]!)) throw new Error('CAS_RETENTION_LEGACY_NODE_INVALID')
    return Object.freeze(nodes)
  }
  #legacyBlobKey(hash: string): string { return this.#prefix + 'legacy/blobs/' + hash }
  async #readLegacyBlob(hash: string): Promise<Uint8Array> {
    const bytes = await this.#store.get(this.#legacyBlobKey(hash))
    if (bytes === null || legacyHash(bytes) !== hash) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
    return bytes
  }
  async #stageLegacyBlob(bytes: Uint8Array): Promise<string> {
    const hash = legacyHash(bytes)
    // Content-named staging is idempotent and outside CAS. Only a fully durable candidate can
    // be selected by the revision sentinel; interrupted, unselected candidates grant nothing.
    await this.#store.put(this.#legacyBlobKey(hash), bytes, { durability: 'strict' })
    return hash
  }
  async #readLegacyPayload(manifest: LegacyManifest): Promise<Uint8Array> {
    const payload = new Uint8Array(manifest.payloadBytes)
    for (let index = 0; index < manifest.payloadChunks.length; index++) {
      const bytes = await this.#readLegacyBlob(manifest.payloadChunks[index]!)
      if (bytes.length !== Math.min(LEGACY_PAYLOAD_CHUNK, payload.length - index * LEGACY_PAYLOAD_CHUNK)) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
      payload.set(bytes, index * LEGACY_PAYLOAD_CHUNK)
    }
    if (legacyHash(payload) !== manifest.payloadHash) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
    return payload
  }
  async #readLegacyNodeChunk(manifest: LegacyManifest, index: number): Promise<readonly CasRetentionNode[]> {
    return decodeLegacyNodes(await this.#readLegacyBlob(manifest.nodeChunks[index]!), Math.min(LEGACY_NODE_CHUNK, manifest.nodeCount - index * LEGACY_NODE_CHUNK))
  }
  async #checkLegacyInventory(manifest: LegacyManifest, manifestHash: string): Promise<void> {
    const nodes = await this.#legacyInventory()
    if (nodes.length !== manifest.nodeCount) throw new Error('CAS_RETENTION_LEGACY_CHANGED')
    for (let index = 0; index < manifest.nodeChunks.length; index++) {
      const chunk = await this.#readLegacyNodeChunk(manifest, index)
      if (chunk.some((node, offset) => legacyNodeKey(node) !== legacyNodeKey(nodes[index * LEGACY_NODE_CHUNK + offset]!))) throw new Error('CAS_RETENTION_LEGACY_CHANGED')
      const owner = `legacy/${manifestHash}/${index}`, saved = await this.#store.get(this.#ownerKey(owner))
      const expected = encodeOwner({ owner, roots: rootsOf(chunk.map(node => node.hash)), parent: null, released: false })
      if (saved === null || !sameBytes(saved, expected)) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
    }
  }
  /**
   * Resume a trusted, exclusive upgrade of an old nonempty CAS. This only preserves physical
   * availability; the opaque selected payload grants no reads. The host must authenticate its
   * frozen per-log evidence and perform explicit scoped imports separately.
   *
   * Stop all old-runtime writers first: their format predates this fence. New-runtime contenders
   * are fenced across objects/tabs by a sentinel in the revision key. No ready revision exists
   * until every conservative owner bucket is durable. A restart resumes the selected immutable
   * payload rather than consulting newer application records. Failure never removes old bytes.
   *
   * Returns null on empty or ordinary already-initialized stores. A completed legacy store
   * returns the same digest-verified payload without enumerating CAS or invoking prepare again.
   */
  async bootstrapLegacy(options: CasLegacyBootstrapOptions): Promise<Uint8Array | null> {
    this.#assertSupported()
    return this.#enqueue(async () => {
      this.#revisionHint = null
      const completedKey = this.#prefix + 'legacy/completed'
      // Progress monotonically advances across arbitrarily many bounded owner batches. A CAS
      // loser rereads the winning stage; this is not bounded by the ordinary mutation retry cap.
      for (;;) {
        const raw = await this.#store.get(this.#revisionKey), state = legacyState(raw)
        if (state === null) {
          const revision = decodeRevision(raw)
          if (revision.revision !== 0n) {
            this.#revisionHint = revision
            const selected = await this.#store.get(completedKey)
            if (selected === null) return null
            options.beforePrepare?.()
            if (selected.length !== 32) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
            const manifest = decodeLegacyManifest(await this.#readLegacyBlob(bytesToHex(selected)))
            return this.#readLegacyPayload(manifest)
          }
          const nodes = await this.#legacyInventory()
          if (nodes.length === 0) return null
          options.beforePrepare?.()
          if ((await this.#entries(this.#prefix + 'owners/')).length !== 0) {
            if (await this.#store.get(this.#revisionKey) !== null) continue
            throw new Error('CAS_RETENTION_LEGACY_OWNER_CONFLICT')
          }
          await this.#store.conditionalBatch!({ key: this.#revisionKey, expected: null }, [
            { key: this.#revisionKey, value: legacyStateBytes({ kind: 'preparing' }) },
          ], { durability: 'strict' })
          continue
        }
        options.beforePrepare?.()
        if (state.kind === 'preparing') {
          const nodes = await this.#legacyInventory()
          if (nodes.length === 0) throw new Error('CAS_RETENTION_LEGACY_CHANGED')
          const prepared = await options.prepare(nodes)
          if (!(prepared instanceof Uint8Array) || prepared.length > LEGACY_MAX_PAYLOAD) throw new Error('CAS_RETENTION_LEGACY_PAYLOAD_INVALID')
          const payload = Uint8Array.from(prepared)
          const after = await this.#legacyInventory()
          if (after.length !== nodes.length || after.some((node, index) => legacyNodeKey(node) !== legacyNodeKey(nodes[index]!))) {
            // A completed competing initializer may already have admitted new-runtime writes.
            const current = await this.#store.get(this.#revisionKey)
            if (current === null || !sameBytes(current, raw!)) continue
            throw new Error('CAS_RETENTION_LEGACY_CHANGED')
          }
          const payloadChunks: string[] = [], nodeChunks: string[] = []
          for (let offset = 0; offset < payload.length; offset += LEGACY_PAYLOAD_CHUNK) payloadChunks.push(await this.#stageLegacyBlob(payload.slice(offset, offset + LEGACY_PAYLOAD_CHUNK)))
          for (let offset = 0; offset < nodes.length; offset += LEGACY_NODE_CHUNK) nodeChunks.push(await this.#stageLegacyBlob(legacyNodeBytes(nodes.slice(offset, offset + LEGACY_NODE_CHUNK))))
          const manifestBytes = legacyManifestBytes({ payloadBytes: payload.length, payloadHash: legacyHash(payload), payloadChunks, nodeCount: nodes.length, nodeChunks })
          if (manifestBytes.length > LEGACY_MAX_HEADER) throw new Error('CAS_RETENTION_LEGACY_PAYLOAD_INVALID')
          const manifest = await this.#stageLegacyBlob(manifestBytes)
          await this.#store.conditionalBatch!({ key: this.#revisionKey, expected: raw }, [
            { key: this.#revisionKey, value: legacyStateBytes({ kind: 'installing', manifest, next: 0 }) },
          ], { durability: 'strict' })
          continue
        }
        const manifest = decodeLegacyManifest(await this.#readLegacyBlob(state.manifest))
        if (state.next > manifest.nodeChunks.length) throw new Error('CAS_RETENTION_LEGACY_CORRUPT')
        if (state.next < manifest.nodeChunks.length) {
          const next = Math.min(state.next + BYTES_STORE_CONDITIONAL_BATCH_LIMIT - 1, manifest.nodeChunks.length)
          const changes: BytesStoreMutation[] = []
          for (let index = state.next; index < next; index++) {
            const nodes = await this.#readLegacyNodeChunk(manifest, index), owner = `legacy/${state.manifest}/${index}`
            changes.push({ key: this.#ownerKey(owner), value: encodeOwner({ owner, roots: rootsOf(nodes.map(node => node.hash)), parent: null, released: false }) })
          }
          changes.push({ key: this.#revisionKey, value: legacyStateBytes({ ...state, next }) })
          await this.#store.conditionalBatch!({ key: this.#revisionKey, expected: raw }, changes, { durability: 'strict' })
          continue
        }
        const payload = await this.#readLegacyPayload(manifest)
        try { await this.#checkLegacyInventory(manifest, state.manifest) }
        catch (error) {
          const current = await this.#store.get(this.#revisionKey)
          if (current === null || !sameBytes(current, raw!)) continue
          throw error
        }
        const ready = nextRevision(zero, false)
        if (await this.#store.conditionalBatch!({ key: this.#revisionKey, expected: raw }, [
          { key: completedKey, value: hexToBytes(state.manifest) },
          { key: this.#revisionKey, value: revisionBytes(ready) },
        ], { durability: 'strict' })) {
          this.#revisionHint = ready
          return payload
        }
      }
    })
  }
  /** Stable cross-log ownership snapshot; any concurrent publication invalidates its guard. */
  async snapshot(): Promise<CasRetentionSnapshot> {
    this.#assertSupported()
    for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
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
  /** Return null on contention. Callers can rebuild prepared writes if the sweep epoch changed. */
  async tryCommit(revision: CasRetentionRevision, update: CasRetentionUpdate, options?: BytesStoreWriteOptions): Promise<CasRetentionRevision | null> {
    this.#assertSupported()
    return this.#tryCommit(Object.freeze({ ...revision }), captureUpdate(update), options)
  }
  async #tryCommit(revision: CasRetentionRevision, update: Required<CasRetentionUpdate>, options?: BytesStoreWriteOptions): Promise<CasRetentionRevision | null> {
    const expected = revisionBytes(revision), next = nextRevision(revision, false)
    let mutations: BytesStoreMutation[]
    try {
      if (revision.revision === 0n) await this.#assertEmptyUninitialized()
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
    } catch (error) {
      if (!equalRevision(revision, await this.revision())) return null
      throw error
    }
    return this.#writeRevision(expected, next, mutations, options)
  }
  /** Convenience retry for fixed writes/root changes; CAS write preparation uses tryCommit. */
  async commit(update: CasRetentionUpdate, options?: BytesStoreWriteOptions): Promise<CasRetentionRevision> {
    this.#assertSupported()
    const captured = captureUpdate(update)
    if (captured.owners.some(change => !('release' in change) && ownerGeneration(change.owner) === null && change.mode === 'replace')) throw new Error('CAS_RETENTION_REPLACEMENT_UNGUARDED')
    return this.#enqueue(async () => {
      for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
        const revision = this.#revisionHint ?? await this.revision()
        const committed = await this.#tryCommit(revision, captured, options)
        if (committed !== null) return committed
      }
      throw new Error('CAS_RETENTION_CONTENTION')
    })
  }
  /** One-shot allocation convenience. A failed guard chooses a fresh generation, never reopens a token. */
  async createOwner(input: { readonly label: string; readonly roots: readonly string[]; readonly parent?: string; readonly writes?: readonly BytesStoreMutation[] }, options?: BytesStoreWriteOptions): Promise<{ readonly owner: string; readonly revision: CasRetentionRevision }> {
    this.#assertSupported()
    const label = validName(input.label), roots = rootsOf(input.roots), parent = input.parent === undefined ? undefined : validName(input.parent)
    const writes = captureUpdate(input.writes === undefined ? {} : { writes: input.writes }).writes
    if (writes.length + 2 > BYTES_STORE_CONDITIONAL_BATCH_LIMIT) throw new Error('BYTES_STORE_BATCH_LIMIT')
    return this.#enqueue(async () => {
      for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
        const revision = this.#revisionHint ?? await this.revision(), owner = casRetentionOwner(revision, label)
        const committed = await this.#tryCommit(revision, { owners: [{ owner, create: true, roots, ...(parent === undefined ? {} : { parent }) }], writes, requireActive: [] }, options)
        if (committed !== null) return Object.freeze({ owner, revision: committed })
      }
      throw new Error('CAS_RETENTION_CONTENTION')
    })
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
