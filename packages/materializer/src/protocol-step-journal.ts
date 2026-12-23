import { bytesToHex, equalBytes, sha256Sync } from '@chronolog/canonical'
import { canonicalJson, interpretationCommitment, type JsonValue } from '@chronolog/protocol'
import { BYTES_STORE_CONDITIONAL_BATCH_LIMIT, type BytesStore, type BytesStoreMutation } from '@chronolog/records'
import { applyProtocolPersistence, type ProtocolPersistenceEffect } from './protocol-delta.js'

interface Head { readonly format: 'chronolog-consensus-journal/v1'; readonly identity: string; readonly owner: string; readonly fence: number; readonly revision: number }
interface CoreIndex { readonly base: string; readonly patches: readonly string[]; readonly revision: number }
interface RecordEnvelope { readonly value: unknown; readonly digest: string }
const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { fatal: true })
const limits = { maxBytes: 32 * 1024 * 1024, maxNodes: 3_000_000, maxDepth: 64 }
function encode(value: unknown): Uint8Array { return encoder.encode(canonicalJson(value as JsonValue, limits)) }
function digest(bytes: Uint8Array): string { return bytesToHex(sha256Sync(bytes)) }
function wrap(value: unknown): Uint8Array {
  const body = canonicalJson(value as JsonValue, limits)
  return encoder.encode(`{"digest":"${digest(encoder.encode(body))}","value":${body}}`)
}
function unwrap(bytes: Uint8Array): unknown {
  const envelope = JSON.parse(decoder.decode(bytes)) as RecordEnvelope
  if (envelope === null || typeof envelope !== 'object' || Object.keys(envelope).length !== 2 || envelope.digest !== digest(encode(envelope.value))) throw new Error('CONSENSUS_JOURNAL_CORRUPT')
  return envelope.value
}

/**
 * One strict fence for a session driver across all of its epochs. Engine transitions append
 * bounded deltas; periodic checkpoints bound recovery without copying history into every write.
 * Signatures and live deliveries are independent records, so a batch of recipients shares one
 * durability boundary. Application checkpoints cannot overwrite any safety record here.
 */
export class ProtocolStepJournal {
  readonly #store: BytesStore
  readonly #prefix: string
  readonly #headKey: string
  #head: Head
  #bytes: Uint8Array
  #failed = false
  readonly #staged = new Map<string, unknown>()
  readonly #coreIndices = new Map<string, CoreIndex>()
  private constructor(store: BytesStore, prefix: string, head: Head, bytes: Uint8Array) {
    this.#store = store; this.#prefix = prefix; this.#headKey = prefix + 'head'; this.#head = head; this.#bytes = bytes
  }
  static async open(options: { readonly store: BytesStore; readonly logId: string; readonly signer: string; readonly owner: string; readonly expectedFence: number; readonly create?: true | { readonly records: readonly { readonly key: string; readonly value: unknown }[] } }): Promise<ProtocolStepJournal> {
    if (options.store.conditionalBatch === undefined || options.store.keys === undefined) throw new Error('CONSENSUS_ATOMIC_ENUMERABLE_STORE_REQUIRED')
    if (!/^[0-9a-f]{64}$/u.test(options.logId) || !/^[0-9a-f]{3904}$/u.test(options.signer) || options.owner.length === 0 || options.owner.length > 256 ||
        !Number.isSafeInteger(options.expectedFence) || options.expectedFence < 0) throw new Error('CONSENSUS_JOURNAL_IDENTITY')
    const identity = interpretationCommitment('consensus-session-journal', { logId: options.logId, signer: options.signer }), prefix = 'chronolog-consensus:' + identity + ':'
    const key = prefix + 'head', before = await options.store.get(key)
    if (before === null && options.create === undefined) throw new Error('CONSENSUS_SAFETY_STATE_MISSING')
    if (before !== null && options.create !== undefined) throw new Error('CONSENSUS_SAFETY_STATE_EXISTS')
    const old = before === null ? null : unwrap(before) as Head
    if (old !== null && (old.format !== 'chronolog-consensus-journal/v1' || old.identity !== identity || old.fence !== options.expectedFence ||
        !Number.isSafeInteger(old.revision) || old.revision < 0)) throw new Error('CONSENSUS_FENCED')
    if (old === null && options.expectedFence !== 0) throw new Error('CONSENSUS_FENCED')
    const head: Head = { format: 'chronolog-consensus-journal/v1', identity, owner: options.owner, fence: options.expectedFence + 1, revision: (old?.revision ?? -1) + 1 }
    const bytes = wrap(head)
    if (!await options.store.conditionalBatch({ key, expected: before }, [{ key, value: bytes }, ...typeof options.create === 'object' ? options.create.records.map(r => ({ key: prefix + 'record:' + r.key, value: wrap(r.value) })) : []], { durability: 'strict' })) throw new Error('CONSENSUS_FENCED')
    return new ProtocolStepJournal(options.store, prefix, head, bytes)
  }
  /** These go with the next write, whatever it is: what a step rests on is there as soon as the step is, and costs no write of its own. */
  stage(changes: readonly { readonly key: string; readonly value: unknown }[]): void {
    for (const { key, value } of changes) this.#staged.set(key, value)
  }
  /** The fence a journal stands at, or null if there is none: what a sole writer passes to take it over. */
  static async fenceOf(options: { readonly store: BytesStore; readonly logId: string; readonly signer: string }): Promise<number | null> {
    const identity = interpretationCommitment('consensus-session-journal', { logId: options.logId, signer: options.signer })
    const bytes = await options.store.get('chronolog-consensus:' + identity + ':head')
    return bytes === null ? null : (unwrap(bytes) as Head).fence
  }
  get fence(): number { return this.#head.fence }
  /** The outcome of a write is unknown: nothing more can be written, or relied on, until it is opened again. */
  get failed(): boolean { return this.#failed }
  async assertCurrent(): Promise<void> {
    if (this.#failed) throw new Error('CONSENSUS_JOURNAL_RECOVERY_REQUIRED')
    const current = await this.#store.get(this.#headKey)
    if (current === null || !equalBytes(current, this.#bytes)) { this.#failed = true; throw new Error('CONSENSUS_FENCED') }
  }
  async get<T>(key: string): Promise<T | null> {
    const bytes = await this.#store.get(this.#prefix + 'record:' + key)
    return bytes === null ? null : unwrap(bytes) as T
  }
  async countPrefix(prefix: string): Promise<number> {
    return (await this.#store.keys!(this.#prefix + 'record:' + prefix)).length
  }
  async entries<T>(prefix: string): Promise<readonly { readonly key: string; readonly value: T }[]> {
    const full = this.#prefix + 'record:' + prefix, keys = await this.#store.keys!(full)
    const result: { key: string; value: T }[] = []
    for (const key of keys) {
      const bytes = await this.#store.get(key)
      if (bytes !== null) result.push({ key: key.slice((this.#prefix + 'record:').length), value: unwrap(bytes) as T })
    }
    return result
  }
  async write(changes: readonly { readonly key: string; readonly value: unknown }[]): Promise<void> {
    if (this.#failed) throw new Error('CONSENSUS_JOURNAL_RECOVERY_REQUIRED')
    const room = BYTES_STORE_CONDITIONAL_BATCH_LIMIT - 1
    if (changes.length > room) throw new Error('CONSENSUS_JOURNAL_BATCH_CAPACITY')
    if (this.#staged.size > 0) {
      const all = [...this.#staged].map(([key, value]) => ({ key, value }))
      this.#staged.clear()
      while (all.length + changes.length > room) await this.write(all.splice(0, room))
      const last = new Set(changes.map(c => c.key))
      changes = [...all.filter(c => !last.has(c.key)), ...changes]
    }
    const head = { ...this.#head, revision: this.#head.revision + 1 }
    if (!Number.isSafeInteger(head.revision)) throw new Error('CONSENSUS_JOURNAL_EXHAUSTED')
    const bytes = wrap(head)
    const mutations: BytesStoreMutation[] = [{ key: this.#headKey, value: bytes }, ...changes.map(item => ({ key: this.#prefix + 'record:' + item.key, value: item.value === null ? null : wrap(item.value) }))]
    try {
      if (!await this.#store.conditionalBatch!({ key: this.#headKey, expected: this.#bytes }, mutations, { durability: 'strict' })) throw new Error('CONSENSUS_FENCED')
      this.#head = head; this.#bytes = bytes
    } catch (error) { this.#failed = true; this.#coreIndices.clear(); throw error }
  }
  async initializeCore(contract: string, initial: Readonly<Record<string, unknown>>): Promise<Record<string, unknown>> {
    const existing = await this.get<CoreIndex>(contract + '/core')
    if (existing !== null) return this.recoverCore(contract)
    if (!Number.isSafeInteger(initial.revision) || (initial.revision as number) < 0) throw new Error('CONSENSUS_CORE_REVISION')
    const bytes = encode(initial), hash = digest(bytes)
    const index: CoreIndex = { base: hash, patches: [], revision: initial.revision as number }
    await this.write([{ key: contract + '/core/' + hash, value: initial }, { key: contract + '/core', value: index }])
    this.#coreIndices.set(contract, index)
    return structuredClone(initial)
  }
  async recoverCore(contract: string): Promise<Record<string, unknown>> {
    const index = await this.get<CoreIndex>(contract + '/core')
    if (index === null || index.patches.length > 63) throw new Error('CONSENSUS_CORE_STATE_MISSING')
    const value = await this.get<Record<string, unknown>>(contract + '/core/' + index.base)
    if (value === null || digest(encode(value)) !== index.base) throw new Error('CONSENSUS_CORE_CHECKPOINT_CORRUPT')
    let state = value
    for (const hash of index.patches) {
      const patch = await this.get<ProtocolPersistenceEffect>(contract + '/core/' + hash)
      if (patch === null || digest(encode(patch)) !== hash) throw new Error('CONSENSUS_CORE_DELTA_CORRUPT')
      state = applyProtocolPersistence(state, patch).next
    }
    if (state.revision !== index.revision) throw new Error('CONSENSUS_CORE_REVISION')
    this.#coreIndices.set(contract, index)
    return state
  }
  async persistCore(contract: string, previous: Readonly<Record<string, unknown>>, raw: unknown): Promise<Record<string, unknown>> {
    const { effect, next } = applyProtocolPersistence(previous, raw)
    const index = this.#coreIndices.get(contract) ?? await this.get<CoreIndex>(contract + '/core')
    if (index === null || index.revision !== effect.expectedRevision) throw new Error('CONSENSUS_CORE_REVISION')
    const checkpoint = index.patches.length === 63, value = checkpoint ? next : effect, hash = digest(encode(value))
    const updated: CoreIndex = checkpoint ? { base: hash, patches: [], revision: effect.revision } : { ...index, patches: [...index.patches, hash], revision: effect.revision }
    const removed = checkpoint ? [index.base, ...index.patches].filter(old => old !== hash).map(old => ({ key: contract + '/core/' + old, value: null })) : []
    await this.write([{ key: contract + '/core/' + hash, value }, { key: contract + '/core', value: updated }, ...removed])
    this.#coreIndices.set(contract, updated)
    return next
  }
}
