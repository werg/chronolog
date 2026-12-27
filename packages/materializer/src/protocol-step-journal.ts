import { bytesToHex, equalBytes, hexToBytes, NO_STEP, sameStep, sha256Sync, type StepName, nameInKey } from '@chronolog/canonical'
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

const LOST = 'lost'
const identityOf = (logId: string, signer: string): string => interpretationCommitment('consensus-session-journal', { logId, signer })

/**
 * Where a key signs for a domain: the batch at a height under a step of the log's signers, or an entry at its position in
 * this key's own chain there. A key signs one thing at a place, and one place after another. The heights begin anew under each
 * step, as low as the step goes back to, so a step that the key signed anything after is never signed under again.
 */
export type SigningPlace = { readonly domain: string; readonly n: number } & ({ readonly kind: 'batch'; readonly step: StepName } | { readonly kind: 'entry' })
/** What was signed. `id` names it whatever its signature: signed anew it would still be the same. */
export interface SignedThere { readonly id: string; readonly bytes: Uint8Array }
/** The last place of a domain and kind. */
export interface LastSigned { readonly step: StepName; readonly n: number; readonly id: string; readonly bytes: Uint8Array; readonly settled: boolean }
interface PlaceRecord extends Omit<LastSigned, 'bytes'> { readonly bytes: string }
/** The last place under a step before that of the `PlaceRecord`. */
interface LeftRecord { readonly n: number; readonly id: string }
/** By the step's hash: of two steps with one number the log can go over from one to the other. */
const leftKey = ({ domain, step }: Extract<SigningPlace, { kind: 'batch' }>): string => `left/${step.hash}/${nameInKey(domain)}`
const stepOf = (place: SigningPlace): StepName => place.kind === 'batch' ? place.step : NO_STEP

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
  /** The drivers of several domains write here: one after another. */
  #writing: Promise<unknown> = Promise.resolve()
  readonly #placing = new Map<string, Promise<unknown>>()
  #lost: boolean
  private constructor(store: BytesStore, prefix: string, head: Head, bytes: Uint8Array, lost: boolean) {
    this.#lost = lost; this.#store = store; this.#prefix = prefix; this.#headKey = prefix + 'head'; this.#head = head; this.#bytes = bytes
  }
  /**
   * Opens what `signer` signed in a log, one journal for all its domains, and shuts out whoever had it open.
   * `create`: for a key that never signed in this log, and never as a standing setting. If it did, and its journal
   * is gone, that ends the key as soon as the log shows anything by it (`lost`).
   */
  static async open(options: { readonly store: BytesStore; readonly logId: string; readonly signer: string; readonly owner: string; readonly create?: true }): Promise<ProtocolStepJournal> {
    if (options.store.conditionalBatch === undefined || options.store.keys === undefined) throw new Error('CONSENSUS_ATOMIC_ENUMERABLE_STORE_REQUIRED')
    if (!/^[0-9a-f]{64}$/u.test(options.logId) || !/^[0-9a-f]{3904}$/u.test(options.signer) || options.owner.length === 0 || options.owner.length > 256) throw new Error('CONSENSUS_JOURNAL_IDENTITY')
    const identity = identityOf(options.logId, options.signer), prefix = 'chronolog-consensus:' + identity + ':'
    const key = prefix + 'head', before = await options.store.get(key)
    if (before === null && options.create === undefined) throw new Error('CONSENSUS_SAFETY_STATE_MISSING')
    if (before !== null && options.create !== undefined) throw new Error('CONSENSUS_SAFETY_STATE_EXISTS')
    const old = before === null ? null : unwrap(before) as Head
    if (old !== null && (old.format !== 'chronolog-consensus-journal/v1' || old.identity !== identity ||
        !Number.isSafeInteger(old.fence) || !Number.isSafeInteger(old.revision) || old.revision < 0)) throw new Error('CONSENSUS_JOURNAL_CORRUPT')
    const head: Head = { format: 'chronolog-consensus-journal/v1', identity, owner: options.owner, fence: (old?.fence ?? 0) + 1, revision: (old?.revision ?? -1) + 1 }
    const bytes = wrap(head)
    if (!await options.store.conditionalBatch({ key, expected: before }, [{ key, value: bytes }], { durability: 'strict' })) throw new Error('CONSENSUS_FENCED')
    return new ProtocolStepJournal(options.store, prefix, head, bytes, before !== null && await options.store.get(prefix + 'record:' + LOST) !== null)
  }
  /** `open`, or a new journal where there is none. `known`: this key may have signed here before, so without its journal it is `lost`. */
  static async openOrBegin(options: Omit<Parameters<typeof ProtocolStepJournal.open>[0], 'create'>, known = false): Promise<ProtocolStepJournal> {
    try { return await ProtocolStepJournal.open(options) } catch (err) { if (!(err instanceof Error) || err.message !== 'CONSENSUS_SAFETY_STATE_MISSING') throw err }
    const journal = await ProtocolStepJournal.open({ ...options, create: true })
    if (known) await journal.lose()
    return journal
  }
  /** These go with the next write, whatever it is: what a step rests on is there as soon as the step is, and costs no write of its own. */
  stage(changes: readonly { readonly key: string; readonly value: unknown }[]): void {
    for (const { key, value } of changes) this.#staged.set(key, value)
  }
  /** Whether this is the journal of `signer` in `logId`. */
  isOf(logId: string, signer: string): boolean { return this.#head.identity === identityOf(logId, signer) }
  /**
   * This key signed something that is not here: its journal was gone, this one is an old copy, or the key is in use elsewhere.
   * Nobody can say then what else it signed, so it signs nothing new in this log any more, in any domain. Whoever has it needs a new key.
   */
  get lost(): boolean { return this.#lost }
  /** The log, or somebody in it, showed that. */
  async lose(): Promise<void> {
    if (this.#lost) return
    this.#lost = true
    await this.write([{ key: LOST, value: true }])
  }
  /** The outcome of a write is unknown: nothing more can be written, or relied on, until it is opened again. */
  get failed(): boolean { return this.#failed }
  /** After the writes before it: one that is under way is not somebody else's. */
  assertCurrent(): Promise<void> { return this.#writing.then(() => this.#assertCurrent()) }
  async #assertCurrent(): Promise<void> {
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
  write(changes: readonly { readonly key: string; readonly value: unknown }[]): Promise<void> {
    const run = this.#writing.then(() => this.#write(changes))
    this.#writing = run.catch(() => undefined)
    return run
  }
  /**
   * The bytes signed at `place`. `make` signs, and what it returns is durable before anybody gets it.
   * A place that was signed keeps what it has: the same bytes come back and `make` does not run.
   * The next place opens once the log holds the one before (`settled`), or under another step. None does after a loss (`CONSENSUS_JOURNAL_LOST`).
   */
  sign(place: SigningPlace, make: () => SignedThere | Promise<SignedThere>): Promise<SignedThere> {
    return this.#at(place, async (key, last, left) => {
      const step = stepOf(place), under = last !== null && sameStep(last.step, step) ? last : null
      if (left !== null || (under !== null && place.n < under.n)) throw new Error('CONSENSUS_PLACE_PASSED')
      if (under !== null && place.n === under.n) return { id: under.id, bytes: under.bytes }
      if (under !== null && !under.settled) throw new Error('CONSENSUS_PLACE_OPEN')
      if (this.#lost) throw new Error('CONSENSUS_JOURNAL_LOST')
      const made = await make()
      if (!/^[0-9a-f]{64}$/u.test(made.id)) throw new Error('CONSENSUS_PLACE_ID')
      const bytes = made.bytes.slice(), record: PlaceRecord = { step, n: place.n, id: made.id, bytes: bytesToHex(bytes), settled: false }
      await this.write([{ key, value: record }, ...this.#leaving(place, last)])
      return { id: made.id, bytes }
    })
  }
  /** The last thing signed for a domain, or null. After a start, what is not settled is sent again. */
  last(domain: string, kind: SigningPlace['kind']): Promise<LastSigned | null> {
    return this.#at({ domain, kind, step: NO_STEP, n: 0 }, (_key, last) => Promise.resolve(last))
  }
  /** The last height signed for a domain under `step`, be it the last step or one before, or null. */
  lastUnder(domain: string, step: StepName): Promise<Pick<LastSigned, 'n' | 'id' | 'settled'> | null> {
    return this.#at({ domain, kind: 'batch', step, n: 0 }, (_key, last, left) => Promise.resolve(left !== null ? { ...left, settled: true } : last !== null && sameStep(last.step, step) ? last : null))
  }
  /**
   * The log holds `id` by this key at `place`. Something else than was signed here means that the key
   * is in use elsewhere, and more than was signed here that this journal is a copy from before, or a new one
   * for an old key: either way it is `lost`, and this throws.
   */
  settled(place: SigningPlace, id: string): Promise<void> {
    return this.#at(place, async (key, last, left) => {
      if (!/^[0-9a-f]{64}$/u.test(id)) throw new Error('CONSENSUS_PLACE_ID')
      const under = last !== null && sameStep(last.step, stepOf(place)) ? last : null, known = left ?? under
      if (known !== null && place.n < known.n) return
      if (known === null || place.n > known.n || known.id !== id) {
        await this.lose()
        throw new Error(known?.n === place.n ? 'CONSENSUS_SIGNED_ELSEWHERE' : 'CONSENSUS_JOURNAL_BEHIND')
      }
      if (left === null && !under!.settled) await this.write([{ key, value: { ...under!, bytes: bytesToHex(under!.bytes), settled: true } satisfies PlaceRecord }])
    })
  }
  /** What is written with the first place under another step: where the one before ended. */
  #leaving(place: SigningPlace, last: LastSigned | null): readonly { readonly key: string; readonly value: LeftRecord }[] {
    if (place.kind === 'entry' || last === null || sameStep(last.step, place.step)) return []
    return [{ key: leftKey({ ...place, step: last.step }), value: { n: last.n, id: last.id } }]
  }
  #at<T>(place: SigningPlace, act: (key: string, last: LastSigned | null, left: LeftRecord | null) => Promise<T>): Promise<T> {
    const { number, hash } = stepOf(place)
    if (place.domain.length === 0 || place.domain.length > 262 || !Number.isSafeInteger(place.n) || place.n < 0 || !Number.isSafeInteger(number) || !/^[0-9a-f]{64}$/u.test(hash)) return Promise.reject(new Error('CONSENSUS_PLACE_INVALID'))
    const key = `place/${place.kind}/${nameInKey(place.domain)}`
    const run = (this.#placing.get(key) ?? Promise.resolve()).then(async () => {
      // After a write whose outcome is unknown nothing here can be trusted until it is opened again
      await this.assertCurrent()
      const record = await this.get<PlaceRecord>(key), left = place.kind === 'batch' ? await this.get<LeftRecord>(leftKey(place)) : null
      return act(key, record === null ? null : { ...record, bytes: hexToBytes(record.bytes) }, left)
    })
    this.#placing.set(key, run.catch(() => undefined))
    return run
  }
  async #write(changes: readonly { readonly key: string; readonly value: unknown }[]): Promise<void> {
    if (this.#failed) throw new Error('CONSENSUS_JOURNAL_RECOVERY_REQUIRED')
    const room = BYTES_STORE_CONDITIONAL_BATCH_LIMIT - 1
    if (changes.length > room) throw new Error('CONSENSUS_JOURNAL_BATCH_CAPACITY')
    if (this.#staged.size > 0) {
      const all = [...this.#staged].map(([key, value]) => ({ key, value }))
      this.#staged.clear()
      while (all.length + changes.length > room) await this.#write(all.splice(0, room))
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
