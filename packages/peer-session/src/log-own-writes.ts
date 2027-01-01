import { writeBytesMany, type BytesStore, type BytesStoreEntry } from '@chronolog/records'
import { utf8 } from '@chronolog/canonical'
import type { Lacks } from '@chronolog/kernel'
import { decodeLogWire, encodeLogWire } from './log-wire.js'

/**
 * This device's writes, followed until final: a write the fold showed accepted and that is refused
 * later (an earlier-authored write arrived and moved a topic it assumed, its signers refused it as
 * late, the service refused it) never expires unseen. A write submitted with
 * `onLateRefusal: 'rebase'` is signed again on the current state as the same request;
 * otherwise, and once rebasing gives up, the refusal is recorded in the device store, listed by
 * `refusals()` (after a reopen too, and in every tab) until the app acknowledges it.
 */

/** Rejection codes a write rebases on by default (`LogSubmission.rebaseOn`). */
export const DEFAULT_REBASE_ON: readonly string[] = ['ASSUMPTION_FAILED']

/** The most times one write is signed again after late refusals before it is reported instead. */
export const MAX_REBASES = 8

/** A write of this device refused for good, or for now in the fold (`final: false`). */
export interface LogRefusal {
  /** The caller's operation id, or the first fact's id for a write made without one. */
  readonly operationId: string
  /** The fact refused last (the newest attempt). */
  readonly opId: string
  readonly domain: string
  readonly updates: readonly { readonly topic: string; readonly command: string; readonly input: unknown }[]
  /** The rejection code (`ASSUMPTION_FAILED:<topic>`, a program's code, `late`, a service code). */
  readonly code: string
  /** The right that was missing, where that is why. */
  readonly lacks?: Lacks
  readonly reason?: string
  /** It was accepted (or pending) in this device's fold first: the app had been told it applied. */
  readonly late: boolean
  /** Whether the refusal is final; false while the fold could still change it. */
  readonly final: boolean
  /** Earlier attempts this device signed and rebased (fact ids, oldest first). */
  readonly rebased: readonly string[]
  readonly authorTimeMs: number
  /** Set on the event only: the refusal is over, since the write turned accepted after all or somebody saw it (`acknowledge`). */
  readonly withdrawn?: true
}

/** A refusal as stored, with what it takes to sign the write again. */
type StoredRefusal = LogRefusal & { readonly own: OwnWriteRecord }

/** What a followed write is, across its attempts. */
export type OwnWriteState =
  | { readonly kind: 'pending' }
  | { readonly kind: 'accepted'; readonly final: boolean }
  | { readonly kind: 'rejected'; readonly factId: string; readonly code: string; readonly lacks?: Lacks; readonly reason?: string; readonly final: boolean }

/** A followed write as stored (`la/<log>/own/<operation>`). */
export interface OwnWriteRecord {
  readonly operationId: string
  readonly domain: string
  /** Its commands (each part's outcome is the write's). */
  readonly parts: number
  /** The updates, wire-encoded (`encodeLogWire`): what a rebase signs again and a refusal lists. */
  readonly updates: string
  /** Topics whose last write the write relied on: a rebase relies on their last one then. */
  readonly expects: readonly string[]
  readonly onLateRefusal: 'report' | 'rebase'
  readonly rebaseOn: readonly string[]
  readonly family?: true
  /** The person agreed to these commands (`LogSubmission.approved`). */
  readonly approved?: true
  readonly content?: readonly string[]
  /** What it shows of other logs (`LogSubmission.shown`), wire-encoded. */
  readonly shown?: string
  /** When the request ends, if it counts once (`LogSubmission.once`): signed again it keeps that. */
  readonly ends?: number | null
  /** Its first outcome in this device's fold (null: none yet). */
  readonly first: 'accepted' | 'rejected' | null
  /** Its facts, oldest first: the first signed, then each rebase or rewrite. */
  readonly attempts: readonly string[]
  readonly authorTimeMs: number
  /** A tab signing attempt `attempt` again since `at` (ms): the others leave it to that tab. */
  readonly claim?: { readonly attempt: number; readonly at: number }
}

/**
 * The most writes followed at once. A domain with no finality (`'none'`) never ends following a
 * write: past this, the oldest accepted ones are let go (a refused one is never let go unreported).
 */
export const MAX_FOLLOWED = 512

/** How long a tab's claim to rebase a write holds: a tab closed while rebasing leaves it to another after this. */
export const REBASE_CLAIM_MS = 30_000

export interface OwnWritesAccess {
  readonly store: BytesStore
  readonly logId: string
  readonly closed: () => boolean
  /** What the write is now, given its attempts (the access follows rewrites the session made). */
  state(record: OwnWriteRecord): { readonly state: OwnWriteState; readonly attempts: readonly string[] }
  /** Sign the write again on the current state, as the same request: the new fact's id. */
  rebase(record: OwnWriteRecord, refused: { readonly factId: string; readonly code: string; readonly lacks?: Lacks }): Promise<string>
}

/** Whether a rejection `code` is one of `codes` (equal, or `<code>:<detail>`). */
export function rebaseMatches(codes: readonly string[], code: string): boolean {
  return codes.some(c => code === c || code.startsWith(`${c}:`))
}

const decode = (bytes: Uint8Array): unknown => decodeLogWire(new TextDecoder().decode(bytes))
const encode = (value: unknown): Uint8Array => utf8(encodeLogWire(value))
const refusalIn = (bytes: Uint8Array): LogRefusal => { const { own: _own, ...refusal } = decode(bytes) as StoredRefusal; return refusal }
const same = (a: Uint8Array | null, b: Uint8Array | null): boolean =>
  a === b || (a !== null && b !== null && a.byteLength === b.byteLength && a.every((x, i) => x === b[i]))

export class OwnWrites {
  readonly #access: OwnWritesAccess
  /** Followed writes by operation id, with the bytes last read or written (the claim's expectation). */
  readonly #open = new Map<string, { record: OwnWriteRecord; bytes: Uint8Array }>()
  readonly #listeners = new Set<(refusal: LogRefusal) => void>()
  #running: Promise<void> | null = null
  #again = false
  #loaded: Promise<void> | null = null

  constructor(access: OwnWritesAccess) {
    this.#access = access
  }

  #ownKey(operationId: string): string {
    return `la/${this.#access.logId}/own/${operationId}`
  }

  #refusedKey(operationId: string): string {
    return `la/${this.#access.logId}/refused/${operationId}`
  }

  async #keys(prefix: string): Promise<readonly string[]> {
    const store = this.#access.store
    if (store.keys !== undefined) return store.keys(prefix)
    if (store.iteratePrefix !== undefined) {
      const out: string[] = []
      for await (const e of store.iteratePrefix(prefix)) out.push(e.key)
      return out
    }
    throw new Error('OWN_WRITES_STORE_UNLISTABLE')
  }

  /** Follow again the writes earlier sessions left open (a reopen). */
  load(): Promise<void> {
    return this.#loaded ??= (async () => {
      for (const key of await this.#keys(`la/${this.#access.logId}/own/`)) {
        const bytes = await this.#access.store.get(key)
        if (bytes === null) continue
        const record = decode(bytes) as OwnWriteRecord
        if (!this.#open.has(record.operationId)) this.#open.set(record.operationId, { record, bytes })
      }
      this.schedule()
    })()
  }

  /** Follow a write just stored (durable before `submit` returns). */
  async track(record: OwnWriteRecord, indexes: readonly BytesStoreEntry[] = []): Promise<void> {
    const bytes = encode(record)
    await writeBytesMany(this.#access.store, [...indexes, { key: this.#ownKey(record.operationId), value: bytes }])
    this.#open.set(record.operationId, { record, bytes })
  }

  /** Whether `factId` is an attempt of a write followed now. */
  follows(factId: string): boolean { return [...this.#open.values()].some(o => o.record.attempts.includes(factId)) }

  /** Writes followed now (tests, diagnostics). */
  get following(): number {
    return this.#open.size
  }

  onRefusal(listener: (refusal: LogRefusal) => void): () => void {
    this.#listeners.add(listener)
    return () => this.#listeners.delete(listener)
  }

  /** Every refusal recorded on this device for the log and not acknowledged, oldest first. */
  async refusals(): Promise<readonly LogRefusal[]> {
    const out: LogRefusal[] = []
    for (const key of await this.#keys(`la/${this.#access.logId}/refused/`)) {
      const bytes = await this.#access.store.get(key)
      if (bytes !== null) out.push(refusalIn(bytes))
    }
    return out.sort((a, b) => a.authorTimeMs - b.authorTimeMs || (a.operationId < b.operationId ? -1 : a.operationId > b.operationId ? 1 : 0))
  }

  /**
   * Its person wants the refused write after all: sign it again on the current state, under its operation id. False where nothing is refused for good, the
   * log withdrew it, or another tab does the same now.
   */
  async signAgain(operationId: string): Promise<boolean> {
    await this.settled()
    const store = this.#access.store, key = this.#refusedKey(operationId), bytes = await store.get(key)
    if (bytes === null) return false
    const { own, code, lacks, final } = decode(bytes) as StoredRefusal
    if (!final || code === 'withdrawn' || this.#open.has(operationId)) return false
    const record: OwnWriteRecord = { ...own, first: null, claim: { attempt: own.attempts.length, at: Date.now() } }, claimed = encode(record)
    if (store.compareAndSwap === undefined) await store.put(this.#ownKey(operationId), claimed)
    else if (!await store.compareAndSwap(this.#ownKey(operationId), null, claimed)) return false
    // Followed only once it is signed: until then the refusal stands
    let factId: string
    try { factId = await this.#access.rebase(own, { factId: own.attempts.at(-1)!, code, ...(lacks === undefined ? {} : { lacks }) }) } catch (error) {
      await store.delete?.(this.#ownKey(operationId))
      throw error
    }
    const next = { ...own, first: null, attempts: [...own.attempts, factId] }
    this.#open.set(operationId, { record, bytes: claimed })
    await this.#claim(operationId, claimed, next)
    await this.#withdraw(next)
    this.schedule()
    return true
  }

  /** The app showed the refusal: it leaves the list, and the write is no longer followed. */
  async acknowledge(operationId: string): Promise<void> {
    const store = this.#access.store
    if (store.delete === undefined) throw new Error('OWN_WRITES_STORE_UNDELETABLE')
    await this.settled()
    this.#open.delete(operationId)
    const refused = await store.get(this.#refusedKey(operationId))
    await store.delete(this.#ownKey(operationId))
    await store.delete(this.#refusedKey(operationId))
    if (refused !== null) this.#emit({ ...refusalIn(refused), withdrawn: true })
  }

  /** Recheck every followed write soon (after a change of the fold). */
  schedule(): void {
    if (this.#open.size === 0) return
    if (this.#running !== null) {
      this.#again = true
      return
    }
    this.#running = new Promise<void>(resolve => setTimeout(resolve, 0))
      .then(() => this.#recheckAll())
      .catch(() => undefined)
      .finally(() => {
        this.#running = null
        if (this.#again && !this.#access.closed()) {
          this.#again = false
          this.schedule()
        }
      })
  }

  /** Settle the rechecks scheduled so far (tests, close). */
  async settled(): Promise<void> {
    while (this.#running !== null) await this.#running
  }

  async #recheckAll(): Promise<void> {
    const accepted: string[] = []
    for (const id of [...this.#open.keys()]) {
      if (this.#access.closed()) return
      if (await this.#recheck(id) === 'accepted') accepted.push(id)
    }
    for (let excess = this.#open.size - MAX_FOLLOWED, i = 0; excess > 0 && i < accepted.length; i++, excess--) {
      const held = this.#open.get(accepted[i]!)
      if (held !== undefined) await this.#claim(accepted[i]!, held.bytes, null)
    }
  }

  /** Store `next` for `operationId` only if the store still holds what this session last saw. */
  async #claim(operationId: string, before: Uint8Array, next: OwnWriteRecord | null): Promise<boolean> {
    const store = this.#access.store
    const key = this.#ownKey(operationId)
    const bytes = next === null ? null : encode(next)
    if (bytes !== null && store.compareAndSwap !== undefined) {
      if (!await store.compareAndSwap(key, before, bytes)) {
        // Another tab moved it: follow what it wrote
        const now = await store.get(key)
        if (now === null) this.#open.delete(operationId)
        else this.#open.set(operationId, { record: decode(now) as OwnWriteRecord, bytes: now })
        return false
      }
    } else if (bytes !== null) {
      await store.put(key, bytes)
    } else if (store.delete !== undefined) {
      await store.delete(key)
    }
    if (next === null) this.#open.delete(operationId)
    else this.#open.set(operationId, { record: next, bytes: bytes! })
    return true
  }

  /** Recheck one followed write: `accepted` when it is accepted and still followed. */
  async #recheck(operationId: string): Promise<'accepted' | undefined> {
    const held = this.#open.get(operationId)
    if (held === undefined) return undefined
    let { record } = held
    const seen = this.#access.state(record)
    const { state } = seen
    // The session wrote it again (late and dated by the clock): follow that
    if (seen.attempts.length !== record.attempts.length) record = { ...record, attempts: seen.attempts }
    if (state.kind === 'pending') {
      if (record !== held.record) await this.#claim(operationId, held.bytes, record)
      return undefined
    }
    if (record.first === null) record = { ...record, first: state.kind }
    const late = record.first === 'accepted'
    if (state.kind === 'accepted') {
      await this.#withdraw(record)
      // Final and accepted: never reported, no longer followed
      if (state.final) await this.#claim(operationId, held.bytes, null)
      else if (record !== held.record) await this.#claim(operationId, held.bytes, record)
      return state.final ? undefined : 'accepted'
    }
    // One tab signs each attempt again: the one whose claim of the record holds
    const now = Date.now(), attempt = record.attempts.length, rebases = attempt - 1
    if (record.claim?.attempt === attempt && now - record.claim.at < REBASE_CLAIM_MS) {
      if (record !== held.record) await this.#claim(operationId, held.bytes, record)
      return undefined
    }
    if (late && record.onLateRefusal === 'rebase' && rebaseMatches(record.rebaseOn, state.code) && rebases < MAX_REBASES) {
      record = { ...record, claim: { attempt, at: now } }
      if (!await this.#claim(operationId, held.bytes, record)) return undefined
      const claimed = this.#open.get(operationId)!
      let factId: string
      try {
        factId = await this.#access.rebase(record, { factId: state.factId, code: state.code, ...(state.lacks === undefined ? {} : { lacks: state.lacks }) })
      } catch (error) {
        // Not signed again: reported, and not tried again
        const { claim: _claim, ...rest } = record
        const reported = { ...rest, onLateRefusal: 'report' as const }
        await this.#claim(operationId, claimed.bytes, reported)
        await this.#report(reported, { ...state, reason: `rebase failed: ${error instanceof Error ? error.message : String(error)}` }, late)
        return undefined
      }
      const { claim: _claim, ...rest } = record
      await this.#claim(operationId, claimed.bytes, { ...rest, attempts: [...record.attempts, factId] })
      this.schedule()
      return undefined
    }
    await this.#report(record, state, late)
    if (state.final) await this.#claim(operationId, held.bytes, null)
    else if (record !== held.record) await this.#claim(operationId, held.bytes, record)
    return undefined
  }

  async #report(record: OwnWriteRecord, state: Extract<OwnWriteState, { kind: 'rejected' }>, late: boolean): Promise<void> {
    const store = this.#access.store
    const key = this.#refusedKey(record.operationId)
    const refusal: LogRefusal = {
      operationId: record.operationId,
      opId: state.factId,
      domain: record.domain,
      updates: decodeLogWire(record.updates) as LogRefusal['updates'],
      code: state.code,
      ...(state.lacks === undefined ? {} : { lacks: state.lacks }),
      ...(state.reason !== undefined ? { reason: state.reason } : {}),
      late,
      final: state.final,
      rebased: record.attempts.filter(id => id !== state.factId),
      authorTimeMs: record.authorTimeMs,
    }
    const { claim: _claim, ...own } = record, bytes = encode({ ...refusal, own } satisfies StoredRefusal)
    const before = await store.get(key)
    if (same(before, bytes)) return
    // Recorded once, by the tab whose write of it holds; a changed record (final now) says nothing new
    const created = store.compareAndSwap !== undefined ? await store.compareAndSwap(key, before, bytes) : (await store.put(key, bytes), true)
    if (created && before === null && !this.#reported.has(record.operationId)) {
      this.#reported.add(record.operationId)
      this.#emit(refusal)
    }
  }

  /** Operations whose refusal this session announced (an acknowledged one is not announced again). */
  readonly #reported = new Set<string>()

  async #withdraw(record: OwnWriteRecord): Promise<void> {
    const store = this.#access.store
    const key = this.#refusedKey(record.operationId)
    const before = await store.get(key)
    if (before === null) return
    if (store.delete === undefined) throw new Error('OWN_WRITES_STORE_UNDELETABLE')
    await store.delete(key)
    this.#reported.delete(record.operationId)
    this.#emit({ ...refusalIn(before), withdrawn: true })
  }

  #emit(refusal: LogRefusal): void {
    for (const l of this.#listeners) {
      try {
        l(refusal)
      } catch {
        // A listener's failure is its own
      }
    }
  }
}
