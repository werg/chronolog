/**
 * The peer fabric's fact protocol: what two members of a page log exchange over a link's reliable
 * `facts` lane (`log-peer-mesh.ts` runs one per link).
 *
 * On open, for each application domain both sides may read, the two reconcile two sets with
 * Negentropy: the receipted facts, keyed `(receivedAtMs, inner fact id)` of the earliest notary
 * receipt each holds, and the facts each knows without a receipt, keyed `(authorTime, fact id)`.
 * Negentropy, not a receipt cursor: links push facts as they happen, so what a member holds is not
 * a prefix of the service's order (it can hold later entries and miss earlier ones), and a
 * checkpoint start leaves no prefix at all; Negentropy finds the exact difference in
 * O(difference · log n) rounds whatever the holdings look like. Each side then sends what the
 * other lacks (`entries`, `facts`, `envelopes`) and asks for what it lacks (`want`).
 *
 * After that, each side pushes new facts as they arrive (its own writes, its own receipts, and what
 * other links gave it), at most once per link and fact.
 *
 * Nothing from a peer is trusted: receipted entries go through the same check as a service pull
 * (`validReceiptedEntry` against the genesis-pinned notary key), unreceipted public facts need
 * their author's signature, private facts travel only as envelopes (ciphertext) and are opened
 * with the group's key. A member sends a domain only to a peer the log lets read it (a private
 * domain only to holders of its key group). Finality still comes from the service's watermark.
 *
 * Wire: each message is `encodeLogWire` JSON, `{ v: 1, t, ... }`, at most `PEER_FACT_MAX_MESSAGE_BYTES`.
 */
import { NegentropyReconciler, type EncryptedFactEnvelope, type NegentropyMessage, type SignedFact } from '@chronolog/kernel'
import type { PeerFrameLane } from '@chronolog/records'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import type { LogSession } from './log-session.js'
import type { StoredLogEntry } from './log-session-types.js'

export const PEER_FACT_PROTOCOL_VERSION = 1
/** Largest message on the lane (below the framed lane's 1 MiB + 64 KiB frame bound). */
export const PEER_FACT_MAX_MESSAGE_BYTES = 1_048_576
/** Batch bounds for one `entries` / `facts` / `envelopes` message. */
const BATCH_ITEMS = 256
const BATCH_BYTES = 512 * 1024
const MAX_WANT_IDS = 4096
const MAX_PRESENCE_FRAMES = 512
const MAX_DOMAIN_CHARS = 128
/** Rounds one reconciliation runs at most; the next link open continues past it. */
const MAX_ROUNDS = 64
const FACT_ID = /^[0-9a-f]{64}$/u

type FactSet = 'r' | 'u'
export type PeerFactMessage =
  /** A Negentropy round; `m: null` ends the reconciliation (the sender found nothing more to compare). */
  | { readonly v: 1; readonly t: 'neg'; readonly d: string; readonly s: FactSet; readonly m: NegentropyMessage | null; readonly round: number }
  | { readonly v: 1; readonly t: 'want'; readonly d: string; readonly s: FactSet; readonly ids: readonly string[] }
  | { readonly v: 1; readonly t: 'entries'; readonly d: string; readonly entries: readonly StoredLogEntry[] }
  | { readonly v: 1; readonly t: 'facts'; readonly d: string; readonly facts: readonly SignedFact[] }
  | { readonly v: 1; readonly t: 'envelopes'; readonly d: string; readonly envelopes: readonly EncryptedFactEnvelope[] }
  | { readonly v: 1; readonly t: 'presence'; readonly frames: readonly Uint8Array[] }

/** Thrown for a message that breaks the protocol: the link is closed. */
export class PeerFactProtocolError extends Error {
  constructor(readonly code: string) { super(code); this.name = 'PeerFactProtocolError' }
}

function fail(code: string): never { throw new PeerFactProtocolError(code) }

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

/** Decode and shape-check one message (content is checked again on ingest). */
export function decodePeerFactMessage(bytes: Uint8Array): PeerFactMessage {
  if (bytes.byteLength > PEER_FACT_MAX_MESSAGE_BYTES) fail('PEER_FACT_MESSAGE_TOO_LARGE')
  let value: unknown
  try { value = decodeLogWire(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) } catch { fail('PEER_FACT_MESSAGE_MALFORMED') }
  if (!isRecord(value) || value.v !== PEER_FACT_PROTOCOL_VERSION || typeof value.t !== 'string') fail('PEER_FACT_MESSAGE_MALFORMED')
  const domain = (): string => {
    if (typeof value.d !== 'string' || value.d.length === 0 || value.d.length > MAX_DOMAIN_CHARS) fail('PEER_FACT_DOMAIN_INVALID')
    return value.d
  }
  const list = (key: string, max: number): unknown[] => {
    const items = value[key]
    if (!Array.isArray(items) || items.length > max) fail('PEER_FACT_LIST_INVALID')
    return items
  }
  switch (value.t) {
    case 'neg': {
      const d = domain()
      if ((value.s !== 'r' && value.s !== 'u') || !(value.m === null || isRecord(value.m)) || !Number.isSafeInteger(value.round) || (value.round as number) < 0) fail('PEER_FACT_NEG_INVALID')
      return { v: 1, t: 'neg', d, s: value.s, m: value.m as unknown as NegentropyMessage | null, round: value.round as number }
    }
    case 'want': {
      const d = domain()
      if (value.s !== 'r' && value.s !== 'u') fail('PEER_FACT_WANT_INVALID')
      const ids = list('ids', MAX_WANT_IDS)
      if (!ids.every(id => typeof id === 'string' && FACT_ID.test(id))) fail('PEER_FACT_WANT_INVALID')
      return { v: 1, t: 'want', d, s: value.s, ids: ids as string[] }
    }
    case 'entries': {
      const d = domain()
      const entries = list('entries', BATCH_ITEMS)
      if (!entries.every(isRecord)) fail('PEER_FACT_ENTRY_INVALID')
      return { v: 1, t: 'entries', d, entries: entries as unknown as StoredLogEntry[] }
    }
    case 'facts': {
      const d = domain()
      const facts = list('facts', BATCH_ITEMS)
      if (!facts.every(isRecord)) fail('PEER_FACT_FACT_INVALID')
      return { v: 1, t: 'facts', d, facts: facts as unknown as SignedFact[] }
    }
    case 'envelopes': {
      const d = domain()
      const envelopes = list('envelopes', BATCH_ITEMS)
      if (!envelopes.every(isRecord)) fail('PEER_FACT_ENVELOPE_INVALID')
      return { v: 1, t: 'envelopes', d, envelopes: envelopes as unknown as EncryptedFactEnvelope[] }
    }
    case 'presence': {
      const frames = list('frames', MAX_PRESENCE_FRAMES)
      if (!frames.every(f => f instanceof Uint8Array)) fail('PEER_FACT_PRESENCE_INVALID')
      return { v: 1, t: 'presence', frames }
    }
    default:
      return fail('PEER_FACT_MESSAGE_UNKNOWN')
  }
}

export function encodePeerFactMessage(message: PeerFactMessage): Uint8Array {
  const bytes = new TextEncoder().encode(encodeLogWire(message))
  if (bytes.byteLength > PEER_FACT_MAX_MESSAGE_BYTES) fail('PEER_FACT_MESSAGE_TOO_LARGE')
  return bytes
}

/** Counters of one link's fact traffic. */
export interface PeerFactStats {
  readonly sentMessages: number
  readonly receivedMessages: number
  /** Facts (receipted or not) the peer gave this device that were new to it. */
  readonly factsReceived: number
  /** Facts this device sent the peer. */
  readonly factsSent: number
  /** Entries or facts the peer sent that failed validation. */
  readonly rejected: number
}

export interface PeerFactLinkOptions {
  readonly session: LogSession
  readonly lane: Pick<PeerFrameLane, 'send' | 'frames'>
  /** Whether the peer may be sent this domain (a private domain only to holders of its key group). */
  readonly peerMayRead: (domain: string) => boolean
  /** Whether this device reads the domain (a private one: it holds the group's key). */
  readonly selfReads: (domain: string) => boolean
  /** The lower key of the pair starts each reconciliation. */
  readonly initiator: boolean
  readonly signal: AbortSignal
  /** Signed presence frames the peer sent on open. */
  readonly onPresence?: (frames: readonly Uint8Array[]) => void
  /** A protocol violation or invalid fact: the caller closes the link. */
  readonly onViolation?: (error: Error) => void
}

/**
 * One link's fact protocol. `start()` reads the lane and begins reconciling; `push()` sends new
 * facts; `settled()` resolves once no reconciliation or send is outstanding.
 */
export class PeerFactLink {
  readonly #o: PeerFactLinkOptions
  /** What the peer holds as far as this device knows: `r:<id>` receipted, `u:<id>` any. */
  readonly #peerHas = new Set<string>()
  readonly #reconcilers = new Map<string, NegentropyReconciler>()
  #sendTail: Promise<void> = Promise.resolve()
  #pending = 0
  readonly #idle = new Set<() => void>()
  #sentMessages = 0
  #receivedMessages = 0
  #factsReceived = 0
  #factsSent = 0
  #rejected = 0
  #closed = false

  constructor(options: PeerFactLinkOptions) {
    this.#o = options
    options.signal.addEventListener('abort', () => { this.#closed = true; this.#wakeIdle() }, { once: true })
  }

  get stats(): PeerFactStats {
    return { sentMessages: this.#sentMessages, receivedMessages: this.#receivedMessages, factsReceived: this.#factsReceived, factsSent: this.#factsSent, rejected: this.#rejected }
  }

  /** Domains both sides of the link read. */
  #shared(): string[] {
    const out: string[] = []
    for (const spec of this.#o.session.peerDomains()) {
      if (this.#o.selfReads(spec.domain) && this.#o.peerMayRead(spec.domain)) out.push(spec.domain)
    }
    return out
  }

  /** Read the lane, and (the initiator) reconcile every shared domain. */
  start(): void {
    void this.#read()
    if (this.#o.initiator) for (const domain of this.#shared()) this.reconcile(domain)
  }

  /** Start reconciling `domain` (the initiator calls it on open; either side may call it again). */
  reconcile(domain: string): void {
    if (!this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    for (const set of ['r', 'u'] as const) {
      const rec = new NegentropyReconciler(set === 'r' ? this.#o.session.peerReceiptedItems(domain) : this.#o.session.peerUnreceiptedItems(domain))
      this.#reconcilers.set(`${set}:${domain}`, rec)
      this.#send({ v: 1, t: 'neg', d: domain, s: set, m: rec.initiate(), round: 0 })
    }
  }

  /** Send the peer facts it is not known to hold (receipted entries, or unreceipted facts / envelopes). */
  push(domain: string, factIds: readonly string[], receipted: boolean): void {
    if (this.#closed || !this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    const ids = factIds.filter(id => !this.#peerHas.has(`r:${id}`) && (receipted || !this.#peerHas.has(`u:${id}`)))
    if (ids.length === 0) return
    void this.#sendFacts(domain, receipted ? 'r' : 'u', ids)
  }

  /** Send signed presence frames (on open: the current set). */
  sendPresence(frames: readonly Uint8Array[]): void {
    for (let at = 0; at < frames.length; at += MAX_PRESENCE_FRAMES) this.#send({ v: 1, t: 'presence', frames: frames.slice(at, at + MAX_PRESENCE_FRAMES) })
  }

  /** Whether a reconciliation, ingest or send is outstanding. */
  get busy(): boolean {
    return !this.#closed && (this.#pending > 0 || this.#reconcilers.size > 0)
  }

  /** Resolves when nothing is being reconciled, ingested or sent. */
  settled(): Promise<void> {
    if (this.#pending === 0 && this.#reconcilers.size === 0) return Promise.resolve()
    return new Promise(resolve => { this.#idle.add(resolve) })
  }

  #wakeIdle(): void {
    if (!this.#closed && (this.#pending > 0 || this.#reconcilers.size > 0)) return
    for (const w of [...this.#idle]) w()
    this.#idle.clear()
  }

  #track<T>(work: Promise<T>): Promise<T> {
    this.#pending += 1
    return work.finally(() => { this.#pending -= 1; this.#wakeIdle() })
  }

  #send(message: PeerFactMessage): void {
    if (this.#closed) return
    let bytes: Uint8Array
    try { bytes = encodePeerFactMessage(message) } catch { return }
    this.#sendTail = this.#track(this.#sendTail.then(async () => {
      if (this.#closed) return
      await this.#o.lane.send(bytes, { signal: this.#o.signal })
      this.#sentMessages += 1
    })).catch(() => undefined)
  }

  async #sendFacts(domain: string, set: FactSet, ids: readonly string[]): Promise<void> {
    await this.#track((async () => {
      const session = this.#o.session
      if (set === 'r') {
        const held = session.peerReceiptedEntries(domain, ids)
        for (const { factId } of held) { this.#peerHas.add(`r:${factId}`); this.#peerHas.add(`u:${factId}`) }
        const entries = held.map(h => h.entry)
        this.#factsSent += entries.length
        for (const batch of batches(entries)) this.#send({ v: 1, t: 'entries', d: domain, entries: batch })
        return
      }
      const { facts, envelopes } = await session.peerUnreceiptedFacts(domain, ids)
      for (const id of ids) this.#peerHas.add(`u:${id}`)
      this.#factsSent += facts.length + envelopes.length
      for (const batch of batches(facts)) this.#send({ v: 1, t: 'facts', d: domain, facts: batch })
      for (const batch of batches(envelopes)) this.#send({ v: 1, t: 'envelopes', d: domain, envelopes: batch })
    })())
  }

  async #read(): Promise<void> {
    try {
      for await (const bytes of this.#o.lane.frames(this.#o.signal)) {
        this.#receivedMessages += 1
        const message = decodePeerFactMessage(bytes)
        await this.#track(this.#handle(message))
      }
    } catch (error) {
      if (!this.#closed && !this.#o.signal.aborted) this.#o.onViolation?.(error instanceof Error ? error : new Error(String(error)))
    } finally {
      this.#closed = true
      this.#reconcilers.clear()
      this.#wakeIdle()
    }
  }

  /** A domain the peer may legitimately send here: one this device reads that the log lets the peer read. */
  #accepts(domain: string): boolean {
    return this.#o.session.peerDomain(domain) !== undefined && this.#o.selfReads(domain) && this.#o.peerMayRead(domain)
  }

  async #handle(message: PeerFactMessage): Promise<void> {
    const session = this.#o.session
    switch (message.t) {
      case 'presence':
        this.#o.onPresence?.(message.frames)
        return
      case 'neg': {
        if (!this.#accepts(message.d)) return
        const key = `${message.s}:${message.d}`
        if (message.m === null) {
          this.#reconcilers.delete(key)
          return
        }
        let rec = this.#reconcilers.get(key)
        if (rec === undefined || message.round === 0) {
          // The peer started this reconciliation: answer from this device's set as it is now
          rec = new NegentropyReconciler(message.s === 'r' ? session.peerReceiptedItems(message.d) : session.peerUnreceiptedItems(message.d))
          this.#reconcilers.set(key, rec)
        }
        let result: ReturnType<NegentropyReconciler['reconcile']>
        try { result = rec.reconcile(message.m) } catch { fail('PEER_FACT_NEG_INVALID') }
        if (result.haveIds.length > 0) await this.#sendFacts(message.d, message.s, result.haveIds)
        for (let at = 0; at < result.needIds.length; at += MAX_WANT_IDS) {
          this.#send({ v: 1, t: 'want', d: message.d, s: message.s, ids: result.needIds.slice(at, at + MAX_WANT_IDS) })
        }
        if (result.nextMessage === null || message.round + 1 >= MAX_ROUNDS) {
          // Done (or out of rounds: the next link open continues): tell the peer, which holds its side open
          this.#reconcilers.delete(key)
          this.#send({ v: 1, t: 'neg', d: message.d, s: message.s, m: null, round: message.round + 1 })
        } else {
          this.#send({ v: 1, t: 'neg', d: message.d, s: message.s, m: result.nextMessage, round: message.round + 1 })
        }
        return
      }
      case 'want':
        if (!this.#accepts(message.d)) return
        for (const id of message.ids) this.#peerHas.delete(message.s === 'r' ? `r:${id}` : `u:${id}`)
        await this.#sendFacts(message.d, message.s, message.ids)
        return
      case 'entries': {
        if (!this.#accepts(message.d)) return
        const result = await session.ingestPeerEntries(message.d, message.entries)
        for (const id of result.accepted) { this.#peerHas.add(`r:${id}`); this.#peerHas.add(`u:${id}`) }
        this.#factsReceived += result.added.length
        this.#reject(result.rejected)
        return
      }
      case 'facts': {
        if (!this.#accepts(message.d)) return
        const result = await session.ingestPeerFacts(message.d, message.facts)
        for (const id of result.accepted) this.#peerHas.add(`u:${id}`)
        this.#factsReceived += result.added.length
        this.#reject(result.rejected)
        return
      }
      case 'envelopes': {
        if (!this.#accepts(message.d)) return
        const result = await session.ingestPeerEnvelopes(message.d, message.envelopes)
        for (const id of result.accepted) this.#peerHas.add(`u:${id}`)
        this.#factsReceived += result.added.length
        this.#reject(result.rejected)
        return
      }
    }
  }

  #reject(count: number): void {
    if (count === 0) return
    this.#rejected += count
    fail('PEER_FACT_INVALID')
  }
}

function batches<T>(items: readonly T[]): T[][] {
  const out: T[][] = []
  let current: T[] = []
  let bytes = 0
  for (const item of items) {
    const size = encodeLogWire(item).length
    if (current.length > 0 && (current.length >= BATCH_ITEMS || bytes + size > BATCH_BYTES)) {
      out.push(current)
      current = []
      bytes = 0
    }
    current.push(item)
    bytes += size
  }
  if (current.length > 0) out.push(current)
  return out
}

/**
 * Reconcile two sessions in one process over the fact protocol (an in-memory lane pair), as two
 * linked members would: each ends holding the facts of every domain both read. Tests and tools.
 */
export async function reconcilePeerSessions(a: LogSession, b: LogSession, options: { readonly signal?: AbortSignal } = {}): Promise<{ readonly a: PeerFactStats; readonly b: PeerFactStats }> {
  const [left, right] = memoryFrameLanePair()
  const stop = new AbortController()
  const signal = options.signal === undefined ? stop.signal : AbortSignal.any([stop.signal, options.signal])
  const reads = (session: LogSession) => (domain: string) => {
    const spec = session.peerDomain(domain)
    return spec !== undefined && (spec.label === 'public' || session.getGroupKey(spec.label) !== null)
  }
  const aLower = a.identity.publicKeyHex < b.identity.publicKeyHex
  const la = new PeerFactLink({ session: a, lane: left, peerMayRead: reads(b), selfReads: reads(a), initiator: aLower, signal })
  const lb = new PeerFactLink({ session: b, lane: right, peerMayRead: reads(a), selfReads: reads(b), initiator: !aLower, signal })
  la.start()
  lb.start()
  try {
    // Settled on both sides with nothing in flight between them
    for (;;) {
      await Promise.all([la.settled(), lb.settled()])
      await new Promise(resolve => setTimeout(resolve, 0))
      if (!la.busy && !lb.busy && left.queued() + right.queued() === 0) break
    }
    return { a: la.stats, b: lb.stats }
  } finally {
    stop.abort()
  }
}

/** Two ends of an in-memory reliable lane (tests: a peer speaking the fact protocol by hand). */
export function memoryFrameLanePair(): [MemoryLane, MemoryLane] {
  const a = new MemoryLane()
  const b = new MemoryLane()
  a.remote = b
  b.remote = a
  return [a, b]
}

class MemoryLane implements Pick<PeerFrameLane, 'send' | 'frames'> {
  remote: MemoryLane | null = null
  readonly #queue: Uint8Array[] = []
  #wake: (() => void) | null = null
  queued(): number { return this.#queue.length }
  send(frame: Uint8Array): Promise<void> {
    const remote = this.remote!
    remote.#queue.push(frame.slice())
    remote.#wake?.()
    return Promise.resolve()
  }

  async *frames(signal?: AbortSignal): AsyncIterable<Uint8Array> {
    const stop = () => this.#wake?.()
    signal?.addEventListener('abort', stop, { once: true })
    try {
      for (;;) {
        if (signal?.aborted === true) return
        const next = this.#queue.shift()
        if (next !== undefined) { yield next; continue }
        await new Promise<void>(resolve => { this.#wake = resolve })
        this.#wake = null
      }
    } finally { signal?.removeEventListener('abort', stop) }
  }
}
