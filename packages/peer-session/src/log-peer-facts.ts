/**
 * The peer fabric's fact protocol: what two members of a page log exchange over a link's reliable
 * `facts` lane (`log-peer-mesh.ts` runs one per link).
 *
 * On open, for each domain both sides may read (the authority domain included), the two reconcile
 * two sets with Negentropy: the facts each holds, keyed `(authorTime, fact id)`, and the anchor
 * statements each holds, keyed `(atMs, statement hash)`. Negentropy finds the exact difference in
 * O(difference · log n) rounds whatever the holdings look like. Each side then sends what the other
 * lacks (`facts`, `envelopes`, `anchors`) and asks for what it lacks (`want`).
 *
 * After that, each side pushes new facts and statements as they arrive (its own writes and
 * statements, and what other links gave it), at most once per link and item. A member who keys a
 * group hands the peer the lockboxes it sealed to it (`lockboxes`), so a member a link admitted
 * reads at once, with no service request.
 *
 * Program bodies (docs/SOVEREIGN_DOMAINS.md §4): a member asks a peer for a body a registry entry
 * names by ref (`body-want`); the peer answers with its bytes in chunks (`body`) or that it has none
 * (`body-none`). A peer serves only bodies its log's registry names and it holds itself (never one
 * it would fetch), within a byte budget per link; the asker checks the bytes against the ref before
 * anything uses them, and a wrong body is a violation.
 *
 * Nothing from a peer is trusted: public facts need their author's signature, private facts travel
 * only as envelopes (ciphertext) and are opened with the group's key, statements need their
 * signer's signature and chain. A member sends a domain only to a peer the log lets read it (a
 * private domain only to holders of its key group). Finality comes from the statements of the
 * domain's signers (docs/FINALITY.md), wherever they travel.
 *
 * Wire: each message is `encodeLogWire` JSON, `{ v: 2, t, ... }`, at most `PEER_FACT_MAX_MESSAGE_BYTES`.
 */
import { domainLabel } from './domain-records.js'
import { NegentropyReconciler, type EncryptedFactEnvelope, type NegentropyMessage, type SignedFact } from '@chronolog/kernel'
import type { PeerFrameLane } from '@chronolog/records'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import { programRef } from './program-bodies.js'
import type { LogSession } from './log-session.js'
import type { AnchorStatement } from './log-anchors.js'
import type { GroupLockbox } from './log-session-identity.js'

export const PEER_FACT_PROTOCOL_VERSION = 2
/** Largest message on the lane (below the framed lane's 1 MiB + 64 KiB frame bound). */
export const PEER_FACT_MAX_MESSAGE_BYTES = 1_048_576
/** Batch bounds for one `facts` / `envelopes` / `anchors` message. */
const BATCH_ITEMS = 256
const BATCH_BYTES = 512 * 1024
const MAX_WANT_IDS = 4096
const MAX_PRESENCE_FRAMES = 512
const MAX_DOMAIN_CHARS = 128
/** Rounds one reconciliation runs at most; the next link open continues past it. */
const MAX_ROUNDS = 64
const FACT_ID = /^[0-9a-f]{64}$/u
const BODY_REF = /^cas:sha256-[0-9a-f]{64}$/u
/** Largest program body a link carries (a pinned verifier or interpreter; the sequence verifier is ~1.5 MB). */
export const PEER_BODY_MAX_BYTES = 16 << 20
/** Bytes of a body per `body` message (base64 on the wire stays below the message bound). */
export const PEER_BODY_CHUNK_BYTES = 512 * 1024
/** Body bytes a link serves its peer per `PEER_BODY_WINDOW_MS`; past it the peer is told `body-none`. */
export const PEER_BODY_BUDGET_BYTES = 32 << 20
export const PEER_BODY_WINDOW_MS = 60_000
/** Bodies a link asks its peer for at once. */
const MAX_BODY_REQUESTS = 4
/** How long a link waits for a body before taking the peer's silence as `body-none`. */
export const PEER_BODY_TIMEOUT_MS = 10_000

/** `f`: facts; `a`: anchor statements. */
type ItemSet = 'f' | 'a'
export type PeerFactMessage =
  /** A Negentropy round; `m: null` ends the reconciliation (the sender found nothing more to compare). */
  | { readonly v: 2; readonly t: 'neg'; readonly d: string; readonly s: ItemSet; readonly m: NegentropyMessage | null; readonly round: number }
  | { readonly v: 2; readonly t: 'want'; readonly d: string; readonly s: ItemSet; readonly ids: readonly string[] }
  | { readonly v: 2; readonly t: 'facts'; readonly d: string; readonly facts: readonly SignedFact[] }
  | { readonly v: 2; readonly t: 'envelopes'; readonly d: string; readonly envelopes: readonly EncryptedFactEnvelope[] }
  | { readonly v: 2; readonly t: 'anchors'; readonly d: string; readonly statements: readonly AnchorStatement[] }
  | { readonly v: 2; readonly t: 'presence'; readonly frames: readonly Uint8Array[] }
  /** Ask for the program body `ref` names. */
  | { readonly v: 2; readonly t: 'body-want'; readonly ref: string }
  /** `bytes` of body `ref` from offset `at`, of `total` bytes in all. */
  | { readonly v: 2; readonly t: 'body'; readonly ref: string; readonly at: number; readonly total: number; readonly bytes: Uint8Array }
  /** The peer has no body `ref` to give (it holds none, the registry names none, or its budget is spent). */
  | { readonly v: 2; readonly t: 'body-none'; readonly ref: string }
  /** Group keys sealed to the receiving member (opened and checked against the log there). */
  | { readonly v: 2; readonly t: 'lockboxes'; readonly lockboxes: readonly GroupLockbox[] }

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
      if ((value.s !== 'f' && value.s !== 'a') || !(value.m === null || isRecord(value.m)) || !Number.isSafeInteger(value.round) || (value.round as number) < 0) fail('PEER_FACT_NEG_INVALID')
      return { v: 2, t: 'neg', d, s: value.s, m: value.m as unknown as NegentropyMessage | null, round: value.round as number }
    }
    case 'want': {
      const d = domain()
      if (value.s !== 'f' && value.s !== 'a') fail('PEER_FACT_WANT_INVALID')
      const ids = list('ids', MAX_WANT_IDS)
      if (!ids.every(id => typeof id === 'string' && FACT_ID.test(id))) fail('PEER_FACT_WANT_INVALID')
      return { v: 2, t: 'want', d, s: value.s, ids: ids as string[] }
    }
    case 'anchors': {
      const d = domain()
      const statements = list('statements', BATCH_ITEMS)
      if (!statements.every(isRecord)) fail('PEER_FACT_ANCHOR_INVALID')
      return { v: 2, t: 'anchors', d, statements: statements as unknown as AnchorStatement[] }
    }
    case 'facts': {
      const d = domain()
      const facts = list('facts', BATCH_ITEMS)
      if (!facts.every(isRecord)) fail('PEER_FACT_FACT_INVALID')
      return { v: 2, t: 'facts', d, facts: facts as unknown as SignedFact[] }
    }
    case 'envelopes': {
      const d = domain()
      const envelopes = list('envelopes', BATCH_ITEMS)
      if (!envelopes.every(isRecord)) fail('PEER_FACT_ENVELOPE_INVALID')
      return { v: 2, t: 'envelopes', d, envelopes: envelopes as unknown as EncryptedFactEnvelope[] }
    }
    case 'presence': {
      const frames = list('frames', MAX_PRESENCE_FRAMES)
      if (!frames.every(f => f instanceof Uint8Array)) fail('PEER_FACT_PRESENCE_INVALID')
      return { v: 2, t: 'presence', frames }
    }
    case 'body-want':
    case 'body-none':
      if (typeof value.ref !== 'string' || !BODY_REF.test(value.ref)) fail('PEER_FACT_BODY_INVALID')
      return { v: 2, t: value.t, ref: value.ref }
    case 'body': {
      const { ref, at, total, bytes } = value
      if (typeof ref !== 'string' || !BODY_REF.test(ref) || !(bytes instanceof Uint8Array) || !Number.isSafeInteger(at) || !Number.isSafeInteger(total)) fail('PEER_FACT_BODY_INVALID')
      const a = at as number, n = total as number
      if (n < 1 || n > PEER_BODY_MAX_BYTES || bytes.byteLength < 1 || bytes.byteLength > PEER_BODY_CHUNK_BYTES || a < 0 || a + bytes.byteLength > n) fail('PEER_FACT_BODY_INVALID')
      return { v: 2, t: 'body', ref, at: a, total: n, bytes }
    }
    case 'lockboxes': {
      const lockboxes = list('lockboxes', BATCH_ITEMS)
      if (!lockboxes.every(lb => isRecord(lb) && lb.encapsulatedKey instanceof Uint8Array && lb.ciphertext instanceof Uint8Array)) fail('PEER_FACT_LOCKBOX_INVALID')
      return { v: 2, t: 'lockboxes', lockboxes: lockboxes as unknown as GroupLockbox[] }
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
  /** Facts the peer gave this device that were new to it. */
  readonly factsReceived: number
  /** Facts this device sent the peer. */
  readonly factsSent: number
  /** Facts or statements the peer sent that failed validation. */
  readonly rejected: number
  /** Program body bytes this device served the peer, and took from it (checked against their refs). */
  readonly bodyBytesSent: number
  readonly bodyBytesReceived: number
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
  /** The clock of the body budget (default `Date.now`). */
  readonly now?: () => number
  /** Body bytes served per window (default `PEER_BODY_BUDGET_BYTES`). */
  readonly bodyBudgetBytes?: number
}

/** A body being received: its chunks in order, and who waits for it. */
interface BodyRequest {
  /**
   * Who waits for it: null once the asker gave up (another source won, or the peer was slow). The
   * peer still owes its answer, which is then taken and dropped (a later ask of the ref waits for it).
   */
  waiting: ((bytes: Uint8Array | null) => void) | null
  chunks: Uint8Array[]
  received: number
  total: number | null
}

/**
 * One link's fact protocol. `start()` reads the lane and begins reconciling; `push()` sends new
 * facts; `settled()` resolves once no reconciliation or send is outstanding.
 */
export class PeerFactLink {
  readonly #o: PeerFactLinkOptions
  /** What the peer holds as far as this device knows: `f:<fact id>`, `a:<statement hash>`. */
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
  readonly #bodies = new Map<string, BodyRequest>()
  #bodyBytesSent = 0
  #bodyBytesReceived = 0
  /** Body bytes served in the current budget window, and when it started. */
  #budgetUsed = 0
  #budgetSince = Number.NEGATIVE_INFINITY

  constructor(options: PeerFactLinkOptions) {
    this.#o = options
    options.signal.addEventListener('abort', () => { this.#closed = true; this.#endBodies(); this.#wakeIdle() }, { once: true })
  }

  get stats(): PeerFactStats {
    return {
      sentMessages: this.#sentMessages, receivedMessages: this.#receivedMessages, factsReceived: this.#factsReceived, factsSent: this.#factsSent,
      rejected: this.#rejected, bodyBytesSent: this.#bodyBytesSent, bodyBytesReceived: this.#bodyBytesReceived,
    }
  }

  /**
   * Ask the peer for the program body `ref` names: its bytes (checked against `ref`), or null at
   * once when the peer has none, the link closes, too many bodies are asked for, `signal` aborts (a
   * body arrived from elsewhere), or the peer stays silent `timeoutMs`. Never throws.
   */
  fetchBody(ref: string, options: { readonly timeoutMs?: number; readonly signal?: AbortSignal } = {}): Promise<Uint8Array | null> {
    const owed = this.#bodies.get(ref)
    if (this.#closed || options.signal?.aborted === true || !BODY_REF.test(ref) || (owed?.waiting ?? null) !== null) return Promise.resolve(null)
    if (owed === undefined && this.#bodies.size >= MAX_BODY_REQUESTS) return Promise.resolve(null)
    return new Promise<Uint8Array | null>(resolve => {
      const request: BodyRequest = owed ?? { waiting: null, chunks: [], received: 0, total: null }
      const giveUp = () => {
        if (request.waiting === finish) request.waiting = null
        finish(null)
      }
      const timer = setTimeout(giveUp, options.timeoutMs ?? PEER_BODY_TIMEOUT_MS)
      ;(timer as { unref?: () => void }).unref?.()
      options.signal?.addEventListener('abort', giveUp, { once: true })
      let done = false
      const finish = (bytes: Uint8Array | null) => {
        if (done) return
        done = true
        clearTimeout(timer)
        options.signal?.removeEventListener('abort', giveUp)
        resolve(bytes)
      }
      request.waiting = finish
      // An answer the peer still owes to an earlier ask serves this one
      if (owed === undefined) {
        this.#bodies.set(ref, request)
        this.#send({ v: 2, t: 'body-want', ref })
      }
    })
  }

  #endBodies(): void {
    const requests = [...this.#bodies.values()]
    this.#bodies.clear()
    for (const request of requests) request.waiting?.(null)
  }

  /** Domains both sides of the link read. */
  #shared(): string[] {
    const out: string[] = []
    for (const spec of this.#o.session.peerDomains()) {
      if (this.#o.selfReads(spec.domain) && this.#o.peerMayRead(spec.domain)) out.push(spec.domain)
    }
    return out
  }

  /** Read the lane, offer the peer as a source of program bodies, and (the initiator) reconcile every shared domain. */
  start(): void {
    const detach = this.#o.session.attachBodyPeer(this)
    this.#o.signal.addEventListener('abort', detach, { once: true })
    void this.#read().finally(detach)
    if (this.#o.initiator) for (const domain of this.#shared()) this.reconcile(domain)
  }

  /** Start reconciling `domain` (the initiator calls it on open; either side may call it again). */
  reconcile(domain: string): void {
    if (!this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    for (const set of ['f', 'a'] as const) {
      const rec = new NegentropyReconciler(this.#items(domain, set))
      this.#reconcilers.set(`${set}:${domain}`, rec)
      this.#send({ v: 2, t: 'neg', d: domain, s: set, m: rec.initiate(), round: 0 })
    }
  }

  #items(domain: string, set: ItemSet) {
    return set === 'f' ? this.#o.session.peerItems(domain) : this.#o.session.peerAnchorItems(domain)
  }

  /** Send the peer facts it is not known to hold (facts or envelopes). */
  push(domain: string, factIds: readonly string[]): void {
    if (this.#closed || !this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    const ids = factIds.filter(id => !this.#peerHas.has(`f:${id}`))
    if (ids.length === 0) return
    void this.#sendItems(domain, 'f', ids)
  }

  /** Send the peer the domain's anchor statements it is not known to hold. */
  pushAnchors(domain: string): void {
    if (this.#closed || !this.#o.selfReads(domain) || !this.#o.peerMayRead(domain)) return
    const ids = this.#o.session.peerAnchorItems(domain).map(i => i.id).filter(id => !this.#peerHas.has(`a:${id}`))
    if (ids.length === 0) return
    void this.#sendItems(domain, 'a', ids)
  }

  /** Hand the peer group keys sealed to it (the caller picks those whose recipient is the peer). */
  sendLockboxes(lockboxes: readonly GroupLockbox[]): void {
    if (this.#closed) return
    for (const batch of batches(lockboxes)) this.#send({ v: 2, t: 'lockboxes', lockboxes: batch })
  }

  /** Reconcile every domain both sides read again (this device just gained a group's key). */
  reconcileShared(): void {
    if (this.#closed) return
    for (const domain of this.#shared()) this.reconcile(domain)
  }

  /** Send signed presence frames (on open: the current set). */
  sendPresence(frames: readonly Uint8Array[]): void {
    for (let at = 0; at < frames.length; at += MAX_PRESENCE_FRAMES) this.#send({ v: 2, t: 'presence', frames: frames.slice(at, at + MAX_PRESENCE_FRAMES) })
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

  async #sendItems(domain: string, set: ItemSet, ids: readonly string[]): Promise<void> {
    await this.#track((async () => {
      const session = this.#o.session
      if (set === 'a') {
        const statements = session.peerAnchors(domain, ids)
        for (const id of ids) this.#peerHas.add(`a:${id}`)
        for (const batch of batches(statements)) this.#send({ v: 2, t: 'anchors', d: domain, statements: batch })
        return
      }
      const { facts, envelopes } = await session.peerFacts(domain, ids)
      for (const id of ids) this.#peerHas.add(`f:${id}`)
      this.#factsSent += facts.length + envelopes.length
      for (const batch of batches(facts)) this.#send({ v: 2, t: 'facts', d: domain, facts: batch })
      for (const batch of batches(envelopes)) this.#send({ v: 2, t: 'envelopes', d: domain, envelopes: batch })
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
      this.#endBodies()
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
      case 'body-want':
        await this.#serveBody(message.ref)
        return
      case 'body-none': {
        // An answer only to a body this device asked for
        const request = this.#bodies.get(message.ref)
        if (request === undefined) fail('PEER_FACT_BODY_UNASKED')
        this.#bodies.delete(message.ref)
        request.waiting?.(null)
        return
      }
      case 'body':
        this.#receiveBody(message)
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
          rec = new NegentropyReconciler(this.#items(message.d, message.s))
          this.#reconcilers.set(key, rec)
        }
        let result: ReturnType<NegentropyReconciler['reconcile']>
        try { result = rec.reconcile(message.m) } catch { fail('PEER_FACT_NEG_INVALID') }
        if (result.haveIds.length > 0) await this.#sendItems(message.d, message.s, result.haveIds)
        for (let at = 0; at < result.needIds.length; at += MAX_WANT_IDS) {
          this.#send({ v: 2, t: 'want', d: message.d, s: message.s, ids: result.needIds.slice(at, at + MAX_WANT_IDS) })
        }
        if (result.nextMessage === null || message.round + 1 >= MAX_ROUNDS) {
          // Done (or out of rounds: the next link open continues): tell the peer, which holds its side open
          this.#reconcilers.delete(key)
          this.#send({ v: 2, t: 'neg', d: message.d, s: message.s, m: null, round: message.round + 1 })
        } else {
          this.#send({ v: 2, t: 'neg', d: message.d, s: message.s, m: result.nextMessage, round: message.round + 1 })
        }
        return
      }
      case 'want':
        if (!this.#accepts(message.d)) return
        for (const id of message.ids) this.#peerHas.delete(`${message.s}:${id}`)
        await this.#sendItems(message.d, message.s, message.ids)
        return
      case 'anchors': {
        if (!this.#accepts(message.d)) return
        const result = await session.ingestPeerAnchors(message.d, message.statements)
        for (const id of result.accepted) this.#peerHas.add(`a:${id}`)
        this.#reject(result.rejected)
        return
      }
      case 'facts': {
        if (!this.#accepts(message.d)) return
        const result = await session.ingestPeerFacts(message.d, message.facts)
        for (const id of result.accepted) this.#peerHas.add(`f:${id}`)
        this.#factsReceived += result.added.length
        this.#reject(result.rejected)
        return
      }
      case 'envelopes': {
        if (!this.#accepts(message.d)) return
        const result = await session.ingestPeerEnvelopes(message.d, message.envelopes)
        for (const id of result.accepted) this.#peerHas.add(`f:${id}`)
        this.#factsReceived += result.added.length
        this.#reject(result.rejected)
        return
      }
      case 'lockboxes': {
        const result = await session.ingestPeerLockboxes(message.lockboxes)
        this.#reject(result.rejected)
        return
      }
    }
  }

  /** Serve body `ref` if the log's registry names it, this device holds it, and the budget allows. */
  async #serveBody(ref: string): Promise<void> {
    const bytes = await this.#o.session.peerProgramBody(ref)
    const now = (this.#o.now ?? Date.now)()
    if (now - this.#budgetSince >= PEER_BODY_WINDOW_MS) {
      this.#budgetSince = now
      this.#budgetUsed = 0
    }
    if (bytes === null || bytes.byteLength > PEER_BODY_MAX_BYTES || this.#budgetUsed + bytes.byteLength > (this.#o.bodyBudgetBytes ?? PEER_BODY_BUDGET_BYTES)) {
      this.#send({ v: 2, t: 'body-none', ref })
      return
    }
    this.#budgetUsed += bytes.byteLength
    this.#bodyBytesSent += bytes.byteLength
    for (let at = 0; at < bytes.byteLength; at += PEER_BODY_CHUNK_BYTES) {
      this.#send({ v: 2, t: 'body', ref, at, total: bytes.byteLength, bytes: bytes.subarray(at, at + PEER_BODY_CHUNK_BYTES) })
    }
  }

  /** A chunk of a body this device asked for, in order; the whole body must hash to its ref. */
  #receiveBody(message: Extract<PeerFactMessage, { readonly t: 'body' }>): void {
    const request = this.#bodies.get(message.ref)
    if (request === undefined) fail('PEER_FACT_BODY_UNASKED')
    if ((request.total !== null && request.total !== message.total) || message.at !== request.received) {
      this.#bodies.delete(message.ref)
      request.waiting?.(null)
      fail('PEER_FACT_BODY_INVALID')
    }
    request.total = message.total
    request.chunks.push(message.bytes)
    request.received += message.bytes.byteLength
    if (request.received < message.total) return
    this.#bodies.delete(message.ref)
    const bytes = new Uint8Array(message.total)
    let offset = 0
    for (const chunk of request.chunks) {
      bytes.set(chunk, offset)
      offset += chunk.byteLength
    }
    if (programRef(bytes) !== message.ref) {
      request.waiting?.(null)
      this.#rejected += 1
      fail('PEER_FACT_BODY_MISMATCH')
    }
    this.#bodyBytesReceived += bytes.byteLength
    request.waiting?.(bytes)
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
    return spec !== undefined && (domainLabel(spec) === 'public' || session.getGroupKey(domainLabel(spec)) !== null)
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
