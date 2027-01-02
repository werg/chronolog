import { guestMaySignal, isBannedSigner, type SignedInGuest } from './authority-credentials.js'
import type { SignedHostRequest } from './authority-fold.js'
import { domainLabel } from './domain-records.js'
import { keysBeside, type WholeKey } from './log-keys.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceSignalListeners } from './log-service-signal-listeners.js'
import { type HostLogState, idOf } from './log-service-state.js'
import { domainRecordOf, isOpen } from './log-session-genesis.js'
import { LogStoreKeys } from './log-session-storage.js'
import type { RelayedSignal } from './log-session-types.js'
import { REQUEST_FRESHNESS_MS } from './log-session-wire-limits.js'
import { LOG_PRESENCE_TOPIC, LOG_VOTES_TOPIC } from './log-signal-constants.js'
import { atReceiverClock, checkLogSignalFrame, checkSignalChain, decodeLogSignalFrame, decodePresenceTick, isPresenceTick, LogSignalAuthorUnknownError, type LogSignalFrame, type PresenceTick, signalClockOffset } from './log-signal-frame.js'
import { decodeTagMail, isTagMail } from './tag-mail.js'
import { bytesToHex, hexToBytes, isPrincipalId, type PrincipalId, ROOT_TOPIC } from '@chronolog/canonical'

interface SignalRing {
  readonly id: string
  seq: number
  readonly items: RelayedSignal[]
  readonly nonces: Map<string, number>
  /** Presence chains anchored through this relay, by `keyId:session` (in memory, like the ring). */
  readonly chains: Map<string, RelayedChain>
}

interface RelayedChain {
  readonly author: PrincipalId
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly steps: number
  readonly stepMs: number
  step: number
  value: Uint8Array
}

/** Presence chains a log's relay follows at once (the oldest gives way). */
const SIGNAL_CHAINS_MAX = 4096

/** Signals a log's relay holds at most, and for how long. */
export const SIGNAL_RING_SIZE = 512

export const SIGNAL_TTL_MS = 120_000

/** What `ServiceSignalRelay` works with. */
export interface ServiceSignalRelayParts {
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'allows_' | 'isSuspended_' | 'requestProblem_'>
  readonly keys: Pick<ServiceKeys, 'keysOf_' | 'knownKey_' | 'rememberKey_'>
  readonly listeners: Pick<ServiceSignalListeners, 'emitSignal_'>
  readonly logs: Pick<ServiceLogs, 'getLog_'>
}

/** Live signals: ephemeral messages between a log's readers, relayed and never stored. */
export class ServiceSignalRelay {
  readonly #parts: ServiceSignalRelayParts
  readonly #calls: ServiceCallQueue
  readonly #signalRings = new Map<string, SignalRing>()

  constructor(parts: ServiceSignalRelayParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  ring_(logId: string): SignalRing {
    let ring = this.#signalRings.get(logId)
    if (ring === undefined) {
      ring = { id: bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8))), seq: 0, items: [], nonces: new Map(), chains: new Map() }
      this.#signalRings.set(logId, ring)
    }
    const cutoff = this.#parts.now() - SIGNAL_TTL_MS
    while (ring.items.length > 0 && (ring.items.length > SIGNAL_RING_SIZE || ring.items[0]!.sentAtMs < cutoff)) ring.items.shift()
    for (const [nonce, at] of ring.nonces) if (at < this.#parts.now() - REQUEST_FRESHNESS_MS) ring.nonces.delete(nonce)
    for (const [key, chain] of ring.chains) if (chain.expiresAtMs <= this.#parts.now()) ring.chains.delete(key)
    return ring
  }

  /**
   * Readers use signals. On a log whose signal domain is public, anyone no ban holds back
   * (`isBannedSigner`) may listen, and such a guest may send where guests may write: anyone where anyone may, or a signed-in guest within the window of the sign-in its
   * accepted facts carried (`guestMaySignal`).
   */
  async canUseSignals_(log: HostLogState, principalHex: PrincipalId, action: 'signal' | 'signal_poll'): Promise<boolean> {
    if (action === 'signal_poll' || !this.hearsSignals_(log, principalHex) || this.#parts.callers.allows_(log, principalHex, 'read', log.genesis.logId)) return this.hearsSignals_(log, principalHex)
    const held = await this.#calls.get_<SignedInGuest>(EntryKeys.signedInGuest(log.genesis.logId, principalHex))
    return guestMaySignal(log.authority, principalHex, held, this.#parts.now())
  }

  hearsSignals_(log: HostLogState, principalHex: PrincipalId): boolean {
    return !this.#parts.callers.isSuspended_(log, principalHex) && (this.#parts.callers.allows_(log, principalHex, 'read', log.genesis.logId) ||
      // A ban comes before any guest rule, `@anyone` included
      (domainLabel(domainRecordOf(log.authority.began, ROOT_TOPIC)) === 'public' && !isBannedSigner(log.authority, principalHex)))
  }

  /** A signed request to the relay: fresh, not replayed (nonces kept in memory only), and the signer may use signals. */
  async #checkSignalRequest(request: SignedHostRequest, action: 'signal_poll'): Promise<{ readonly signerHex: PrincipalId; readonly ring: SignalRing }> {
    if (request === null || typeof request !== 'object' || request.action !== action) throw new Error('SIGNAL_REQUEST_INVALID')
    const log = await this.#parts.logs.getLog_(request.logId)
    if (this.#parts.callers.requestProblem_(request, action, log.genesis.logId) !== null) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!Number.isFinite(request.issuedAtMs) || Math.abs(this.#parts.now() - request.issuedAtMs) > REQUEST_FRESHNESS_MS) throw new Error(`SIGNAL_REQUEST_STALE:${this.#parts.now()}`)
    const signerHex = idOf(request.signer)
    if (!await this.canUseSignals_(log, signerHex, action)) throw new Error('SIGNAL_UNAUTHORIZED')
    const ring = this.ring_(request.logId)
    const nonceKey = `${signerHex}:${request.nonce}`
    if (ring.nonces.has(nonceKey)) throw new Error('SIGNAL_REQUEST_REPLAYED')
    ring.nonces.set(nonceKey, request.issuedAtMs)
    return { signerHex, ring }
  }

  /**
   * Relay a signed signal frame (`log-signal-frame.ts`) to the log's other readers (or to one,
   * `to`: its key id). The frame authenticates the request: it is signed by its author (named by key
   * id: `SIGNAL_AUTHOR_UNKNOWN` when that key isn't here) and bound to this log, its topic, its
   * recipient, a per-session sequence and its issue time, so the sender signs once rather than a
   * frame and a request around it. Replays inside the freshness window are refused.
   */
  async relaySignalFrame(logId: string, frame: Uint8Array, to: string | null = null, keys: readonly WholeKey[] = []): Promise<{ readonly ring: string; readonly seq: number }> {
    if (isTagMail(frame)) return this.#relayTagMail(logId, frame, to)
    const { author, topic, ring, beside } = await this.#calls.run_(async (): Promise<{ author: PrincipalId; topic: string; ring: SignalRing; beside?: Uint8Array | undefined }> => {
      const log = await this.#parts.logs.getLog_(logId)
      if (isPresenceTick(frame)) return this.#checkPresenceTick(log, frame, to)
      // On a private log no answer tells a stranger which it was, a frame under a wrong name or one that names nobody here
      if (!Array.isArray(keys) || keys.length > 1) throw new Error('SIGNAL_REQUEST_INVALID')
      let f: LogSignalFrame, keyOf = keysBeside(keys)
      const sentKey = (id: PrincipalId) => keysBeside(keys)(id)
      for (let looked = false; ; looked = true) {
        try { f = checkLogSignalFrame(decodeLogSignalFrame(frame, logId, keyOf)); break } catch (error) {
          if (!(error instanceof LogSignalAuthorUnknownError)) throw new Error(isOpen(log.genesis) ? 'SIGNAL_REQUEST_INVALID' : 'SIGNAL_AUTHOR_UNKNOWN', { cause: error })
          const known = looked ? undefined : (await this.#parts.keys.keysOf_(logId, [error.keyId])).get(error.keyId)
          if (known === undefined) throw new Error('SIGNAL_AUTHOR_UNKNOWN', { cause: error })
          keyOf = () => known.key
        }
      }
      if (!await this.canUseSignals_(log, f.author, 'signal')) throw new Error('SIGNAL_UNAUTHORIZED')
      // Read on this service's clock as a member reads it (`signalClockOffset`): a sender whose clock
      // is off by up to the request freshness is relayed, an old frame is not
      const offset = signalClockOffset(f, this.#parts.now())
      if (offset === null) throw new Error(`SIGNAL_REQUEST_STALE:${this.#parts.now()}`)
      // An addressed frame goes to the one it names; a group frame may be handed to any one member
      if (to !== null && (!isPrincipalId(to) || !await this.canUseSignals_(log, to, 'signal_poll')) || (f.to !== null && f.to !== to)) throw new Error('SIGNAL_RECIPIENT_INVALID')
      // Only now: a stranger's keys would push out those that are needed
      const place = LogStoreKeys.key(logId, f.author), key = sentKey(f.author)
      if (key !== null && this.#parts.keys.knownKey_(place) === undefined) this.#parts.keys.rememberKey_(place, { key, first: null, stored: false })
      const ring = this.ring_(logId)
      const replayKey = `frame:${f.id}`
      if (ring.nonces.has(replayKey)) throw new Error('SIGNAL_REQUEST_REPLAYED')
      ring.nonces.set(replayKey, f.issuedAtMs)
      // A presence frame that anchors a hash chain: its ticks are checked against it from now on
      if (f.chain !== undefined) {
        if (ring.chains.size >= SIGNAL_CHAINS_MAX) ring.chains.delete(ring.chains.keys().next().value!)
        const key = `${f.author}:${f.session}`
        ring.chains.delete(key)
        const local = atReceiverClock(f, offset)
        ring.chains.set(key, { author: f.author, issuedAtMs: local.issuedAtMs, expiresAtMs: local.expiresAtMs, steps: f.chain.steps, stepMs: f.chain.stepMs, step: 0, value: hexToBytes(f.chain.head) })
      }
      // Held here alone (a guest that only sends live signals): a host may answer `keys` with another
      // service than the one that relays, so the listeners get the key with the frame
      const held = this.#parts.keys.knownKey_(place)
      return { author: f.author, topic: f.topic, ring, beside: held?.stored === false ? held.key : undefined }
    })
    ring.seq += 1
    // The frame names its author, and nobody trusts these fields
    ring.items.push({ seq: ring.seq, from: author, to, topic, payload: { f: frame, ...(beside === undefined ? {} : { k: beside }) }, sentAtMs: this.#parts.now() })
    if (ring.items.length > SIGNAL_RING_SIZE) ring.items.shift()
    this.#parts.listeners.emitSignal_(logId, ring.items[ring.items.length - 1]!)
    return { ring: ring.id, seq: ring.seq }
  }

  /**
   * A presence tick (`encodePresenceTick`) relayed like a frame: unsigned, it is taken only for a
   * chain whose signed anchor this relay carried, at a step after the last it took, due within the
   * request freshness window, that hashes back to that step. A relay that lost the chain (it
   * restarted, or the anchor aged out) answers `SIGNAL_CHAIN_UNKNOWN` and the sender anchors anew.
   */
  async #checkPresenceTick(log: HostLogState, bytes: Uint8Array, to: string | null): Promise<{ readonly author: PrincipalId; readonly topic: string; readonly ring: SignalRing }> {
    let tick: PresenceTick
    try { tick = decodePresenceTick(bytes, log.genesis.logId) } catch (error) { throw new Error('SIGNAL_REQUEST_INVALID', { cause: error }) }
    if (to !== null) throw new Error('SIGNAL_RECIPIENT_INVALID')
    const ring = this.ring_(log.genesis.logId)
    return { author: await this.#onChain(log, ring, tick.authorKeyId, tick, true), topic: LOG_PRESENCE_TOPIC, ring }
  }

  /** The author of an unsigned frame, by the next step of the chain it anchored here. `dated`: a step has its time. */
  async #onChain(log: HostLogState, ring: SignalRing, by: PrincipalId, { session, step, value }: { readonly session: string; readonly step: number; readonly value: Uint8Array }, dated: boolean): Promise<PrincipalId> {
    const chain = ring.chains.get(`${by}:${session}`), now = this.#parts.now()
    if (chain === undefined || chain.expiresAtMs <= now || (chain.stepMs !== 0) !== dated) throw new Error('SIGNAL_CHAIN_UNKNOWN')
    if (step <= chain.step) throw new Error('SIGNAL_REQUEST_REPLAYED')
    if (step > chain.steps || (dated && Math.abs(now - (chain.issuedAtMs + step * chain.stepMs)) > REQUEST_FRESHNESS_MS)) throw new Error(`SIGNAL_REQUEST_STALE:${now}`)
    if (!checkSignalChain(chain.value, chain.step, value, step)) throw new Error('SIGNAL_REQUEST_INVALID')
    if (!await this.canUseSignals_(log, chain.author, 'signal')) throw new Error('SIGNAL_UNAUTHORIZED')
    chain.step = step
    chain.value = value
    return chain.author
  }

  /** Votes by tag, and halves of the keys for them (tag-mail.ts): each recipient who listens now gets its own part (`ServiceSignalListeners.#seenBy`), and none is kept. */
  async #relayTagMail(logId: string, bytes: Uint8Array, to: string | null): Promise<{ readonly ring: string; readonly seq: number }> {
    const { ring, from, mail } = await this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId)
      if (to !== null) throw new Error('SIGNAL_RECIPIENT_INVALID')
      let frame: ReturnType<typeof decodeTagMail>
      try { frame = decodeTagMail(logId, bytes) } catch (error) { throw new Error('SIGNAL_REQUEST_INVALID', { cause: error }) }
      const ring = this.ring_(logId)
      return { ring, from: await this.#onChain(log, ring, frame.author, frame, false), mail: frame.mail }
    })
    this.#parts.listeners.emitSignal_(logId, { seq: ring.seq, from, to: null, topic: LOG_VOTES_TOPIC, payload: { m: mail }, sentAtMs: this.#parts.now() })
    return { ring: ring.id, seq: ring.seq }
  }

  /**
   * Operator: check a listener's signed `signal_poll` request (the first frame of a signal socket)
   * and answer the signals it has not seen. The host then pushes it the signals `signalListener`
   * reports that are addressed to it: not `from` it, and `to` none or it. `signerHex` is the
   * id of its key, for `canReadLog` too.
   */
  async authorizeSignalWatch(
    request: SignedHostRequest<{ readonly ring?: string | null; readonly after?: number }>,
  ): Promise<{ readonly signerHex: PrincipalId; readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }> {
    const { signerHex, ring } = await this.#calls.run_(() => this.#checkSignalRequest(request, 'signal_poll'))
    const body = (request.body ?? {}) as { ring?: unknown; after?: unknown }
    const after = body.ring === ring.id && typeof body.after === 'number' && Number.isSafeInteger(body.after) ? body.after : 0
    const signals = ring.items.filter(i => i.seq > after && i.from !== signerHex && (i.to === null || i.to === signerHex))
    return { signerHex, ring: ring.id, cursor: ring.seq, signals }
  }

  /** Operator: whether `principalHex` may still receive signals on `logId` (a host re-checks pushed listeners). */
  async canReadLog(logId: string, principalHex: PrincipalId): Promise<boolean> {
    return this.#calls.run_(async () => this.canUseSignals_(await this.#parts.logs.getLog_(logId), principalHex, 'signal_poll'))
  }
}

/** What of it is called on a `LogService`. */
export type ServiceSignalRelayCalls = Pick<ServiceSignalRelay, 'relaySignalFrame' | 'authorizeSignalWatch' | 'canReadLog'>
