import type { SignedHostRequest } from './authority-fold.js'
import { settlementOf } from './log-anchors.js'
import type { WholeKey } from './log-keys.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceEntries } from './log-service-entries.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import type { ServiceNotices } from './log-service-notices.js'
import type { ServiceStore } from './log-service-options.js'
import type { ServiceSignalListeners } from './log-service-signal-listeners.js'
import type { ServiceSignalRelay } from './log-service-signal-relay.js'
import { type HostLogState, idOf } from './log-service-state.js'
import type { ServiceVoter } from './log-service-voter.js'
import { domainRecordOf } from './log-session-genesis.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { decodeRecord, LogStoreKeys } from './log-session-storage.js'
import type { StoredLogEntry, SubmitEntryResult } from './log-session-types.js'
import { ENTRY_OFFER_SIGNAL, type EntryOffer, MAX_WANTED } from './log-session-wire-limits.js'
import { isSequencePolicy, sequenceMembers } from './settled-sequence.js'
import { SparedEntries } from './spared-entries.js'
import { bytesToHex, concatBytes, isPrincipalId, type PrincipalId, principalOf, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeAnyEntry } from '@chronolog/kernel'

/** What a `take_offers` request says: entries of `domain` go to the signal stream of `listener`, but for a while none that these callers hand in. */
export interface TakeOffersBody {
  readonly domain: string
  readonly listener: PrincipalId
  /** That stream is a new one: whoever heard that nobody can check an entry is told that somebody can again. */
  readonly opened?: boolean
  /** By the name an offer gave them (`EntryOffer.from`), and until when. */
  readonly notFrom?: readonly (readonly [from: string, untilMs: number])[]
}

interface EntryTaker { readonly listener: PrincipalId; readonly notFrom: readonly (readonly [string, number])[] }

/** Callers whose entries one voter doesn't want, at most. */
const MAX_NOT_FROM = 256

/** Entries of keys without a right that a service hands on in each window, of one caller and of all. */
export const HANDED_ON = { each: { entries: 120, bytes: 8 << 20 }, all: { entries: 1_200, bytes: 64 << 20 }, windowMs: 60_000 } as const

/** What `ServiceOffers` works with. */
export interface ServiceOffersParts {
  readonly identity: LogPrincipalIdentity
  readonly store: ServiceStore
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly callers: Pick<ServiceCallers, 'checkRequest_'>
  readonly entries: Pick<ServiceEntries, 'stored_'>
  readonly listeners: Pick<ServiceSignalListeners, 'emitSignal_'>
  readonly logs: Pick<ServiceLogs, 'getLog_'>
  readonly notices: Pick<ServiceNotices, 'announce_' | 'newIn_'>
  readonly relay: Pick<ServiceSignalRelay, 'canUseSignals_' | 'ring_'>
  readonly voter: Pick<ServiceVoter, 'maySign_' | 'voterKey_'>
}

/** Entries that votes name and that are missing here, and those of keys without a right, handed on to who judges them. */
export class ServiceOffers {
  readonly #parts: ServiceOffersParts
  readonly #calls: ServiceCallQueue
  /** The entries of members for batch programs that nobody named yet, in this service's memory. */
  readonly spared_ = new SparedEntries()
  /** What was handed on in this window, by caller ('' for all) and log. */
  readonly #handedOn = new Map<string, { sinceMs: number; entries: number; bytes: number }>()
  /** Callers go by another name to those who judge. */
  readonly #callerSalt = globalThis.crypto.getRandomValues(new Uint8Array(32))

  constructor(parts: ServiceOffersParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** Whether `by` settles what comes into `domain` now: it orders there, or votes. */
  async votesNow_(log: HostLogState, domain: string, by: PrincipalId): Promise<boolean> {
    const policy = log.authority.domainFinality.get(domain)?.at(-1)?.verifier.policy
    if (policy === undefined) return false
    if (isSequencePolicy(policy)) return sequenceMembers(policy).some(m => principalOf(m.key) === by)
    const settlement = settlementOf({ policy })
    return settlement !== null && await this.#parts.voter.maySign_(log, domain, settlement, by)
  }

  /** Votes or a certificate name these: those that aren't here (`wants`) are taken when somebody brings them, whoever wrote them. */
  async noteNamed_(logId: string, domain: string, ids: readonly string[], wants: string[]): Promise<void> {
    this.spared_.came(`${logId}/${domain}`, ids)
    for (const id of await this.#absentEntries(logId, domain, ids)) { this.#calls.put_(EntryKeys.named(logId, domain, id), 1); wants.push(id) }
  }

  /** What was named in `domain` before it came here, and still isn't here. */
  async wanted_(logId: string, domain: string): Promise<{ readonly wants: string[]; readonly came: string[] }> {
    const named = EntryKeys.named(logId, domain, ''), noted: string[] = []
    for await (const row of this.#parts.store.iteratePrefix(named, { limit: MAX_WANTED })) noted.push(row.key.slice(named.length))
    const wants = noted.length === 0 ? [] : await this.#absentEntries(logId, domain, noted), wanted = new Set(wants)
    return { wants, came: noted.filter(id => !wanted.has(id)) }
  }

  #mayHandOn(logId: string, caller: string | undefined, bytes: number): boolean {
    const now = this.#parts.now()
    for (const [name, h] of this.#handedOn) if (h.sinceMs <= now - HANDED_ON.windowMs) this.#handedOn.delete(name)
    const counts = (caller === undefined ? [['', HANDED_ON.all] as const] : [['', HANDED_ON.all] as const, [caller, HANDED_ON.each] as const]).map(([who, most]) => {
      const name = `${logId}/${who}`, count = this.#handedOn.get(name) ?? { sinceMs: now, entries: 0, bytes: 0 }
      return { name, count, most }
    })
    if (counts.some(({ count, most }) => count.entries >= most.entries || count.bytes + bytes > most.bytes)) return false
    for (const { name, count } of counts) { count.entries++; count.bytes += bytes; this.#handedOn.set(name, count) }
    return true
  }

  /**
   * An entry of a key without a right, or of a member past `SPARED`, that nobody named yet. This service runs no program, so it can't tell whether anything comes of it, and
   * keeps none on its own account: it hands the entry on to the voters that listen (`takeOffers`), and takes it once one of them names it.
   * Null where the log has this service vote on the domain itself: what it stores is then what it votes for.
   */
  async handOn_(log: HostLogState, row: StoredLogEntry, keys: readonly WholeKey[], caller: string | undefined): Promise<SubmitEntryResult | null> {
    const { logId } = log.genesis, { domain } = row, entry = row.entry!, now = this.#parts.now(), by = bytesToHex(decodeAnyEntry(entry).head.by) as PrincipalId
    if (!this.#mayHandOn(logId, caller, keys.reduce((sum, [, whole]) => sum + whole.length, entry.length))) return { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: by, bucket: BigInt(Math.floor(now / HANDED_ON.windowMs)) }
    if (await this.votesNow_(log, domain, this.#parts.voter.voterKey_(log).id)) return null
    const from = caller === undefined ? null : bytesToHex(sha256Sync(concatBytes(this.#callerSalt, utf8(caller)))).slice(0, 32), offer: EntryOffer = { domain, entry, keys, from }
    let voters = 0
    for (const { key, value } of await this.#calls.scan_(EntryKeys.takers(logId, domain))) {
      const { listener, notFrom } = decodeRecord<EntryTaker>(value), taker = key.slice(EntryKeys.takers(logId, domain).length) as PrincipalId
      if (!await this.votesNow_(log, domain, taker)) { this.#calls.del_(key); continue }
      if (notFrom.some(([name, untilMs]) => name === from && untilMs > now)) continue
      if (this.#parts.listeners.emitSignal_(logId, { seq: this.#parts.relay.ring_(logId).seq, from: this.#parts.identity.id, to: listener, topic: ENTRY_OFFER_SIGNAL, payload: offer, sentAtMs: now })) voters++
      else this.#calls.del_(key)
    }
    return { ok: false, code: 'VOTERS_JUDGE', voters, reason: voters === 0 ? 'nobody here can check it now' : `handed on to ${voters} that can check it` }
  }

  /**
   * A voter of a domain asks for the entries of keys without a right there that somebody hands in, each to be judged by it
   * (`ENTRY_OFFER_SIGNAL` on the signal stream of `listener`). Signed by the key that votes. It counts for as long as that stream is there.
   */
  takeOffers(logId: string, request: SignedHostRequest<TakeOffersBody>): Promise<void> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.getLog_(logId), { domain, listener, notFrom = [] } = request.body, by = idOf(request.signer)
      const asked = await this.#parts.callers.checkRequest_(log, request, 'take_offers', null)
      if (!asked.ok || domainRecordOf(log.authority.began, domain) === undefined || !await this.votesNow_(log, domain, by) || !isPrincipalId(listener) || !await this.#parts.relay.canUseSignals_(log, listener, 'signal_poll')) throw new Error('OFFERS_UNAUTHORIZED')
      if (!Array.isArray(notFrom) || notFrom.length > MAX_NOT_FROM || !notFrom.every(n => Array.isArray(n) && typeof n[0] === 'string' && n[0].length <= 64 && Number.isSafeInteger(n[1]))) throw new Error('OFFERS_INVALID')
      this.#calls.put_(EntryKeys.takers(logId, domain) + by, { listener, notFrom } satisfies EntryTaker)
      if (request.body.opened !== true) return
      this.#parts.notices.newIn_(logId)
      this.#parts.notices.announce_(logId).voters = true
    })
  }

  /** Those of `ids`, entries of `domain`, that aren't here. */
  async #absentEntries(logId: string, domain: string, ids: readonly string[]): Promise<string[]> {
    const found = await this.#calls.getMany_<string>(ids.map(id => LogStoreKeys.fact(logId, domain, id)))
    const left = ids.filter((_, i) => found[i] === null), isHere = await Promise.all(left.map(async id => (await this.#parts.entries.stored_(logId, domain, id)).length > 0))
    return left.filter((_, i) => !isHere[i])
  }
}

/** What of it is called on a `LogService`. */
export type ServiceOffersCalls = Pick<ServiceOffers, 'takeOffers'>
