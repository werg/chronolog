import { capable, signsAs } from './authority-asked.js'
import { createAuthorityEntry } from './authority-fold.js'
import { AuthorityRegisters } from './authority-registers.js'
import { entryRow, outerEntry, votesDomain, votesRecord } from './entry-log.js'
import { targetOfDomain } from './authority-acts.js'
import type { ResolvedSettlement } from './log-anchors.js'
import type { ServiceAuthorityChanges } from './log-service-authority-changes.js'
import type { ServiceAuthority } from './log-service-authority.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceEntries } from './log-service-entries.js'
import { EntryKeys } from './log-service-entry-keys.js'
import type { ServiceLogs } from './log-service-logs.js'
import { type HostLogState, maxFutureSkewMs, policiesOf } from './log-service-state.js'
import type { ServiceVoting } from './log-service-voting.js'
import { authorityGenesisOf, domainRecordOf } from './log-session-genesis.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session-identity.js'
import { decodeRecord } from './log-session-storage.js'
import type { DomainLogGenesis, StoredLogEntry } from './log-session-types.js'
import { type Vote, voteOf } from './vote-book.js'
import type { Rush } from './vote-due.js'
import { bytesToHex, hexToBytes, KEY_SCHEME, NO_STEP, type PrincipalId, utf8 } from '@chronolog/canonical'
import { hkdfSha256 } from '@chronolog/crypto'
import { decodeEntry } from '@chronolog/kernel'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { BytesStore } from '@chronolog/records'

/** The key this service votes with in a log, after the step `under`, and what it signed there. */
export interface Voter { readonly under: string; readonly key: LogPrincipalIdentity; readonly journal: ProtocolStepJournal }

/** What waits for this service's word (`ServiceVoter.countDays_`), by ask: since when a key stands behind it, when this service saw that, and whether the log refused its word. And the last step after which it gave one. */
interface CountedDays {
  readonly seen: Readonly<Record<string, { readonly since: number; readonly at: number; readonly refused?: true }>>
  readonly signed: string | null
}

/** A copy of an entry and its date, or null where the entry shows none. */
export type Listed = readonly [copy: string, at: number | null]

/** What this service, as one of a domain's voters, has said there (`vote`). */
export interface VoteDuty {
  /** The key whose duty it is. What that signed last is in its journal (`Voter`). */
  readonly by: PrincipalId
  /** What it has closed: it lists nothing dated up to then any more. */
  readonly closed: number
  /** The entry cursor (storage order) through which entries were listed or deferred. */
  readonly cursor: string
  /** The one through which their dates are in `open`. */
  readonly seen: string
  /** Entries dated ahead of the clock when reached: listed once due. */
  readonly deferred: readonly Listed[]
  /**
   * Entries that hide their date, and until when it can lie ahead. A listing counts only from the entry's date on,
   * so every vote up to then lists them again.
   */
  readonly hidden: readonly (readonly [copy: string, untilMs: number])[]
  /** The dates of this domain's entries that aren't closed yet, here or in the authority, thinned out (`markDates`). */
  readonly open: readonly DateMark[]
  /** The times that somebody waits for to be closed (`askClosing`). */
  readonly asked: readonly number[]
  /** The next of the deadlines this service was told of (`ToldDeadlines`), which are kept beside it. */
  readonly due?: number
  /**
   * When `by` began in a log with a past. It closes nothing for a while from then (`closesFrom`), so that whoever has votes
   * of the keys before it, or entries this service lost, can bring them.
   */
  readonly sinceMs?: number
  /** How long somebody has waited there without a pause. */
  readonly rush?: Rush
}

/** The latest date among entries that came within a short time, when the first and the last of them came. Of those dated ahead: the latest, the first and the latest date. */
export type DateMark = readonly [t: number, fromMs: number, untilMs: number]

const NO_DUTY: Omit<VoteDuty, 'by'> = { closed: -1, cursor: '', seen: '', deferred: [], hidden: [], open: [], asked: [] }

/** What `ServiceVoter` works with. */
export interface ServiceVoterParts {
  readonly identity: LogPrincipalIdentity
  readonly now: () => number
  readonly voteStore: BytesStore
  readonly calls: ServiceCallQueue
  readonly authority: Pick<ServiceAuthority, 'authorityFold_'>
  readonly changes: Pick<ServiceAuthorityChanges, 'submitAuthorityEntry_'>
  readonly entries: Pick<ServiceEntries, 'storeEntry_' | 'storedCopy_'>
  readonly logs: Pick<ServiceLogs, 'saveMeta_'>
  readonly voting: Pick<ServiceVoting, 'votedDomains_'>
}

/** As whom this service votes in a log, and what it signed there. */
export class ServiceVoter {
  readonly #parts: ServiceVoterParts
  readonly #calls: ServiceCallQueue

  constructor(parts: ServiceVoterParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** The policy this service votes on `domain` by: the latest that names its key, if any does. */
  dutyPolicy_(log: HostLogState, domain: string): ResolvedSettlement | null {
    return policiesOf(log, domain).find(p => p.keys.includes(this.#parts.identity.id)) ?? null
  }

  /**
   * Whether `signer` may vote on `domain` under `policy`: a key it names, or somebody who has `anchor` and the words it
   * names there at some authority state of the log (replicas decide for which times it counts).
   */
  async maySign_(log: HostLogState, domain: string, policy: ResolvedSettlement, signer: PrincipalId): Promise<boolean> {
    if (policy.keys.includes(signer)) return true
    if (policy.holders.length === 0 && policy.oneLiarIn === null) return false
    const fold = await this.#parts.authority.authorityFold_(log)
    const target = targetOfDomain(domain), key = `${target}\0${policy.oneLiarIn === null ? policy.holders.join() : 'oneLiarIn'}\0${signer}`
    const known = fold.signers.get(key)
    if (known !== undefined) return known
    const genesis = authorityGenesisOf(log.genesis)
    // Where members vote while they are there, whoever may do so says that they are
    const holds = (r: AuthorityRegisters) => policy.oneLiarIn !== null ? capable(genesis, r, signer, 'anchor', target) : signsAs(genesis, r, signer, policy.holders, target)
    const result = holds(AuthorityRegisters.initial(genesis)) || fold.registers.some(holds)
    if (fold.signers.size < 4096) fold.signers.set(key, result)
    return result
  }

  /**
   * The key this service votes with in a log: its own, or the latest that a step of the signers put in its place. Such a key
   * comes of its own and of the step after which it was asked for (`askForKey_`), so nothing about it has to be kept.
   */
  voterKey_(log: HostLogState): LogPrincipalIdentity {
    const { signers, signerSteps } = log.authority, { step } = signers
    if (log.voter?.under === step.hash) return log.voter.key
    if (!this.#named(log, this.#parts.identity.id)) for (let number = step.number; number > 0; number--) {
      const key = this.#keyAfter(log, number === 1 ? NO_STEP.hash : signerSteps.get(String(number - 1))!.hash)
      if (this.#named(log, key.id)) return key
    }
    return this.#parts.identity
  }

  /** Whether the lists of the log's signers name a key, or it counts the days. */
  #named({ authority: { signers, signerLists } }: HostLogState, id: PrincipalId): boolean {
    return signers.by.includes(id) || [...signerLists.values()].some(list => id in list.signers)
  }

  #keyAfter(log: HostLogState, step: string): LogPrincipalIdentity {
    return createLogIdentity({ signingSeed: hkdfSha256(this.#parts.identity.signingSeed, hexToBytes(step), utf8(`chronolog/service-voter ${log.genesis.logId}`), 32) })
  }

  /**
   * Whom this service votes as in a log. A key votes on only where its journal and the log agree: what it signed last is
   * here, or was on its way when the service stopped, and is stored now. Anything else means that it may have said what nobody
   * here knows, and two votes after the same one are a lie: then it signs no other (`ProtocolStepJournal.lost`).
   */
  async voterOf_(log: HostLogState): Promise<Voter> {
    const { genesis } = log, under = log.authority.signers.step.hash
    if (log.voter?.under === under) return log.voter
    const key = this.voterKey_(log)
    if (log.voter?.key.id === key.id) return log.voter = { ...log.voter, under }
    // Its own key is new in a log that began here. Another one got its journal when it was asked for
    const known = key.id !== this.#parts.identity.id || log.restored, voter: Voter = { under, key, journal: await this.#journalOf(genesis.logId, key, known) }
    for (const { domain, signs } of this.#parts.voting.votedDomains_(log)) {
      if (signs === null || voter.journal.lost) continue
      const votes = votesRecord(domainRecordOf(log.authority.began, domain)!), last = await voter.journal.last(domain, 'entry')
      const held = async (id: string | null) => (id === null ? !known || (await this.#ownVotes(genesis, domain, [key])).length === 0 : await this.#parts.entries.storedCopy_(genesis.logId, votes.domain, id) !== null)
      if (await held(last?.id ?? null)) continue
      const read = last === null ? null : entryRow(genesis.logId, votes, last.bytes), entry = last === null ? null : decodeEntry(last.bytes), said = read === null ? null : voteOf({ ...entry!, id: read.outer.id })
      if (said === null || !await held(said.after)) { await this.forgot_(log, voter); continue }
      const duty = await this.dutyOf_(log, domain, key)
      await this.#parts.entries.storeEntry_(genesis.logId, { row: read!.row, said: null, keys: [[KEY_SCHEME, key.publicKey]] }, maxFutureSkewMs(log, domain))
      this.#calls.put_(EntryKeys.duty(genesis.logId, domain), { ...duty, closed: Math.max(duty.closed, said.closed ?? -1) } satisfies VoteDuty)
    }
    return log.voter = voter
  }

  #journalOf(logId: string, key: LogPrincipalIdentity, known: boolean): Promise<ProtocolStepJournal> {
    return ProtocolStepJournal.openOrBegin({ store: this.#parts.voteStore, logId, signer: key.publicKeyHex, owner: bytesToHex(crypto.getRandomValues(new Uint8Array(16))) }, known)
  }

  /** The votes on `domain` by these keys of this service. */
  async #ownVotes(genesis: DomainLogGenesis, domain: string, keys: readonly LogPrincipalIdentity[]): Promise<Vote[]> {
    const ids = new Set(keys.map(key => key.id)), rows = await this.#calls.scan_(EntryKeys.entries(genesis.logId, votesDomain(domain)))
    return rows.flatMap(({ value }) => {
      const { entry } = decodeRecord<StoredLogEntry>(value), outer = entry === undefined ? null : outerEntry(entry)
      return outer === null || 'sealing' in outer.entry || !ids.has(bytesToHex(outer.entry.head.by) as PrincipalId) ? [] : voteOf({ id: outer.id, ...outer.entry }) ?? []
    })
  }

  /** This key voted elsewhere, or this store was set back: the key signs no more here, and more of the log can be somewhere. */
  async forgot_(log: HostLogState, { journal }: Voter): Promise<void> {
    await journal.lose()
    if (!log.restored) { log.restored = true; this.#parts.logs.saveMeta_(log) }
  }

  /**
   * Ask the log's signers for another key in place of the one that signs no more: an ordinary change of who signs. The
   * first device of the owner that hears of it says yes by itself (docs/AUTHORITY_MODEL.md §2.11).
   */
  async askForKey_(log: HostLogState, { key }: Voter): Promise<void> {
    const { signers: { step: { number, hash } }, signersAsks, timeMs } = log.authority, { logId } = log.genesis
    if (!this.#named(log, key.id) || [...signersAsks.values()].some(ask => ask.author === key.id && ask.after === number)) return
    const next = this.#keyAfter(log, hash)
    await this.#journalOf(logId, next, false)
    await this.#parts.changes.submitAuthorityEntry_(logId, createAuthorityEntry({ logId, author: key, authorTimeMs: Math.max(this.#parts.now(), timeMs), assertions: [{ relation: 'signers_ask', changes: [{ service: key.id, with: next.id }], step: { number, hash } }] }))
  }

  /** What `key` owes on a domain. One that begins in a log with a past goes on from where this service's keys before it closed. */
  async dutyOf_(log: HostLogState, domain: string, key: LogPrincipalIdentity): Promise<VoteDuty> {
    const { genesis, authority: { signerSteps } } = log, held = await this.#calls.get_<VoteDuty>(EntryKeys.duty(genesis.logId, domain))
    if (held?.by === key.id) return held
    const keys = held === null && !log.restored ? [] : [this.#parts.identity, ...[NO_STEP.hash, ...[...signerSteps.values()].map(s => s.hash)].map(hash => this.#keyAfter(log, hash))]
    if (keys.length === 0) return { ...NO_DUTY, by: key.id }
    const votes = await this.#ownVotes(genesis, domain, keys)
    const duty: VoteDuty = { ...NO_DUTY, by: key.id, closed: votes.reduce((at, v) => Math.max(at, v.closed ?? -1), -1), sinceMs: this.#parts.now() }
    // From now on it counts, whether or not it has anything to say yet
    this.#calls.put_(EntryKeys.duty(genesis.logId, domain), duty)
    return duty
  }

  /** Whether this service has something to sign for the log: any of its domains, or perhaps the days of a change of who signs. */
  signsFor_(log: HostLogState): boolean {
    return log.authority.signersAsks.size > 0 || log.authority.began.all.map(d => d.domain).some(d => this.dutyPolicy_(log, d) !== null)
  }

  /**
   * Where the log has this service count the days of what one key alone asks for (`signerChange`): its word once
   * they are over, for one change after each list. It counts by its own clock from when it saw a key behind the change,
   * since anybody can date an entry back. Returns when the next is due.
   */
  async countDays_(log: HostLogState, { key: by }: Voter): Promise<number | null> {
    const logId = log.genesis.logId, key = EntryKeys.counted(logId), { signers, signersAsks } = log.authority, now = this.#parts.now()
    const had = (await this.#calls.get_<CountedDays>(key)) ?? { seen: {}, signed: null }
    if (!signers.by.includes(by.id) || (signersAsks.size === 0 && Object.keys(had.seen).length === 0)) return null
    const seen: CountedDays['seen'] = Object.fromEntries([...signersAsks].flatMap(([id, { since, after }]) => (since === null || after !== signers.step.number ? [] : [[id, had.seen[id]?.since === since ? had.seen[id] : { since, at: Math.max(now, since) }]])))
    const due = Object.entries(seen).filter(([, s]) => s.refused !== true).map(([id, { at }]) => ({ id, from: at, to: at + signers.waitMs })).sort((a, b) => a.to - b.to || (a.id < b.id ? -1 : 1))
    const { number, hash } = signers.step, first = had.signed === hash ? undefined : due[0]
    this.#calls.put_(key, { seen, signed: had.signed } satisfies CountedDays)
    if (first === undefined) return null
    if (first.to > now) return first.to
    const word = createAuthorityEntry({ logId, author: by, authorTimeMs: Math.max(now, log.authority.timeMs), assertions: [{ relation: 'signers_say', ask: first.id, word: { from: first.from, to: first.to }, step: { number, hash } }] })
    const taken = await this.#parts.changes.submitAuthorityEntry_(logId, word)
    this.#calls.put_(key, (taken.ok ? { seen, signed: hash } : { seen: { ...seen, [first.id]: { ...seen[first.id]!, refused: true } }, signed: had.signed }) satisfies CountedDays)
    // After a step nothing waits, after a refusal perhaps something else does
    return now
  }
}
