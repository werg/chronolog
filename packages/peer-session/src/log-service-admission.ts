import type { AuthorityRegisters } from './authority-registers.js'
import { epochReaderExpired, guestLimitsOf, isJoined, opensWrites } from './authority-asked.js'
import { canDecideDerivation, credentialOf, guestContentStanding, guestStanding, isBannedSigner, laterSignedInGuest, type SignedInGuest, signedInGuestOf } from './authority-credentials.js'
import { domainFactKey } from './authority-registers.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { domainLabel } from './domain-records.js'
import { entryHolds, type OuterEntry, outerEntry, signersOf as entrySigners, votedOn, votesBehind, votesNames } from './entry-log.js'
import { logTimeKey } from './log-entries.js'
import { type KeyOf, keysBeside } from './log-keys.js'
import { contentOf } from './log-programs.js'
import type { ServiceAuthority } from './log-service-authority.js'
import type { ServiceCallers } from './log-service-callers.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentUploads } from './log-service-content-uploads.js'
import type { ServiceEntries } from './log-service-entries.js'
import { EntryKeys } from './log-service-entry-keys.js'
import { type GivenSigners, KEY_NEEDED, readGiven } from './log-service-given.js'
import type { ServiceKeys } from './log-service-keys.js'
import type { SignedRights } from './log-service-news.js'
import type { ServiceOffers } from './log-service-offers.js'
import type { ServiceStore } from './log-service-options.js'
import { hasPrograms, type HostLogState, maxFutureSkewMs, policiesOf, receiptOf, registersBeforeIn, writesIn } from './log-service-state.js'
import type { ServiceVoter } from './log-service-voter.js'
import { commandTopics } from './log-session-derivations.js'
import { authorityGenesisOf, domainRecordOf, familyAdmission, type FamilyRefusal, isOpen } from './log-session-genesis.js'
import { pseudonymHash } from './log-session-identity.js'
import { decodeRecord, LogStoreKeys } from './log-session-storage.js'
import type { DomainRecord, GivenEntry, PendingEntry, StoredLogEntry, SubmitEntryResult } from './log-session-types.js'
import { DEFAULT_INGRESS_WINDOW_MS } from './log-session-wire-limits.js'
import { isSequencePolicy, sequenceMembers } from './settled-sequence.js'
import { rootsList } from './signed-root.js'
import { accountSubject } from '@chronolog/authority'
import { bytesToHex, type PrincipalId, principalOf, throwHostFault } from '@chronolog/canonical'
import { claimsIn } from '@chronolog/derivations'
import type { decodeAnyEntry} from '@chronolog/kernel';
import { decodeEntry, encodeKernelCbor, type LogEntry, readEntry, readVote, readVoteRoot, spendGuest, writingOf } from '@chronolog/kernel'

/** So many later votes are looked through for the one that stands for a vote without its signature. */
const FOLLOWERS_READ = 1024

/**
 * Whether the author of `entry` may sign its execution claims: `decide` on the page under the
 * latest authority, judged at the entry's date (by the credential it carries, for a key that
 * has not joined). Replicas judge each claim exactly so (`claimAllowed`, log-session-derivations.ts).
 * A member's entry is taken whatever its claims (replicas keep its commands and ignore a claim it may
 * not sign); a key that has not joined is refused a claim it may not sign (`ServiceAdmission.#guestOf`).
 */
function claimsDecided(log: HostLogState, entry: LogEntry): boolean {
  return canDecideDerivation(authorityGenesisOf(log.genesis), log.authority, entry.by, { entry, timeMs: entry.head.at! })
}

/** What an entry of somebody who has not joined may say beside its commands. */
const GUEST_NOTES: ReadonlySet<string> = new Set(['credential', 'guest_name', 'preview', 'claim'])

const STRANGER = Object.freeze({ ok: false, code: 'UNAUTHORIZED', reason: 'not on this log' } as const)

/** What `ServiceAdmission` works with. */
export interface ServiceAdmissionParts {
  readonly store: ServiceStore
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly authority: Pick<ServiceAuthority, 'authorityFold_' | 'registersAt_' | 'registersBefore_'>
  readonly callers: Pick<ServiceCallers, 'refusedSigners_'>
  readonly entries: Pick<ServiceEntries, 'storedCopy_' | 'stored_'>
  readonly keys: Pick<ServiceKeys, 'keysOf_'>
  readonly offers: Pick<ServiceOffers, 'handOn_' | 'noteNamed_' | 'spared_' | 'votesNow_'>
  readonly uploads: Pick<ServiceContentUploads, 'absentContent_' | 'contentUnavailable_'>
  readonly voter: Pick<ServiceVoter, 'forgot_' | 'maySign_' | 'voterKey_' | 'voterOf_'>
}

/** Whether an entry somebody gives is taken: who signed it, and what they may write. */
export class ServiceAdmission {
  readonly #parts: ServiceAdmissionParts
  readonly #calls: ServiceCallQueue
  /** What guests handed in, by log and domain (`countGuest_`). */
  readonly #guestRows = new Map<string, Map<string, Uint8Array>>()

  constructor(parts: ServiceAdmissionParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** The signers of what somebody gave. Null where it is no entry at all. */
  async signersOf_(logId: string, { entry, keys }: GivenEntry, batch: ReadonlyMap<string, PendingEntry> = new Map()): Promise<GivenSigners | null> {
    let outer: OuterEntry, ids: PrincipalId[]
    try { outer = outerEntry(entry); ids = entrySigners([entry]).map(id => bytesToHex(id) as PrincipalId) } catch (err) { throwHostFault(err); return null }
    const beside = keysBeside(keys), left = ids.filter(id => beside(id) === null), known = left.length === 0 ? null : await this.#parts.keys.keysOf_(logId, left)
    const keyOf: KeyOf = id => beside(id) ?? known?.get((typeof id === 'string' ? id : bytesToHex(id)) as PrincipalId)?.key ?? null
    let held: boolean | undefined = outer.entry.seal !== null ? undefined : [...batch.values()].some(({ said }) => said !== null && votesBehind(said).some(name => votesNames(outer).includes(name))) || await this.followed_(logId, outer)
    const holds = () => held ??= entryHolds(outer, keyOf)
    return { outer, keyOf, holds, needsKey: () => left.length > 0 && !holds() }
  }

  /** Whether a vote here names this one, which came without its signature: whoever gave that one signed for both (docs/ENTRY_FORMAT.md §11). */
  async followed_(logId: string, outer: OuterEntry): Promise<boolean> {
    const { entry: { head } } = outer, names = votesNames(outer)
    if (votedOn(head.domain) === null || head.at === null) return false
    if (await this.#signedByOther(logId, outer) !== null) return true
    const prefix = EntryKeys.byTime(logId, head.domain)
    for await (const { value } of this.#parts.store.iteratePrefix(prefix, { after: `${prefix}${logTimeKey(head.at)}-~`, limit: FOLLOWERS_READ })) {
      const row = await this.#calls.get_<StoredLogEntry>(decodeRecord<string>(value)), vote = row?.entry === undefined ? null : outerEntry(row.entry).entry
      if (vote !== null && 'parts' in vote && votesBehind(vote).some(name => names.includes(name))) return true
    }
    return false
  }

  /** The vote on the authority that this one is signed by, where one is (`Vote.signs`): by its copy. */
  #signedByOther(logId: string, { entry: { head }, copy }: OuterEntry): Promise<string | null> { return this.#calls.get_<string>(EntryKeys.signedBy(logId, head.by, bytesToHex(copy))) }

  /**
   * Whether this vote says early, for the logs that go by this one, what its authority is (docs/SHOWN.md §1): one of the owner's proofs or a device that is on the log, of the time
   * of an entry there, and once for each. So nobody fills the log by it. Whether it is so is looked at when it is passed on (`ServiceNews.#signedAuthority`).
   */
  async #saysEarly(log: HostLogState, entry: ReturnType<typeof decodeAnyEntry>, by: PrincipalId): Promise<boolean> {
    const { authority } = log, { logId } = log.genesis
    if (authority.askedMs === 0 || 'sealing' in entry || !(by in authority.signers.proofs || (isJoined(authority, by) && !authority.revoked.has(by)))) return false
    const said = readVoteRoot(entry.parts.filter(([name]) => name !== 'after')), of = said?.root ?? null
    if (said === null || of === null || of.through === null || of.authority !== of.through || entry.parts.some(([name]) => !['request', 'after', 'under', 'root', 'out', 'signs', 'approved', 'with'].includes(name))) return false
    const had = await this.#calls.get_<SignedRights>(EntryKeys.signedRights(logId) + by)
    if (had !== null && had.through >= of.through) return false
    return registersBeforeIn(log, await this.#parts.authority.authorityFold_(log), of.through + 1).timeMs === of.through
  }

  /** Whether this key signs the log's roots, or a policy of `domain` names it, or a role that it held at some state of the authority. */
  async #mayVote(log: HostLogState, domain: string, by: PrincipalId): Promise<boolean> {
    if ((log.authority.domainFinality.get(domain) ?? []).some(({ verifier: { policy } }) => isSequencePolicy(policy) && sequenceMembers(policy).some(m => principalOf(m.key) === by))) return true
    if (Object.hasOwn(log.authority.signerLists.get(rootsList(log.authority.signerLists, domain))?.signers ?? {}, by)) return true
    for (const policy of policiesOf(log, domain)) if (await this.#parts.voter.maySign_(log, domain, policy, by)) return true
    return false
  }

  /** Whether a reader of `label`'s epoch had lost read by `atMs`: what is sealed for it then would still reach them. */
  async #epochOver(log: HostLogState, label: string, epoch: string, atMs: number, evaluations: Map<number, AuthorityRegisters>): Promise<boolean> {
    const registers = await this.#parts.authority.registersAt_(log, atMs, evaluations)
    return epochReaderExpired(authorityGenesisOf(log.genesis), registers, label, epoch, atMs)
  }

  /**
   * An entry's guest standing (`guestStanding`) under `registers`, the authority through its author
   * time, as every replica judges it: the topic of every command open to guests, and nothing else in
   * it but what `GUEST_NOTES` names. The latest authority only narrows
   * it: a ban or a closed topic since refuses it, as it would any guest write dated back. An
   * admission since does not: its author is a member there, so no guest, yet its write, on its way
   * when the admission folded, was a guest's at its time.
   */
  async #guestOf(log: HostLogState, registers: AuthorityRegisters, domain: string, entry: LogEntry, batch: ReadonlyMap<string, PendingEntry>): Promise<{ readonly account: string | null; readonly joins?: unknown } | undefined> {
    if (!opensWrites(registers)) return undefined
    const genesis = authorityGenesisOf(log.genesis), authorHex = entry.by, account = credentialOf(entry)?.accountId
    const admittedSince = !isJoined(registers, authorHex) && isJoined(log.authority, authorHex) &&
      !isBannedSigner(log.authority, authorHex) && (account === undefined || !log.authority.banned.has(accountSubject(account)))
    if (entry.says.length > 0 || entry.notes.some(note => !GUEST_NOTES.has(note.relation))) return undefined
    const claims = claimsIn(entry)
    if (claims.length !== entry.notes.filter(note => note.relation === 'claim').length || claims.some(claim => claim.kind !== 'execution')) return undefined
    let standing: { readonly account: string | null; readonly joins?: unknown } | undefined
    for (const { topic } of entry.commands) {
      const next = guestStanding(genesis, registers, entry, topic, this.#parts.now())
      if (next === undefined) return undefined
      if (!admittedSince && guestStanding(genesis, log.authority, entry, topic, this.#parts.now()) === undefined) return undefined
      // One entry is a joining member's write or a guest's, never both
      if (standing !== undefined && (standing.joins === undefined) !== (next.joins === undefined)) return undefined
      standing = next
    }
    if (claims.length > 0 && !claimsDecided(log, entry)) return undefined
    if (standing === undefined && claims.length > 0) {
      // Claims that a guest makes after its command: each has to name an entry
      // of commands that this same guest wrote here, or gives before it in the same request (`batch`)
      for (const { context } of claims) {
        const of = (context as { readonly of?: unknown } | null)?.of
        if (typeof of !== 'string' || !/^[0-9a-f]{64}$/u.test(of)) return undefined
        const beside = batch.get(of), prior = beside === undefined ? (await this.#parts.entries.storedCopy_(log.genesis.logId, domain, of))?.entry : undefined
        const said = beside !== undefined ? beside.said : prior === undefined ? null : readEntry(decodeEntry(prior))
        if (said === null || said.by !== authorHex || commandTopics(said).length === 0) return undefined
      }
      standing = guestContentStanding(genesis, log.authority, authorHex, credentialOf(entry), this.#parts.now())
    }
    return standing
  }

  /**
   * Count what a guest hands in, an entry or an upload: twice what a domain takes of its guests, by this service's clock and in its memory. What counts in
   * the log every replica counts by itself (`spendGuest`); this only keeps somebody from filling the store with what counts nowhere, and with content.
   * An upload names no domain: it goes on the count of the first one that takes one more.
   */
  countGuest_(log: HostLogState, domains: readonly string[], guest: { readonly key: string; readonly account: string | null; readonly bytes: number }): SubmitEntryResult | null {
    const { logId } = log.genesis, nowMs = this.#parts.now()
    let refused: SubmitEntryResult = { ok: false, code: 'UNAUTHORIZED', reason: 'no domain takes anything of guests' }
    for (const domain of domains) {
      const limits = guestLimitsOf(log.authority, domain), at = `${logId}/${domain}`, held = this.#guestRows.get(at) ?? new Map<string, Uint8Array>()
      const spent = spendGuest(held, nowMs, guest, { ...limits, perKey: 2 * limits.perKey, perNewKey: 2 * limits.perNewKey, perAccount: 2 * limits.perAccount, perDomain: 2 * limits.perDomain })
      if ('rows' in spent) {
        for (const [who, row] of spent.rows) if (row === null) held.delete(who); else held.set(who, row)
        this.#guestRows.set(at, held)
        return null
      }
      if (spent.refused === 'too_large') return { ok: false, code: 'ENTRY_INVALID', reason: `GUEST_ENTRY_TOO_LARGE:${limits.maxEntryBytes}` }
      refused = { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: guest.key, bucket: BigInt(Math.floor(nowMs / limits.windowMs)) }
    }
    return refused
  }

  /** Whether a private log has never heard of `id`, nor lets such keys write: it is told nothing else, whatever it sent. */
  isStranger_(log: HostLogState, id: PrincipalId): boolean {
    return !isOpen(log.genesis) && !log.authority.devices.has(id) && !opensWrites(log.authority)
  }

  /**
   * Whether whoever gave this may hear why it isn't taken: anybody, of an open log; of a private one who shows with it that they are on the log,
   * that they may vote on `on`, or that they hold a group's key (a hidden author's pseudonym).
   */
  async #tells(log: HostLogState, on: string | null, given: GivenSigners | null): Promise<boolean> {
    if (isOpen(log.genesis)) return true
    if (given === null || !given.holds()) return false
    const { outer } = given
    const { head } = outer.entry, by = bytesToHex(head.by) as PrincipalId
    if (head.at === null && 'sealing' in outer.entry) {
      const { group, epoch } = outer.entry.sealing, key = given.keyOf(head.by), listed = log.authority.groups.get(bytesToHex(group))?.pseudonyms.get(bytesToHex(epoch))
      return key !== null && listed?.has(pseudonymHash(key)) === true
    }
    return !this.isStranger_(log, by) || (on !== null && await this.#mayVote(log, on, by))
  }

  /**
   * Check one entry for a batch: a refusal, one already sequenced, or one to sequence now. `on`: the domain it votes on.
   * Whoever a policy of that domain ever let vote may write there. Which votes count for which times, and what they come
   * to, is for the replicas.
   */
  async admitEntry_(log: HostLogState, spec: DomainRecord | undefined, on: string | null, given: GivenEntry, caller: string | undefined, batch: Map<string, PendingEntry>, evaluations: Map<number, AuthorityRegisters>): Promise<SubmitEntryResult | PendingEntry> {
    const refuse = (code: 'ENTRY_INVALID' | 'INVALID_SIGNATURE' | 'UNAUTHORIZED' | 'BEFORE_GENESIS' | FamilyRefusal, reason: string): SubmitEntryResult => ({ ok: false, code, reason })
    const signers = await this.signersOf_(log.genesis.logId, given, batch)
    const read = spec === undefined ? { ok: false, code: 'UNKNOWN_DOMAIN', reason: `Domain ${on === null ? '' : 'of the votes on '}${on ?? ''} not found` } as const : readGiven(log.genesis.logId, spec, given, signers)
    if ('ok' in read) return signers?.needsKey() === true ? KEY_NEEDED : await this.#tells(log, on, signers) ? read : STRANGER
    const { row, outer, said, keys } = read, { genesis } = log, { logId, createdAtMs } = genesis, { domain, label } = row
    // A batch names it, so it has its place in the order: nobody's rights at its date, nor a key that was replaced since, change that. Asked only where it would be refused
    let noted: boolean | undefined
    const isNamed = async (): Promise<boolean> => (noted ??= on === null && (await this.#calls.get_(EntryKeys.named(logId, domain, row.id))) !== null)
    // A withdrawn entry is never sequenced again, however it is sealed
    if (log.authority.withdrawn.has(domainFactKey(domain, row.id))) return refuse('UNAUTHORIZED', 'FACT_WITHDRAWN: a moderator withdrew this entry')
    // A retry of an entry this log holds is answered with the one it holds, before anything that can
    // change since it was stored (the clock, the author's standing, an epoch's readers, the rate
    // window): an attempt whose answer was lost then settles on the retry, and the author never
    // takes an entry the log holds for refused (and drops it, past the cursor that brought it)
    const inBatch = batch.get(row.copy)
    if (inBatch !== undefined) return inBatch
    const held = await this.#parts.entries.storedCopy_(logId, domain, row.copy)
    if (held !== null) {
      // A vote that came without its signature has one from now on, for whoever asks for it by name
      if (on !== null && held.entry !== undefined && held.entry.length < row.entry!.length && signers!.holds()) for (const { key } of await this.#parts.entries.stored_(logId, domain, row.copy)) this.#calls.put_(key, { ...held, entry: row.entry! })
      return { ok: true, entry: receiptOf(held) }
    }

    if (signers!.needsKey()) return KEY_NEEDED
    if (!await this.#tells(log, on, signers)) return STRANGER
    const signedBy = this.#parts.callers.refusedSigners_(log, read, signers!.holds)
    if (signedBy !== null) return signedBy
    // What a vote says is for those who count: also one that says nothing has its place in its voter's chain
    if (on === null && said !== null) {
      const other = familyAdmission(said, genesis)
      if (other !== null) return refuse(other.code, other.reason)
      if (said.wrong !== null) return refuse('ENTRY_INVALID', `ENTRY_VALUE_WRONG:${said.wrong}`)
    }
    const by = bytesToHex(outer.entry.head.by) as PrincipalId, hidden = outer.entry.head.at === null, shown = hidden ? null : row.at
    // Dated before the log existed: every replica refuses it (`before_genesis`). A hidden time is
    // refused by the replicas that open it
    if (shown !== null && shown < createdAtMs) return refuse('BEFORE_GENESIS', `BEFORE_GENESIS: dated ${shown}, before the log was created at ${createdAtMs}`)
    // One dated further ahead than the domain's policy allows is held by replicas until due: the
    // author retries then. A hidden date cannot be checked here; replicas hold it all the same.
    const skew = maxFutureSkewMs(log, on ?? domain)
    if (shown !== null && shown > this.#parts.now() + skew) return { ok: false, code: 'FACT_FROM_FUTURE', retryAtMs: shown - skew, reason: `FACT_FROM_FUTURE: dated more than ${skew} ms ahead; retry at ${shown - skew}` }
    if ('sealing' in outer.entry) {
      const epoch = bytesToHex(outer.entry.sealing.epoch), epochs = log.authority.groups.get(label)
      if (epochs?.epochs.has(epoch) !== true) return { ok: false, code: 'EPOCH_UNKNOWN', reason: `Group ${label} has no epoch ${epoch} on the log` }
      // Sealed under a key from before the last change of it
      if (epoch !== epochs.currentEpoch && !await isNamed()) return { ok: false, code: 'EPOCH_ROTATION_REQUIRED', group: label, currentEpoch: epochs.currentEpoch, epoch }
      // Sealed under an epoch a reader's `until` passed before the entry's date (a hidden one: before
      // now), it would reach that reader: the writer keeps it queued and seals it again once it has started
      // the group's next epoch (`epochReaderExpired`)
      const judgedAt = shown ?? this.#parts.now()
      if (await this.#epochOver(log, label, epoch, judgedAt, evaluations) && !await isNamed()) return { ok: false, code: 'EPOCH_EXPIRED', group: label, epoch, reason: `EPOCH_EXPIRED: a reader of ${label}@${epoch} lost read before ${judgedAt}; start the next epoch and seal it again` }
      // Who hides signs as one of the epoch's listed pseudonyms, so holds its key
      if (hidden && !keys.some(([, whole]) => epochs.pseudonyms.get(epoch)?.has(pseudonymHash(whole)) === true)) return refuse('INVALID_SIGNATURE', `ENTRY_PSEUDONYM: its signer is none of the hidden authors of ${label}@${epoch}`)
    }

    // Named senders need write at the entry's date (the authored-order authority fold before
    // it). A key that has not joined is judged by the grants, as replicas judge it from the entry itself
    // (`guestStanding`): on a page open to it its write joins the page (a member's write under its role, no
    // guest budget); where only a topic is open it writes as a guest, within the domain's limits for guests.
    // Either way its execution claims need `decide`.
    let guest: { readonly account: string | null } | undefined
    /** Its author's key has no right here, or is a member's of whose entries too many wait: what comes of it only the programs say, and those run with the voters. */
    let unjudged = false
    /** The member who wrote it for batch programs. */
    let spares: string | null = null
    if (on !== null) {
      if (!await this.#mayVote(log, on, by) && !(on === AUTHORITY_DOMAIN && await this.#saysEarly(log, outer.entry, by))) return refuse('UNAUTHORIZED', `Principal ${by.slice(0, 12)} signs nothing for ${on}`)
    } else if (!hidden) {
      // One that takes another over: its importer writes as a member. The command's author is judged as if it
      // wrote here at that time: a member's write, or a guest's
      const taken = said === null || said.takes === null ? null : writingOf(said), writers = [{ by, entry: said }, ...taken === null ? [] : [{ by: taken.by, entry: taken }]]
      const registers = await this.#parts.authority.registersAt_(log, row.at, evaluations)
      // For a batch program: it decides itself who may do what, and whoever hasn't joined says nothing beside it. In a private domain nobody
      // but those who may write there
      const free = said !== null && registers.programsDecide(domain, commandTopics(said)) && !said.notes.some(note => !GUEST_NOTES.has(note.relation))
      for (const writer of writers) {
        if (isJoined(registers, writer.by) && writesIn(log, registers, writer.by, row.at, domain)) {
          // Theirs is kept at once, but not without end: of so many nobody named any
          if (free && writer.entry === said) {
            spares = registers.accountOf(by) ?? by
            if (this.#parts.offers.spared_.spent(`${logId}/${domain}`, spares, row.at)) unjudged = true
          }
          continue
        }
        if (free && writer.entry === said) { unjudged = true; continue }
        const standing = writer.entry !== null ? await this.#guestOf(log, registers, domain, writer.entry, batch) : undefined
        if (standing === undefined && await isNamed()) continue
        if (standing === undefined) return refuse('UNAUTHORIZED', `Principal ${writer.by.slice(0, 12)} lacks write capability`)
        if (standing.joins === undefined) guest = standing
      }
      if ((said?.says.length ?? 0) > 0) return refuse('UNAUTHORIZED', 'ENTRY_SAYS: only entries of the authority say anything of the log')
    }

    // A fold may read the content an entry declares, and every reader fetches it from here: so one
    // declaring content the log does not hold in full is refused, never settled (`declaredContent`;
    // a sealed one's declarations stand in clear)
    const absent = await this.#parts.uploads.absentContent_(logId, contentOf(row))
    if (absent !== null) return this.#parts.uploads.contentUnavailable_(row.id, absent)

    if (unjudged && !await isNamed()) {
      const notHere = await this.#parts.offers.handOn_(log, row, keys, caller)
      if (notHere !== null) return notHere
    }

    // Claims that a guest makes later are not counted: each names a command of the same guest, which was
    if (guest !== undefined && commandTopics(said!).length > 0) {
      const { by: key, parts } = writingOf(said!), refused = this.countGuest_(log, [domain], { key, account: guest.account, bytes: encodeKernelCbor(parts).length })
      if (refused !== null && !await isNamed()) return refused
    }

    // At most so many writes in each window, votes aside. A hidden sender is counted by its pseudonym, under
    // the same limit, without the service learning who it is
    if (on === null && genesis.ingressRateLimit !== undefined) {
      const nowMs = this.#parts.now(), windowMs = genesis.ingressRateLimit.windowMs ?? DEFAULT_INGRESS_WINDOW_MS, bucket = Math.floor(nowMs / windowMs)
      // Only the current window counts; earlier events are dropped, so the record stays bounded
      log.ingressEvents = log.ingressEvents.filter(e => Math.floor(e.time / windowMs) === bucket)
      const over = log.ingressEvents.filter(e => e.principal === by).length >= genesis.ingressRateLimit.maxPerWindow
      if (!over) log.ingressEvents.push({ principal: by, eventId: row.copy, time: nowMs })
      this.#calls.put_(LogStoreKeys.ingress(logId), log.ingressEvents)
      if (over) return { ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: by, bucket: BigInt(bucket) }
    }

    // A signed-in guest's accepted entry lets it use signals for its sign-in's window
    const signedIn = guest?.account != null ? signedInGuestOf(said!) : null
    if (signedIn !== null) {
      const key = EntryKeys.signedInGuest(logId, by), before = await this.#calls.get_<SignedInGuest>(key), next = laterSignedInGuest(before, signedIn)
      if (next !== before) this.#calls.put_(key, next)
    }
    const wants: string[] = [], pending: PendingEntry = { pendingIndex: batch.size, row, said, keys, wants }
    batch.set(row.copy, pending)
    if (spares !== null && !await isNamed()) this.#parts.offers.spared_.note(`${logId}/${domain}`, spares, row.at, row.id)
    if (noted === true) this.#calls.del_(EntryKeys.named(logId, domain, row.id))
    if (on !== null && said !== null && hasPrograms(log, on) && await this.#parts.offers.votesNow_(log, on, by)) await this.#parts.offers.noteNamed_(logId, on, (readVote(said.head, said.parts)?.list ?? []).map(l => bytesToHex(l.copy)), wants)
    if (on !== null && by === this.#parts.voter.voterKey_(log).id) await this.#parts.voter.forgot_(log, await this.#parts.voter.voterOf_(log))
    return pending
  }

  /** Note the sign-in that a guest's entry from another copy carries (signals). */
  async noteGuest_(log: HostLogState, row: StoredLogEntry): Promise<void> {
    const { genesis } = log, { logId } = genesis, spec = domainRecordOf(log.authority.began, row.domain)
    if (row.entry === undefined || spec === undefined || domainLabel(spec) !== 'public') return
    const entry = readEntry(decodeEntry(row.entry)), registers = await this.#parts.authority.registersBefore_(log, row.at), topic = entry.commands[0]?.topic
    if (topic === undefined || isJoined(registers, entry.by)) return
    const guest = guestStanding(authorityGenesisOf(genesis), registers, entry, topic, row.at)
    const signedIn = guest !== undefined && guest.joins === undefined && guest.account !== null ? signedInGuestOf(entry) : null
    if (signedIn === null) return
    const key = EntryKeys.signedInGuest(logId, entry.by)
    this.#calls.put_(key, laterSignedInGuest(await this.#calls.get_<SignedInGuest>(key), signedIn))
  }
}
