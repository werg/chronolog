import { bytesToHex, hexToBytes, NO_STEP, type PrincipalId, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { entryCopy, type EntrySealing, type LogEntry, type Vote } from '@chronolog/kernel'
import type { BytesStore } from '@chronolog/records'
import { openEnds } from './authority-ends.js'
import { systemClock } from './clock.js'
import { assertionOf, turnsPage } from './authority-fold.js'
import type { AuthorityRegisters } from './authority-registers.js'
import { domainLabel } from './domain-records.js'
import { type SealedCopy, sealFor, votedOn, votesDomain } from './entry-log.js'
import { type ResolvedSettlement, settlementOf } from './log-anchors.js'
import type { SessionAsks } from './log-session-asks.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionChanges } from './log-session-changes.js'
import type { SessionCommittees } from './log-session-committees.js'
import type { SessionDecisions } from './log-session-decisions.js'
import { commandTopics } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import { endsIn } from './log-session-ends.js'
import type { SessionFolding } from './log-session-folding.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import type { SessionGivenUp } from './log-session-given-up.js'
import type { SessionHost } from './log-session-host.js'
import { pseudonymHash } from './log-session-identity.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import { trials } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import { placeAfter, type SessionLiveFolds } from './log-session-live-folds.js'
import { SessionMembers } from './log-session-members.js'
import type { PageTurn } from './log-session-ordering.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPeerAccess } from './log-session-peer-access.js'
import type { SessionPresence } from './log-session-presence.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionPublishing } from './log-session-publishing.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionSending } from './log-session-sending.js'
import type { SessionStatus } from './log-session-status.js'
import type { SessionTags, TagGroups } from './log-session-tags.js'
import type { SessionTimes } from './log-session-times.js'
import type { LogSessionTrialsAccess, SessionTrials } from './log-session-trials.js'
import type { LogSessionOptions } from './log-session-types.js'
import type { SessionVotesHost } from './log-session-votes.js'
import type { EntryOffer } from './log-session-wire-limits.js'
import type { Bare, OwnVote } from './own-votes.js'
import { endsPeriod, settlingTimes, VOTING_PERIODS } from './periods.js'
import { LISTED_AT_ONCE } from './vote-book.js'
import { mayLie, voteWeights } from './vote-decision.js'
import { askedPause, CLOCK_NOISE_MS, closesThrough, deadlineDates, DEADLINES_KEPT, type OpenDate, voteDueAt, type VotePace } from './vote-due.js'

/** A held entry at its place in the fold: by its author time and id, or, once settled on the `settled-sequence` lane, its rank. */
const NOBODY_VOTES: ReadonlySet<string> = new Set()

/** Dates remembered of when this device came to know of an entry, for each domain: more than any voter leaves open for long. */
const MAX_KNOWN_SINCE = 8_192

/** What a voter may list (`#votable`): the entry, or what is seen of one that this device can't open. */
interface Votable { readonly copy: string; readonly t: number; readonly last: number; readonly at: number | null; readonly entry: LogEntry | SealedCopy }

/** The policy a device votes under, and until when: +Infinity while it is a signer. */
interface Voting { readonly policy: ResolvedSettlement; readonly until: number }

interface VotingDuty extends Voting { readonly domain: string }

/** What `SessionVoting` uses of the session. */
export interface SessionVotingParts extends Pick<SessionBase, 'entries' | 'genesis' | 'identity' | 'keyOf' | 'logId' | 'members' | 'now' | 'orderingKey' | 'piece' | 'votes'> {
  readonly host: Pick<SessionHost, 'at_' | 'host' | 'hostNow_' | 'online' | 'withHostClock_'>
  readonly publishing: Pick<SessionPublishing, 'contentHere_' | 'declaredContent_'>
  readonly programs: Pick<SessionPrograms, 'factFuel'>
  readonly keyring: Pick<SessionKeyring, 'getGroupKey' | 'sealsAt_'>
  readonly changes: Pick<SessionChanges, 'submitAuthority'>
  readonly outbox: Pick<SessionOutbox, 'pendingOutbox_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'checkpointBases_'>
  readonly judging: Pick<SessionJudging, 'lookAgain_' | 'maxFutureSkew_' | 'namedBy_' | 'sealedTooOld_'>
  readonly lanes: Pick<SessionBatchLanes, 'certifies_' | 'futureCertificates_' | 'giveWanted_' | 'ingestCertificates' | 'lanePositions_' | 'laneRecord_' | 'nextBatchDueAt_' | 'rulesOrdered_' | 'sequenceMoved_' | 'sequences_'>
  readonly committees: Pick<SessionCommittees, 'committeeLinks_'>
  readonly givenUp: Pick<SessionGivenUp, 'validates'>
  readonly decisions: Pick<SessionDecisions, 'byTopic_' | 'finalityBindings_' | 'held_' | 'sequencePolicy_' | 'settlement_' | 'verifiers_'>
  readonly status: Pick<SessionStatus, 'factStatus'>
  readonly asks: Pick<SessionAsks, 'askBudget_' | 'asks_' | 'rushes_'>
  readonly own: Pick<SessionOwnWrites, 'copiesOf_' | 'heldBackWrites_'>
  readonly times: Pick<SessionTimes, 'writingNow_'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine_'>
  readonly live: Pick<SessionLiveFolds, 'foldMoves_' | 'foldRows_' | 'keepFolded_' | 'runs_'>
  readonly refolding: Pick<SessionRefolding, 'refold_' | 'refoldVoted_' | 'whileRunning_'>
  readonly peers: Pick<SessionPeerAccess, 'ingestPeerEntries' | 'tagLinks' | 'tagRelay' | 'takePeerVotes_' | 'withPeerVotes_'>
  readonly sending: Pick<SessionSending, 'handIn_' | 'noteThere_' | 'submitEntries_' | 'withoutKnown_'>
  readonly domains: Pick<SessionDomains, 'allDomains_' | 'domainOf' | 'engines_' | 'specOf_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'notifyChange_' | 'whileOpen_'>
}

/** What this device votes on, when, and sending its votes. */
export class SessionVoting {
  readonly #parts: SessionVotingParts

  constructor(parts: SessionVotingParts) {
    this.#parts = parts
  }

  /** Votes by tag (log-session-tags.ts), once voting has loaded. */
  get tags(): SessionTags | null { return this.#parts.members.on?.tags ?? null }

  /** Whether this device votes (a replaced signer until it closed its segment), or signs batches as a sequencer, for any domain of the log now. */
  get signsFinality(): boolean {
    for (const domain of this.#parts.domains.allDomains_()) {
      if (this.votingPolicy_(domain) !== null || this.#parts.lanes.sequences_(domain) !== null) return true
    }
    return false
  }

  /** Through which time this device has closed `domain` as a voter. */
  #closedHere(domain: string): number {
    if (domain === AUTHORITY_DOMAIN && this.#parts.lanes.rulesOrdered_()) return this.#parts.lanes.laneRecord_(domain)?.chain.atMs ?? Number.NEGATIVE_INFINITY
    return this.#parts.votes.held_(domain)?.closedThrough(this.#parts.votes.self_) ?? Number.NEGATIVE_INFINITY
  }

  /**
   * The policy this device votes on `domain` under, and until when (`until`; +Infinity while it is
   * a signer now). One that was rotated away, removed or demoted closes the time it signed for: its
   * votes up to then count, and where the others are too few nothing after its last closing would be
   * final without it. Null once it has closed that.
   */
  votingPolicy_(domain: string): Voting | null {
    const bindings = this.#parts.decisions.finalityBindings_(domain), closed = this.#closedHere(domain)
    for (let i = bindings.length - 1; i >= 0; i--) {
      const policy = settlementOf(bindings[i]!.verifier)
      // A time that a step ended is decided by the votes it names
      if (policy === null || bindings[i + 1]?.goesOn !== undefined) continue
      const until = Math.min(this.#signsUntil(domain, policy), i + 1 < bindings.length ? bindings[i + 1]!.from - 1 : Number.POSITIVE_INFINITY)
      if (until >= bindings[i]!.from && closed < until) return { policy, until }
    }
    return null
  }

  /** Those who vote while they are there (member-presence.ts); null where nobody does, or until the code for it is here. */
  #presence(): SessionPresence | null { return this.#parts.decisions.settlement_(AUTHORITY_DOMAIN)?.oneLiarIn == null ? null : this.#parts.members.for(AUTHORITY_DOMAIN)?.presence ?? null }
  /** Who said to this device at the last call that they are there (`SessionPresence.take`): a link brought it. Null where nobody asks, or until the code for it is here. */
  get hereLinks(): Pick<SessionPresence, 'take' | 'tell'> | null { return this.#presence() }

  /** Whether `id` votes on `domain` now, or this device still owes it votes: it is given the domain's entries for that, also where it can't open them. */
  votesOnDomain(name: string, id: PrincipalId = this.#parts.identity.id): boolean {
    const domain = this.#parts.domains.domainOf(name)
    if (id === this.#parts.identity.id) return this.votingPolicy_(domain) !== null
    const binding = this.#parts.decisions.finalityBindings_(domain).at(-1), policy = binding === undefined ? null : settlementOf(binding.verifier)
    return policy !== null && this.#signsUntil(domain, policy, id) === Number.POSITIVE_INFINITY
  }

  /** The last time that `me` is a signer of `policy` in `domain` for: +Infinity for a key it lists or a role it holds, -Infinity where it never was one. */
  #signsUntil(domain: string, policy: ResolvedSettlement, me: PrincipalId = this.#parts.identity.id): number {
    const view = this.#parts.authority.view_
    if ((policy.oneLiarIn === null || view === null) && policy.keys.includes(me)) return Number.POSITIVE_INFINITY
    if ((policy.holders.length === 0 && policy.oneLiarIn === null) || view === null) return Number.NEGATIVE_INFINITY
    // From where the authority starts here: what lies before its checkpoint is final
    const segments = view.signerSegments(domain, policy, view.startsAtMs === Number.NEGATIVE_INFINITY ? view.startsAtMs : view.startsAtMs + 1, endsIn(this.#parts.decisions.finalityBindings_(domain)))
    const last = segments.findLastIndex(s => s.signers.includes(me))
    return last < 0 ? Number.NEGATIVE_INFINITY : last + 1 < segments.length ? segments[last + 1]!.from - 1 : Number.POSITIVE_INFINITY
  }

  /**
   * What a voter may still list of `domain` in a vote dated `atMs`: copies of held entries, with their times. One that hides its date (`at`) has any
   * from the start to `last`, and counts as dated a moment after this device first knew of it (`t`): so far the clocks of two devices differ anyway.
   */
  * #votable(domain: string, atMs = this.#parts.now()): Generator<Votable> {
    if (domain === AUTHORITY_DOMAIN) {
      if (this.#parts.lanes.rulesOrdered_()) { for (const { entry, t } of this.#parts.authority.view_?.unplaced() ?? []) yield { copy: entry.id, t, last: t, at: t, entry }; return }
      for (const [id, entry] of this.#parts.authority.view_?.entries() ?? []) { const t = entry.head.at!; yield { copy: id, t, last: t, at: t, entry } }
      return
    }
    const base = this.#parts.bases.checkpointBases_.get(domain), heldBack = this.#parts.own.heldBackWrites_(domain), openly = this.#votesOpenly(domain)
    for (const [id, entry] of this.#parts.entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      // A vote naming a write kept back would hand it out
      if ((base && t <= base.throughMs) || heldBack.has(id)) continue
      for (const copy of this.#parts.own.copiesOf_(domain, [id])) yield { copy, t, last: t, at: openly && this.#parts.entries.row(domain, copy)!.at === 0 ? null : t, entry }
    }
    yield* this.#sealedVotable(domain, atMs)
  }

  /** Those of them that this device can't open. */
  * #sealedVotable(domain: string, atMs = this.#parts.now()): Generator<Votable> {
    const base = this.#parts.bases.checkpointBases_.get(domain), book = this.#parts.votes.held_(domain), skew = this.#parts.judging.maxFutureSkew_(domain)
    for (const sealed of this.#parts.entries.sealed(domain)) {
      const { at, row: { copy } } = sealed
      if (base && at !== null && at <= base.throughMs) continue
      const known = this.knownSince_.get(domain)?.get(copy)
      const t = at ?? (known === undefined ? book?.datesListed(this.#parts.votes.self_, copy)?.first ?? atMs : known + CLOCK_NOISE_MS)
      yield { copy, t, last: at ?? t + skew, at, entry: sealed }
    }
  }

  /** Whether `domain` is private and this device has no key of its group. */
  blindOn_(domain: string): boolean { const label = domainLabel(this.#parts.domains.specOf_(domain)); return label !== undefined && label !== 'public' && this.#parts.keyring.getGroupKey(label) === null }

  /** Whether this device's votes on `domain` can be read by everybody: it has no key that the group still writes under. They say no more then than anybody sees. */
  #votesOpenly(domain: string): boolean {
    const label = domainLabel(this.#parts.domains.specOf_(domain))!
    return this.blindOn_(domain) || (label !== 'public' && !this.#parts.keyring.sealsAt_(label, this.#parts.keyring.getGroupKey(label)!.epoch, Number.MAX_SAFE_INTEGER))
  }

  /** The dates at which `domain` has to be closed for the sake of its deadlines, once it is closed through `closed`. A device that can't read it learns of them by being asked. */
  #deadlineDates(domain: string, closed: number): readonly OpenDate[] {
    const open = (this.#parts.domains.engines_.get(domain)?.ahead.deadlines ?? []).filter(t => t > closed)
    return open.length === 0 ? open as [] : deadlineDates(open.slice(0, DEADLINES_KEPT), open.length > DEADLINES_KEPT ? open.at(-1) : undefined, closed, this.#parts.now())
  }

  /**
   * Whether `entry` is dated before a deadline it goes by, and came here only after that had passed: nobody can tell whether it was written then. This device
   * shuts it out, unless another voter had it in time.
   */
  #afterDeadline(domain: string, copy: string, entry: LogEntry): boolean {
    const engine = this.#parts.domains.engines_.get(domain)?.ahead, known = this.knownSince_.get(domain)?.get(copy)
    if (known === undefined || engine === undefined || engine.deadlines.length === 0) return false
    const first = commandTopics(entry).reduce((t, _, i) => Math.min(t, engine.getOutcome(entry.id, i)?.deadlines?.first ?? Number.POSITIVE_INFINITY), Number.POSITIVE_INFINITY)
    if (first === Number.POSITIVE_INFINITY) return false
    const inTime = first + this.#parts.decisions.settlement_(domain)!.quietMs
    return known > inTime && this.#parts.votes.held_(domain)?.othersListed(copy, this.#parts.votes.self_, inTime) !== true
  }

  /**
   * Whether this device's next vote lists this copy for the first time. One whose content isn't here isn't listed: it is closed over all the same,
   * so it doesn't hold up the others.
   */
  #unlisted(domain: string, { copy, at, entry }: Votable): boolean {
    if (domain === AUTHORITY_DOMAIN && this.#parts.lanes.rulesOrdered_()) return true
    const book = this.#parts.votes.held_(domain), self = this.#parts.votes.self_
    // Listed without its date, it is listed again where that turns out later than the vote
    if (at === null ? book?.listedBy(self, copy) === true : book?.vote(self, copy, at) === 'accept') return false
    if (domain === AUTHORITY_DOMAIN && !('row' in entry) && entry.says.some(said => assertionOf(said)?.relation === 'present') && this.#presence()?.rightly(entry)?.rightly !== true) return false
    if (!('row' in entry) && domain !== AUTHORITY_DOMAIN && this.#afterDeadline(domain, copy, entry)) return false
    return (!('row' in entry) || this.#mayStand(domain, entry)) && this.#parts.publishing.contentHere_(domain, entry)
  }

  /**
   * Whether a sealed entry that this device can't open has a place in the log, as the log's service checks one: its author may write at its date,
   * under a key that the group still wrote under then. Its signature and that it isn't dated ahead were checked before it was held.
   */
  #mayStand(domain: string, { row, by, at, epoch }: SealedCopy): boolean {
    const view = this.#parts.authority.view_, label = domainLabel(this.#parts.domains.specOf_(domain))!, group = view?.latest().registers.groups.get(label)
    if (view === null || group?.epochs.has(epoch) !== true || view.withdrawn(domain, row.id)) return false
    const t = at ?? this.#parts.now()
    if (t < this.#parts.genesis.createdAtMs || t < view.startsAtMs || this.#parts.judging.sealedTooOld_(domain, row.copy, epoch, t)) return false
    if (at !== null) return view.can(by, 'write', this.#parts.logId, t)
    const key = this.#parts.keyOf(by)
    return key !== null && group.pseudonyms.get(epoch)?.has(pseudonymHash(key)) === true
  }

  /** By domain, when this device came to know of each entry (its copy's id, an authority entry's own): voters wait a little for what else is on its way. One that isn't here it has known for long. */
  readonly knownSince_ = new Map<string, Map<string, number>>()
  noteKnown_(domain: string, id: string): void {
    let known = this.knownSince_.get(domain)
    if (known === undefined) this.knownSince_.set(domain, known = new Map<string, number>())
    if (known.has(id)) return
    if (known.size >= MAX_KNOWN_SINCE) for (const old of [...known.keys()].slice(0, MAX_KNOWN_SINCE / 2)) known.delete(old)
    known.set(id, this.#parts.now())
    this.#parts.asks.askBudget_.came(domain)
  }

  /**
   * What this device hasn't closed of `domain` as its voter. The authority is closed past the entries of every domain, since no domain is final
   * further than it is. `until`: a voter that is none any more closes the time it was one for.
   */
  #openDates({ domain, policy, until }: { readonly domain: string; readonly policy: VotePace; readonly until: number }): OpenDate[] {
    const { intervalMs } = policy, pause = (d: string) => ({ pauseMs: askedPause(policy, this.#parts.asks.rushes_.get(d)) })
    const asks = (d: string) => this.#parts.asks.asks_.get(d) ?? [], asked = (d: string, t: number) => asks(d).some(a => a.throughMs === t)
    const closed = this.#closedHere(domain), open: OpenDate[] = [], since = (d: string, id: string): number => this.knownSince_.get(d)?.get(id) ?? Number.NEGATIVE_INFINITY
    for (const one of this.#votable(domain)) {
      const { copy, t, last, entry } = one
      if (last <= closed) continue
      const known = since(domain, copy), whole = this.#parts.publishing.contentHere_(domain, entry)
      if (t > closed) open.push({ t, knownMs: Math.max(known, t), unlisted: this.#unlisted(domain, one), asked: asked(domain, t), ...pause(domain), ...(whole ? {} : { holdsMs: Math.max(known, t) + intervalMs }) })
      if (last > t) open.push({ t: last, knownMs: Math.max(known, last), unlisted: this.#unlisted(domain, one) })
    }
    // Also where nothing is dated there: whoever asks may wait to hear that an entry of theirs can't count any more
    for (const { throughMs: t, heardMs } of asks(domain)) if (t > closed) open.push({ t, knownMs: Math.max(heardMs, t), unlisted: false, asked: true, ...pause(domain) })
    if (domain !== AUTHORITY_DOMAIN) open.push(...this.#deadlineDates(domain, closed))
    // Whoever had a right until then could still date something before that
    if (this.#parts.authority.view_ !== null) for (const end of openEnds(authorityGenesisOf(this.#parts.genesis), this.#parts.authority.view_.latest().registers, domain, closed)) open.push({ ...end, unlisted: false })
    // The next voters wait for these
    if (domain === AUTHORITY_DOMAIN) open.push(...(this.#presence()?.openDates() ?? []).filter(({ t }) => t > closed))
    if (domain === AUTHORITY_DOMAIN) for (const d of this.#parts.domains.specs_.keys()) {
      const order = this.#parts.decisions.sequencePolicy_(d)
      if (order === null && this.#parts.decisions.settlement_(d) === null) continue
      // Batches go by the authority as far as it is final, and by none from longer ago than `rulesMs`. So it need not be closed for each of them:
      // from half of that on it is, before one has to wait for it. After a longer pause whoever orders asks for it
      const from = Math.max(order === null ? closed : closed + (this.#parts.decisions.finalityBindings_(d).at(-1)?.rulesMs ?? order.windowMs) / 2, this.#parts.bases.checkpointBases_.get(d)?.throughMs ?? Number.NEGATIVE_INFINITY)
      // Those of a calendar everybody has known for long
      const byTopic = this.#parts.decisions.byTopic_(d)
      for (const { copy, t } of this.heldTimes_(d)) if (t > from) open.push({ t, ...byTopic ? { byTag: true } : {}, knownMs: byTopic ? t : Math.max(since(d, copy), t), unlisted: false, asked: byTopic || asked(d, t), ...pause(d) })
      for (const { throughMs: t, heardMs } of asks(d)) if (t > from) open.push({ t, knownMs: Math.max(heardMs, t), unlisted: false, asked: true, ...pause(d) })
      if (!byTopic && order === null) open.push(...this.#deadlineDates(d, from))
    }
    // Whoever lost the right to write could still date something before that
    else for (const { id, t } of this.pageTurns_()) if (t > closed) open.push({ t, knownMs: Math.max(since(AUTHORITY_DOMAIN, id), t), unlisted: false, asked: asked(AUTHORITY_DOMAIN, t), ...pause(AUTHORITY_DOMAIN) })
    // None closes past this device's own write, dated and still being written: the vote after it lists it
    for (const { at, untilMs } of this.#parts.times.writingNow_(domain)) open.push({ t: at, knownMs: at, unlisted: false, holdsMs: untilMs })
    if (Number.isFinite(until)) open.push({ t: until, knownMs: until + 1, unlisted: false })
    return open
  }

  #turns: { readonly of: number; readonly dates: readonly PageTurn[] } = { of: 0, dates: [] }
  /** The authority's entries that every domain is closed past (`turnsPage`). */
  pageTurns_(): readonly PageTurn[] {
    const entries = this.#parts.authority.view_?.entries()
    if (entries === undefined || (entries.size === this.#turns.of && !this.#parts.lanes.rulesOrdered_())) return this.#turns.dates
    const { registers } = this.#parts.authority.view_!.latest()
    const voting = new Set(this.#parts.domains.allDomains_().flatMap(d => this.#parts.decisions.finalityBindings_(d).flatMap(b => { const { holders = [] } = settlementOf(b.verifier) ?? {}; return holders.length === 0 ? [] : ['anchor', ...holders] })))
    this.#turns = { of: entries.size, dates: [...entries.values()].filter(e => turnsPage(e, voting, registers)).map(e => ({ id: e.id, t: this.#parts.authority.view_!.positionOf(e), votesOnly: !turnsPage(e, NOBODY_VOTES, registers) })) }
    return this.#turns.dates
  }

  /**
   * What this device says about `domain` in a vote dated `atMs`: the copies it holds and has not listed, and that it has now listed
   * all it ever will that is dated up to `through`. Null where it has nothing to say. More than one vote holds goes on in the
   * next, and only the last one closes.
   */
  #say(domain: string, through: number, atMs: number): Partial<Vote> | null {
    const book = this.#parts.votes.book_(domain), closed = this.#closedHere(domain)
    const list: { readonly copy: string; readonly t: number; readonly at: number | null }[] = []
    // A listing says nothing about a date later than its vote: before a hidden one is closed over, it is listed again
    const again: { readonly copy: string; readonly t: number; readonly at: null }[] = []
    for (const one of this.#votable(domain, atMs)) {
      const { copy, t, last, at } = one
      // What it has closed it can't list any more. Until then it accepts, also as a signer who was away
      // One dated ahead of its clock waits: a vote counts for nothing dated later than itself
      if (last <= closed || t > atMs) continue
      if (this.#unlisted(domain, one)) list.push({ copy, t, at })
      else if (at === null && (book.datesListed(this.#parts.votes.self_, copy)?.last ?? Number.POSITIVE_INFINITY) < Math.min(last, through)) again.push({ copy, t, at })
    }
    // The oldest go first, since a later vote would be too late for them
    list.sort((a, b) => a.t - b.t || (a.copy < b.copy ? -1 : 1))
    const closing = through >= 0 && through > closed
    if (closing) list.push(...again)
    if (list.length === 0 && !closing) return null
    const closes = closing && list.length <= LISTED_AT_ONCE
    return {
      list: list.slice(0, LISTED_AT_ONCE).map(({ copy, at }) => ({ copy: hexToBytes(copy), at })),
      closed: closes ? through : null,
    }
  }

  /** The domains this device votes on, the authority first: no other is final further than it is. Topics settled singly have votes of their own (`SessionPlaces`). */
  #duties(): readonly VotingDuty[] {
    return this.#parts.domains.allDomains_().flatMap(domain => { const voting = this.#parts.decisions.byTopic_(domain) ? null : this.votingPolicy_(domain); return voting === null ? [] : [{ domain, ...voting }] })
  }

  /** When whoever orders the rules closes them next because somebody waits for that, or null. */
  rulesDueAt_(): number | null {
    const policy = this.#parts.lanes.laneRecord_(AUTHORITY_DOMAIN)?.policy
    return policy == null ? null : voteDueAt(policy, this.#openDates({ domain: AUTHORITY_DOMAIN, policy, until: Number.POSITIVE_INFINITY }), this.#closedHere(AUTHORITY_DOMAIN), this.#parts.now())
  }

  /** When this device next votes on `domain` (`voteDueAt`), or null. */
  #voteDueOn(duty: VotingDuty): number | null {
    return voteDueAt(duty.policy, this.#openDates(duty), this.#parts.votes.held_(duty.domain)?.tip(this.#parts.votes.self_)?.atMs ?? null, this.#parts.now())
  }

  /**
   * Give the votes this device owes as a signer of each domain's policy, when due (`voteDueAt`): they list the copies it holds and has
   * not listed, and close the time it has known the entries of. Returns them, by domain (they are
   * stored and on their way; a sync sends them again until the service has them).
   */
  async publishVotes(): Promise<readonly (OwnVote & { readonly domain: string })[]> {
    this.#parts.life.assertOpen_()
    if (this.#parts.lanes.futureCertificates_.length > 0) await this.#parts.lanes.ingestCertificates(this.#parts.lanes.futureCertificates_.splice(0))
    await this.#parts.judging.lookAgain_()
    const given: (OwnVote & { readonly domain: string })[] = []
    if (this.votesRead_ && this.#parts.votes.votes_) this.#parts.members.on?.tags.look()
    try {
      const duties = this.votesRead_ ? this.#duties() : [], due: VotingDuty[] = []
      for (const duty of duties) {
        // Declared content that lies here already counts at once
        this.#openDates(duty)
        await this.#parts.publishing.declaredContent_.looked()
        const at = this.#voteDueOn(duty)
        if (at !== null && at <= this.#parts.now()) due.push(duty)
      }
      // One signature for all of them: the vote on the authority names the others (`Vote.signs`)
      const others = due.filter(({ domain }) => domain !== AUTHORITY_DOMAIN), together = due.length > 1 && duties[0]?.domain === AUTHORITY_DOMAIN
      const say = (duty: VotingDuty) => (atMs: number) => this.#say(duty.domain, closesThrough(duty.policy, this.#openDates(duty), atMs), atMs)
      const all = async (domain: string, say: (atMs: number) => Partial<Vote> | null, bare: Bare = () => false) => {
        for (let last = Number.NEGATIVE_INFINITY; this.#parts.now() > last;) {
          const vote = await this.#parts.votes.vote_(domain, say, bare)
          if (vote === null) break
          given.push({ ...vote, domain })
          last = vote.atMs
        }
      }
      for (const duty of others) await all(duty.domain, say(duty), () => together)
      if (together) {
        const { copies, signed } = await this.#parts.votes.unsigned(others.map(({ domain }) => domain)), first = due[0]!.domain === AUTHORITY_DOMAIN ? say(due[0]!) : () => null
        if (copies.length > 0) {
          const vote = await this.#parts.votes.vote_(AUTHORITY_DOMAIN, atMs => ({ ...first(atMs), signs: copies }))
          if (vote !== null) { given.push({ ...vote, domain: AUTHORITY_DOMAIN }); signed() }
        }
      }
      if (due[0]?.domain === AUTHORITY_DOMAIN) { const duty = due[0]; await all(AUTHORITY_DOMAIN, say(duty), said => this.#authorityByTag(duty, said)) }
      // Where that came to nothing, now or before this device stopped, each has its own
      for (const { domain } of duties) if (domain !== AUTHORITY_DOMAIN && this.#parts.votes.isBare_(domain)) await this.#parts.votes.show_(domain)
    } finally {
      // Those of all domains in one request
      if (given.length > 0) this.votesGoOut_()
      await this.#parts.refolding.refoldVoted_()
    }
    await this.#parts.members.on?.closings.look()
    await this.#parts.members.on?.places.look()
    // Not waited for: with a service it is on its way there and back
    void this.#parts.life.whileOpen_(async () => { await this.#presence()?.look() }).catch(() => undefined)
    return given
  }

  /**
   * Those who vote on the authority, for votes by tag; null where they sign each. They do where no domain settles its topics by itself: then the authority is closed only
   * when something is written.
   */
  #authorityTagGroups(): TagGroups | null {
    const view = this.#parts.authority.view_, policy = this.#parts.decisions.settlement_(AUTHORITY_DOMAIN)
    if (view === null || policy === null || ![...this.#parts.domains.specs_.keys()].some(d => this.#parts.decisions.byTopic_(d))) return null
    const now = this.#parts.now(), hour = Math.floor(now / VOTING_PERIODS.periodMs), known = this.#authorityTags, at = view.latest().registers
    if (known?.at === at && known.policy === policy && known.hour === hour) return known.groups
    const segments = view.signerSegments(AUTHORITY_DOMAIN, policy, Math.max(now, view.startsAtMs + 1)), first = segments.findLastIndex(s => s.from <= now)
    const all = segments.slice(Math.max(first, 0)).map(voters => { const { accept, refuse } = voteWeights(policy, voters); return { voters, enough: Math.max(accept, refuse) } })
    const own = all.filter(({ voters }) => voters.signers.includes(this.#parts.identity.id)), groups = { open: own.filter(({ voters }) => voters.from <= now), all: own }
    this.#authorityTags = { at, policy, hour, groups, voters: new Set(all.flatMap(({ voters }) => voters.signers)) }
    return groups
  }
  #authorityTags: { readonly at: AuthorityRegisters; readonly policy: ResolvedSettlement; readonly hour: number; readonly groups: TagGroups; readonly voters: ReadonlySet<PrincipalId> } | null = null

  /** Everybody whose votes may go by tag. */
  #tagVoters(): ReadonlySet<PrincipalId> {
    const places = this.#parts.members.on?.places.voters() ?? new Set<PrincipalId>(), authority = this.#authorityTagGroups() === null ? null : this.#authorityTags!.voters, known = this.#allTagVoters
    if (authority === null) return places
    if (known?.places === places && known.authority === authority) return known.all
    const all = new Set([...places, ...authority])
    this.#allTagVoters = { places, authority, all }
    return all
  }
  #allTagVoters: { readonly places: ReadonlySet<PrincipalId>; readonly authority: ReadonlySet<PrincipalId>; readonly all: ReadonlySet<PrincipalId> } | null = null

  /** Whether a vote on the authority may go without its signature: one that only moves its time on for closings of topics, within a period. Whatever is written there, and who is there, everybody has to hear. */
  #authorityByTag(duty: VotingDuty, { list = [], closed = null }: Partial<Vote>): boolean {
    const closedMs = this.#closedHere(AUTHORITY_DOMAIN)
    return list.length === 0 && closed !== null && !endsPeriod(VOTING_PERIODS, closedMs, closed) &&
      this.#openDates(duty).every(({ t, byTag }) => byTag === true || t > closed || t <= closedMs) && this.#parts.members.on?.tags.byTag(AUTHORITY_DOMAIN) === true
  }

  /** Have a signature stand for all that this device said by tag so far, before it leaves: nobody else could show it to others. */
  async showVotes(): Promise<void> {
    if (!this.votesRead_) return
    for (const domain of this.#parts.domains.allDomains_()) if (this.#parts.votes.isBare_(domain)) { await this.#parts.votes.show_(domain); this.votesGoOut_() }
  }

  /** The dates of what is held of `domain`, to close past, each with its copy. One that is hidden here has two: when it was listed, and the latest it can be. */
  * heldTimes_(domain: string): Generator<{ readonly copy: string; readonly t: number }> {
    if (this.#parts.decisions.byTopic_(domain)) {
      const policy = this.#parts.decisions.settlement_(domain)!, genesisMs = this.#parts.genesis.createdAtMs
      for (const { copy, head } of this.#parts.entries.known.get(domain)?.values() ?? []) for (const t of settlingTimes(policy, genesisMs, head.at!)) yield { copy, t }
      return
    }
    for (const f of this.#parts.entries.known.get(domain)?.values() ?? []) yield { copy: f.copy, t: f.head.at! }
    for (const { copy, t, last } of this.#sealedVotable(domain)) { yield { copy, t }; if (last > t) yield { copy, t: last } }
  }

  /**
   * When `publishVotes` next owes a vote (device clock), or null while it owes none. Nothing else wakes a quiet signer once the
   * writes stop, so a session schedules a sync then.
   */
  nextVoteDueAt(): number | null {
    let next = Number.POSITIVE_INFINITY
    if (this.#parts.votes.error_ === null) {
      for (const duty of this.#duties()) next = Math.min(next, this.#voteDueOn(duty) ?? Number.POSITIVE_INFINITY)
      next = Math.max(Math.min(next, this.#parts.members.on?.closings.dueAt() ?? Number.POSITIVE_INFINITY, this.#parts.members.on?.places.dueAt() ?? Number.POSITIVE_INFINITY), this.#parts.votes.leftUntil_)
    }
    next = Math.min(next, this.#parts.lanes.nextBatchDueAt_() ?? Number.POSITIVE_INFINITY, this.#presence()?.dueAt() ?? Number.POSITIVE_INFINITY)
    return Number.isFinite(next) ? next : null
  }

  #confirmGroup(domain: string, factId: string) {
    const entry = this.#parts.decisions.held_(domain)?.get(factId)
    if (entry === undefined) return null
    const at = entry.head.at!
    if (domain !== AUTHORITY_DOMAIN) return this.#parts.decisions.byTopic_(domain) ? this.#parts.members.on?.places.groupFor(domain, commandTopics(entry)[0]!, at) ?? null : null
    const policy = this.#parts.decisions.settlement_(AUTHORITY_DOMAIN), seg = policy === null ? undefined : this.#parts.authority.view_?.signerSegments(AUTHORITY_DOMAIN, policy, at).findLast(s => s.from <= at)
    return policy === null || seg === undefined ? null : { voters: seg, liars: mayLie(policy, seg) }
  }

  /** Ask `L + 1` members of the group deciding `factId` to confirm its standing by tag instead of triggering signed votes. */
  askConfirm(name: string, factId: string): boolean {
    const domain = this.#parts.domains.domainOf(name)
    return this.#parts.status.factStatus(domain, factId) === 'final' || this.#parts.members.for(domain)?.tags.askConfirm(domain, factId) === true
  }

  /**
   * Whether the votes of this key that others hold were read once: with a service, by a boot or a pull. A device whose store was lost would otherwise begin
   * a second chain, and so would a session that only reads on (`checkBases`) beside the one that votes.
   */
  get votesRead_(): boolean { return this.#parts.piece === null && (this.#parts.host.host === null || this.#parts.host.at_.lastBoot !== null || this.#parts.host.at_.pulledVotes) }

  /** Why this device votes no more (`SessionVotes.error_`), or why it only lists and closes and takes no part in agreeing (`SessionClosings.error`, `SessionPlaces.error`). Null while all is well. */
  get votingError(): string | null { return this.#parts.votes.error_ ?? this.#parts.members.on?.closings.error ?? this.#parts.members.on?.places.error ?? null }

  /** Resolves when this device has said what it has to say by now where voters agree with each other. `publishVotes` doesn't wait for that. */
  async agreeing(): Promise<void> {
    const { on } = this.#parts.members
    await on?.closings.settled()
    await on?.places.settled()
  }

  votesHost_(store: BytesStore | null): SessionVotesHost {
    return {
      logId: this.#parts.logId, identity: this.#parts.identity, store, clock: { now: () => this.#parts.now(), after: (ms, run) => systemClock.after(ms, run) },
      votesOn: domain => this.votesOn(domain),
      give: async (domain, entry, id) => {
        await this.#parts.life.whileOpen_(() => this.#parts.entries.give(votesDomain(domain), entry))
        const copy = entryCopy(hexToBytes(id), null)
        if (this.#parts.entries.row(votesDomain(domain), bytesToHex(copy))?.tagged === true) this.#parts.members.on?.tags.send(domain, copy, entry)
      },
      onlyTagged: (domain, copy) => this.#parts.entries.row(votesDomain(domain), copy)?.tagged === true,
      seal: async (domain, contents, id) => domainLabel(this.#parts.domains.specOf_(domain)) === 'public' ? null : this.sealVote(domain, contents, id),
      under: () => { const step = this.#parts.authority.view_?.latest().registers.signers.step; return step === undefined ? NO_STEP : { number: step.number, hash: step.hash } },
      evidence: (domain, e) => { this.#parts.decisions.verifiers_.evidence(domain, e) },
    }
  }

  #trialsLoad: Promise<SessionTrials> | null = null
  /** How this device takes entries of keys without a right, once loaded. */
  trialsHere_: SessionTrials | null = null
  trials_(): Promise<SessionTrials> {
    return this.#trialsLoad ??= trials().then(({ SessionTrials }) => this.trialsHere_ = new SessionTrials(this.#trialsAccess))
  }

  /** Whether the programs of a domain decide themselves what a key may do. */
  anybodyWrites_(domain: string): boolean {
    return domain !== AUTHORITY_DOMAIN && this.#parts.authority.view_?.latest().registers.programsDecide(domain, null) === true
  }

  /** Ask the service for the entries that it can't judge and this device can (`LogService.takeOffers`); they come over the signal stream. `opened`: that stream is a new one. */
  async takeOffers(opened = false): Promise<void> {
    if (this.trialsHere_ !== null || [...this.#parts.domains.specs_.keys()].some(domain => this.anybodyWrites_(domain))) await (await this.trials_()).takeOffers(opened)
  }

  /** An entry the service handed on (`ENTRY_OFFER_SIGNAL`). */
  async ingestOffer(offer: EntryOffer): Promise<void> { await (await this.trials_()).ingestOffer(offer) }
  /** Somebody judges again what the service can't. Whether a write of this device waited for that. */
  votersCame(): boolean { return this.trialsHere_?.votersCame() === true }
  /** Whether a write of this device that went to voters goes again with the next sync. */
  offersDue(): boolean { return this.trialsHere_?.offersDue() === true }

  /** Ask the links for what was let go here and is named since. */
  askAgain_(domain: string): void {
    const copies = this.#parts.entries.listedAgain(domain)
    if (copies.length > 0) for (const link of this.#parts.committees.committeeLinks_) link.askEntries(domain, copies)
  }

  /**
   * Keep a vote on `domain` that one of this device's keys signed (`encodeEntry`, or `encodeSentEntry` in a private
   * domain), then give it to the links and the service. It is durable here once this resolves; what the service did not
   * get goes with the next sync.
   */
  giveVote(domain: string, entry: Uint8Array): Promise<void> {
    return this.#parts.life.whileOpen_(async () => {
      await this.#parts.entries.give(votesDomain(domain), entry)
      this.votesGoOut_()
    })
  }

  /** Sends the votes without waiting: what the service did not get goes with the next sync. */
  votesGoOut_(): void {
    void this.#parts.refolding.whileRunning_(() => this.sendVotes_()).catch(() => undefined)
  }

  /** A vote's contents (`entryContents`) sealed for the readers of `domain` under the newest key held, or null while this device has none. */
  async sealVote(domain: string, contents: Uint8Array, id: Uint8Array): Promise<EntrySealing | null> {
    const label = domainLabel(this.#parts.domains.specOf_(domain))
    if (label === undefined || label === 'public') throw new Error(`VOTE_NOT_SEALED: everybody reads ${domain}`)
    const newest = this.#parts.keyring.getGroupKey(label)
    return newest === null || this.#votesOpenly(domain) ? null : sealFor(label, newest.key, contents, id)
  }

  /** The votes on `domain` held here whose signature holds and that this device can read, in no order. */
  votesOn(domain: string): readonly LogEntry[] { return this.#parts.entries.of(votesDomain(domain)) }

  /** Drop these copies of votes on `domain`, here and in the store: no link is offered them any more. */
  forgetVotes(domain: string, copies: readonly string[]): void {
    this.#parts.life.assertOpen_()
    this.#parts.entries.forget(votesDomain(domain), copies)
  }

  /** Calls `listener` with votes as they come, from wherever, or once they can be read. */
  onVotes(listener: (domain: string, votes: readonly LogEntry[]) => void): () => void {
    this.#parts.life.assertOpen_()
    return this.#parts.entries.on((domain, votes) => { const on = votedOn(domain); if (on !== null) listener(on, votes) })
  }

  async sendVotes_(): Promise<void> {
    const host = this.#parts.host.host
    if (host === null || !this.#parts.host.online) return
    await this.#parts.entries.send({
      one: (domain, items) => this.#parts.sending.submitEntries_(domain, items),
      all: async entries => {
        const taken = await this.#parts.host.withHostClock_(() => host.submitTogether(this.#parts.logId, { entries: entries.map(e => this.#parts.sending.withoutKnown_(e)) }))
        // Refused, each goes by itself and hears what is wrong with it, a key the service lacks too
        if (taken.ok) for (const [i, { copy, wants }] of taken.entries.entries()) {
          this.#parts.sending.handIn_(entries[i]!.domain, copy, entries[i]!.entry)
          this.#parts.sending.noteThere_(entries[i]!)
          if (wants !== undefined) await this.#parts.lanes.giveWanted_(votedOn(entries[i]!.domain)!, wants)
        }
        return taken.ok
      },
    })
  }

  get #trialsAccess(): LogSessionTrialsAccess {
    const parts = this.#parts
    return {
      logId: parts.logId,
      identity: parts.identity,
      orderingKey: parts.orderingKey,
      get host() { return parts.host.host },
      get online() { return parts.host.online },
      now: () => parts.now(),
      hostNow: () => parts.host.hostNow_(),
      withHostClock: call => parts.host.withHostClock_(call),
      whileRunning: run => parts.refolding.whileRunning_(run),
      get authorityView() { return parts.authority.view_ },
      domainSpecs: parts.domains.specs_,
      entries: parts.entries,
      trial: {
        live: domain => parts.domains.engines_.get(domain),
        begin: domain => parts.folding.rebuildDomainEngine_(domain),
        moves: domain => parts.live.foldMoves_.get(domain)?.count ?? 0,
        rest: async domain => { await parts.live.runs_.get(domain)?.over },
        ordered: domain => parts.lanes.laneRecord_(domain) !== undefined,
        place: domain => parts.lanes.lanePositions_.get(domain) ?? placeAfter(parts.bases.checkpointBases_.get(domain)),
        mostFuel: domain => parts.programs.factFuel(domain),
        fold: (domain, engine, rows, given, committed) => parts.live.foldRows_(engine, domain, rows, { given, committed }),
        passed: (domain, row, folded) => { parts.live.keepFolded_(domain, row, folded, parts.authority.view_?.version ?? -1) },
        now: () => parts.now(),
      },
      certifies: domain => parts.lanes.certifies_(domain),
      votingPolicy: domain => this.votingPolicy_(domain),
      namedBy: (domain, name) => parts.judging.namedBy_(domain, name),
      copiesOf: (domain, ids) => parts.own.copiesOf_(domain, ids),
      waits: id => parts.outbox.pendingOutbox_.some(item => item.factId === id),
      askAgain: domain => { this.askAgain_(domain) },
      rebuildDomainEngine: domain => parts.folding.rebuildDomainEngine_(domain),
      sequenceMoved: (domain, why) => { parts.lanes.sequenceMoved_(domain, why) },
      ingestPeerEntries: (...args) => parts.peers.ingestPeerEntries(...args),
    }
  }

  /** What voting members do together (`log-session-members.ts`), once a domain asks for it. */
  makeMembers_(options: LogSessionOptions): SessionMembers {
    const { engine } = options
    const voting = {
      votes: this.#parts.votes, clock: { now: () => this.#parts.now(), after: options.after ?? ((ms: number, run: () => void) => systemClock.after(ms, run)) }, engine: engine === undefined ? null : () => engine('bft-qc'),
      mayVote: () => this.votesRead_ && this.#parts.votes.votes_,
      // No sync follows it: the others wait for it now
      given: () => { this.votesGoOut_(); void this.#parts.life.whileOpen_(() => this.#parts.refolding.refoldVoted_()).catch(() => undefined) },
    }
    return new SessionMembers({
      closings: voting,
      places: { ...voting, tags: () => this.#parts.members.on?.tags ?? null },
      tags: {
        logId: this.#parts.logId, identity: this.#parts.identity, store: options.store ?? null, now: () => this.#parts.now(), links: () => this.#parts.peers.tagLinks, relay: () => this.#parts.peers.tagRelay, domains: () => this.#parts.domains.allDomains_(), tagsFrom: options.tagsFrom,
        wrapKeyOf: id => this.#parts.authority.view_?.latest().registers.wrapKeys.get(id),
        // Whoever can't open a domain couldn't check whose a vote is
        groups: domain => (domain === AUTHORITY_DOMAIN ? this.#authorityTagGroups() : domainLabel(this.#parts.domains.specs_.get(domain)) === 'public' ? this.#parts.members.on?.places.tagGroups(domain) ?? null : null),
        voters: () => this.#tagVoters(),
        member: id => this.#parts.authority.view_?.latest().registers.wrapKeys.has(id) === true,
        groupFor: (domain, factId) => this.#confirmGroup(domain, factId),
        statusOf: (domain, factId) => { const s = this.#parts.status.factStatus(domain, factId, true); return s === 'final' || s === 'accepted' || s === 'refused' ? s : null },
        onConfirm: domain => { this.#parts.life.notifyChange_([domain]) },
        last: domain => { const tip = this.#parts.votes.isBare_(domain) ? this.#parts.votes.held_(domain)?.tip(this.#parts.identity.id) : undefined; return tip === undefined ? null : bytesToHex(entryCopy(hexToBytes(tip.id), null)) },
        show: async domain => { await this.#parts.votes.show_(domain); voting.given() },
        named: (domain, copy, by) => this.#parts.peers.withPeerVotes_(domain, () => this.#parts.entries.named(votesDomain(domain), copy, by)),
        here: (from, { from: period, said }) => { this.#presence()?.take(from, period, said) },
        take: (domain, votes) => this.#parts.peers.takePeerVotes_(domain, votes.map(entry => ({ entry, tagged: true as const }))),
        vote: (domain, copy) => this.#parts.entries.entry(votesDomain(domain), copy), bytes: (domain, copy) => this.#parts.entries.row(votesDomain(domain), copy)?.entry,
      },
      presence: {
        logId: this.#parts.logId, identity: this.#parts.identity, now: () => this.#parts.now(), validates: () => this.#parts.givenUp.validates, links: () => this.#parts.peers.tagLinks, relay: () => this.#parts.peers.tagRelay,
        authority: () => { const view = this.#parts.authority.view_, genesis = this.#parts.genesis, policy = this.#parts.decisions.settlement_(AUTHORITY_DOMAIN); return view === null || policy === null ? null : { view, genesis, policy } },
        submit: assertions => this.#parts.changes.submitAuthority(assertions),
      },
      ready: domains => this.#parts.life.whileOpen_(() => this.#parts.refolding.refold_(domains)),
    })
  }
}

/** What `LogSession` hands on to `SessionVoting`. */
export type SessionVotingCalls = Pick<SessionVoting, 'tags' | 'signsFinality' | 'hereLinks' | 'votesOnDomain' | 'publishVotes' | 'showVotes' | 'nextVoteDueAt' | 'askConfirm' | 'votingError' | 'takeOffers' | 'ingestOffer' | 'votersCame' | 'offersDue' | 'giveVote' | 'votesOn' | 'forgetVotes' | 'onVotes' | 'agreeing' | 'sealVote'>
