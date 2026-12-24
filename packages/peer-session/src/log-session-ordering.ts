/**
 * How a device orders the batches of a `settled-sequence` domain, or votes on them (docs/SOVEREIGN_DOMAINS.md §7): what goes into the
 * next one and when, what it says to another member's, and the state of the application that batches name. A session loads this
 * with its ordering key. What everybody does with a batch that is out is in log-session-lane.ts.
 */
import { hexToBytes, sameStep, templateOf, type StepName } from '@chronolog/canonical'
import { verifyMLDSA65Sync } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor, type DomainFoldEngine, type GuestStanding, type LogEntry } from '@chronolog/kernel'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { AtHost } from './at-host.js'
import { programsRoot, type AuthorityRoots } from './authority-roots.js'
import { AUTHORITY_DOMAIN, epochsByNumber, type AuthorityAssertion } from './datalog-authority.js'
import type { DeclaredContent } from './declared-content.js'
import type { EntryLogs } from './entry-log.js'
import type { DomainDecisions, ResolvedSettlement } from './log-anchors.js'
import type { LogAuthorityView } from './log-authority-view.js'
import { compareAuthored } from './log-entries.js'
import type { LogBase } from './log-session-checkpoint-format.js'
import { commandTopics } from './log-session-derivations.js'
import { awaitsBatch, batchPlace, stepPlace, type LaneRecord, type LaneSegment, type SessionLanes } from './log-session-lane.js'
import type { LogSessionStore } from './log-session-store.js'
import type { AppStateCut, DomainLogGenesis, DomainRecord, SequenceCut, SettledCommandRecord } from './log-session-types.js'
import type { LogSession } from './log-session.js'
import type { ResolveRegistry } from './log-session-finality.js'
import type { BatchVerdict } from './sequence-committee.js'
import { MAX_BATCH_FACTS, packCertificate, sequenceBatchDigest, sequencerMessage, signSequencerCertificate, unpackCertificate, type SequenceBatch, type SequenceCertificate, type SequenceChain, type SequencePolicy } from './settled-sequence.js'

/** How long a device holds a new group key before it proposes to write a domain's state under it, and how long it waits after the first time in vain. */
const STATE_KEY_SETTLE_MS = 60_000
const STATE_KEY_RETRY_MAX_MS = 3_600_000
/** Whoever orders asks the voters of the authority again at least this often, while an entry waits for them. */
const ASK_AGAIN_MAX_MS = 600_000

/** What the authority says that no program can ask for, and that gives or takes no right. */
const UNSEEN: ReadonlySet<string> = new Set<AuthorityAssertion['relation']>([
  'present', 'opens', 'display_name', 'seat_secret', 'wrap_key', 'member_wrap_key', 'group_epoch', 'group_pseudonyms', 'invite', 'revoke_invite', 'decline_join', 'propose', 'withdraw_proposal',
  'guardians', 'recovery_request', 'recovery_number', 'recovery_share', 'cancel_recovery', 'history_retention', 'hosts',
])

/** An entry of the authority that domains are closed past. `votesOnly`: because others vote from there on, and nothing else. */
export interface PageTurn { readonly id: string; readonly t: number; readonly votesOnly: boolean }

/** The state of a domain's application, as its host computed it for the settled head `known` names (`LogSession.attachAppState`). */
export interface HostedState {
  readonly compute: (at: AppStateCut, format: string) => string | null | Promise<string | null>
  known: { readonly head: string; readonly format: string; readonly key: number; readonly root: string } | null
  /** The key the first batch to name a state writes it under, as its proposer has it; null while no proposal named one. */
  first: { readonly head: string; readonly key: number } | null
  asking: boolean
  again: boolean
  error: string | null
}

/** What ordering reads of its session, and does there. */
export interface LogSessionOrderingAccess {
  readonly logId: string
  readonly orderingKey: LogSession['orderingKey']
  readonly signing: ProtocolStepJournal | null
  readonly gatherMs: number
  readonly now: () => number
  readonly host: LogSession['host']
  readonly at: AtHost
  readonly store: LogSessionStore | null
  readonly closing: Promise<void> | null
  readonly genesis: DomainLogGenesis | null
  readonly authorityView: LogAuthorityView | null
  readonly authorityRoots: AuthorityRoots
  authorityFinal(authority: DomainDecisions | null): number
  readonly decisions: ReadonlyMap<string, DomainDecisions>
  readonly domainSpecs: ReadonlyMap<string, DomainRecord>
  domainOfTopic(topic: string): string | undefined
  readonly entries: EntryLogs
  readonly voidEntries: ReadonlyMap<string, ReadonlySet<string>>
  readonly checkpointBases: ReadonlyMap<string, LogBase>
  contentHere(domain: string, entry: LogEntry): boolean
  readonly declaredContent: DeclaredContent
  readonly lanes: SessionLanes
  laneRecord(domain: string): LaneRecord | undefined
  laneSegments(domain: string): readonly LaneSegment[] | null
  boundSince(domain: string): number | null
  sameBindings(domain: string, a: number, b: number): boolean
  readonly resolveRegistry: ResolveRegistry
  settlement(domain: string): ResolvedSettlement | null
  patience(domain: string): number
  pageTurns(): readonly PageTurn[]
  oldestWriting(domain: string): number | undefined
  /** This device's place among a policy's members, and whether it certifies a domain blindly or alone. */
  seatIn(policy: SequencePolicy): number
  certifiesBlind(domain: string): boolean
  sequences(domain: string): SequencePolicy | null
  askClosing(domain: string, factId: string): void
  askThrough(domain: string, factId: string, at: number): void
  readonly settledHistory: ReadonlyMap<string, readonly SettledCommandRecord[]>
  readonly settledEngines: ReadonlyMap<string, { readonly engine: DomainFoldEngine; readonly applied: number }>
  readonly appStates: ReadonlyMap<string, HostedState>
  appStateAt(domain: string, head: string, format: string): string | null
  quietRoot(domain: string, format: string | undefined): string | null
  readonly getGroupKey: LogSession['getGroupKey']
  epochNumbered(group: string, number: number): string | undefined
  /** Since when this session holds a group key (`group@epoch`). */
  readonly keyHeldSince: ReadonlyMap<string, number>
  /** Places (`batchPlace`) this device signed a batch at, before the batch is judged and held like any other. */
  readonly signedBatches: Set<string>
  sequenceCertificates(domain: string): readonly SequenceCertificate[]
  readonly ingestCertificates: LogSession['ingestCertificates']
  pullCertificates(domain: string): Promise<void>
}

/**
 * This device's side of `domain` for a committee driver (`BatchVoter.open`'s `host`, without
 * its transport): where the chain stands, the batch to propose, the judgement of a peer's, and
 * where a decided certificate goes. A driver has no other way in than its certificates.
 * `seat` is the committee that certifies the next height while this device's key is in it, and
 * `dueAt` when a batch falls due that no event announces (`joinCommittee` runs a driver over both).
 */
export interface SequenceHost {
  readonly now: () => number
  readonly seat: () => { readonly policy: SequencePolicy; readonly step: StepName; readonly epoch: number } | null
  readonly dueAt: () => number | null
  readonly chain: () => SequenceChain
  /** `agreed`: whether enough members hold a new state key, where the driver knows. */
  readonly propose: (chain: SequenceChain, agreed?: (key: number) => boolean) => SequenceBatch | 'app-state' | null
  readonly stateKeys: () => readonly number[]
  readonly proposed: (batch: SequenceBatch) => void
  /** `key`: the one the batch in question names. */
  readonly appState: (chain: SequenceChain, format: string, key?: number) => string | null
  /** Call `listener` when the application's state may have become known (`attachAppState`). */
  readonly onAppState: (listener: () => void) => () => void
  readonly validate: (batch: SequenceBatch, chain: SequenceChain, stands: boolean) => BatchVerdict
  readonly decided: (certificate: SequenceCertificate) => Promise<void>
  /** Those of the settled batches that this device has. */
  readonly certificates: () => readonly SequenceCertificate[]
}

export class SessionOrdering {
  readonly #s: LogSessionOrderingAccess
  constructor(session: LogSessionOrderingAccess) { this.#s = session }

  readonly #appStateListeners = new Set<(domain: string) => void>()

  /** By what right the author of `entry` writes `topic`, by the authority's changes up to `placeMs` and those of them that hadn't run out at its date: a guest's, a member's or none. */
  #rightOn(entry: LogEntry, topic: string, domain: string, placeMs: number): GuestStanding | 'member' | null {
    const view = this.#s.authorityView!, t = entry.head.at!
    return view.guest(entry, topic, domain, t, t, placeMs) ?? (view.can(entry.by, 'write', topic, t, placeMs) ? 'member' : null)
  }

  /** What an entry's author may do on each of its topics by the authority's changes up to `placeMs`: null where not all it asks, or where a topic runs nothing yet. */
  #standingAt(entry: LogEntry, placeMs: number): string | null {
    const view = this.#s.authorityView!, t = entry.head.at!, said: unknown[] = [view.grants(t, placeMs)[entry.by] ?? null, view.account(entry.by, t, placeMs) ?? null]
    for (const topic of new Set(entry.commands.map(c => c.topic))) {
      const domain = this.#s.domainOfTopic(topic) ?? '', bound = view.boundSince(domain)
      if ((bound.get(topic) ?? bound.get(templateOf(topic) ?? '') ?? placeMs) > placeMs) return null
      const right = this.#rightOn(entry, topic, domain, placeMs)
      // Where a program decides itself what a key may do, everybody's entries stand
      if (right === null && !view.registersAt(placeMs).programsDecide(domain, [topic])) return null
      said.push(right)
    }
    return JSON.stringify(said)
  }

  /**
   * Whether the author of `entry` had the right to write it at its date already, as far back as this device knows the authority. One that was given
   * later doesn't reach back: an orderer leaves such an entry out until its window has passed, and in a committee nobody votes for a batch that names it.
   * A device's own clock never dates an entry before a change of the authority it knows.
   */
  #wasInTime(domain: string, entry: LogEntry, placeMs: number): boolean {
    const view = this.#s.authorityView!, t = entry.head.at!, then = Math.max(t, view.startsAtMs)
    return t >= view.latestTimeMs || commandTopics(entry).every(topic => view.registersAt(placeMs).programsDecide(domain, [topic]) || this.#rightOn(entry, topic, this.#s.domainOfTopic(topic) ?? '', then) !== null)
  }

  /**
   * Whether these entries go alike by the authority's changes up to either time: by the same programs, keys and orderers, and with
   * their authors' rights unchanged. Whatever else changed in between (a name, somebody who joined) holds nobody up.
   */
  #goesAlike(domain: string, entries: readonly LogEntry[], a: number, b: number): boolean {
    const view = this.#s.authorityView!, before = view.registersAt(a), after = view.registersAt(b)
    if (before === after) return true
    return this.#s.sameBindings(domain, a, b) && view.finalityAt(domain, a) === view.finalityAt(domain, b) && sameStep(before.signers.step, after.signers.step) &&
      entries.every(entry => this.#standingAt(entry, a) === this.#standingAt(entry, b))
  }

  /** Whether something changed in between that the program of one of these entries can ask for: who the members are and what they may do. One that decides itself who may write asks for none of it. */
  #looksAlike(domain: string, entries: readonly LogEntry[], a: number, b: number): boolean {
    const view = this.#s.authorityView!, registers = view.registersAt(b)
    if (view.registersAt(a) === registers || entries.every(entry => registers.programsDecide(domain, commandTopics(entry)))) return true
    for (const { head: { at }, says } of view.entries().values()) if (at! > a && at! <= b && says.some(({ relation }) => !UNSEEN.has(relation))) return false
    return true
  }

  /** For how long at most a batch waits for a change of the authority that came here and isn't final: as long as its voters take, and never so long that what waits would be late. */
  #holdMs(windowMs: number): number {
    const by = this.#s.settlement(AUTHORITY_DOMAIN)
    return Math.min(windowMs / 2, by === null ? 0 : by.intervalMs + 2 * by.quietMs)
  }

  /** The height each domain holds back at, and since when. */
  readonly #heldSince = new Map<string, { readonly height: number; readonly sinceMs: number }>()

  /** Since when each author's changes have held a domain's batches back. */
  readonly #heldBackBy = new Map<string, number>()

  /**
   * Until when the next batch waits for a change dated up to now that is here and not final yet, because `due` would come out
   * otherwise by it; null: for none. A removal then counts before what the removed one still writes. Nobody stops a log with
   * changes that never get final: no height waits longer than `#holdMs`, and for one author's changes together no window does.
   */
  #heldUntil(domain: string, height: number, due: readonly LogEntry[], windowMs: number, authorityMs: number): number | null {
    const view = this.#s.authorityView!, now = this.#s.now(), holdMs = this.#holdMs(windowMs)
    if (view.registersAt(authorityMs) === view.registersAt(now)) return null
    const held = this.#heldSince.get(domain), since = held?.height === height ? held.sinceMs : now
    if (now >= since + holdMs) return null
    const changes = new Map<number, LogEntry[]>()
    for (const entry of view.entries().values()) { const t = entry.head.at!; if (t > authorityMs && t <= now) changes.set(t, [...changes.get(t) ?? [], entry]) }
    let until: number | null = null, before = authorityMs
    for (const t of [...changes.keys()].sort((a, b) => a - b)) {
      if (!this.#goesAlike(domain, due, before, t)) for (const { id, by } of changes.get(t)!) {
        const key = `${domain} ${by}`, first = this.#heldBackBy.get(key), from = first === undefined || now >= first + windowMs ? now : first
        if (now >= from + holdMs) continue
        this.#heldBackBy.set(key, from)
        this.#s.askClosing(AUTHORITY_DOMAIN, id)
        until = Math.max(until ?? 0, Math.min(from, since) + holdMs)
      }
      before = t
    }
    if (until !== null) this.#heldSince.set(domain, { height, sinceMs: since })
    return until
  }

  /**
   * The batch this device would settle next over `domain`'s chain: every undecided entry it holds, in
   * authored order. Null while there is nothing to settle, while a change of the authority that they would come out otherwise by is on its
   * way (`#heldUntil`), or while the chain waits for something else than a certificate.
   *
   * It goes by the authority as far as that is final here, also past its own time: what is removed counts from its place in the order on. Its time is
   * past the last batch's, where it names entries no more than the window past that authority, and never passes the window of a timely entry this device
   * holds: a batch closes the window of whatever it leaves out. An entry from before its author had the right (`#wasInTime`) holds none back. It carries no entry when only the chain
   * has to move: past a rotation or the lane's end, past a change of the authority that takes a right or binds a program, once to close the window behind the last settled
   * entry (or one no later batch can settle), and, where batches name a state, once the domain is quiet to
   * name what the last one doesn't (`#owesState`).
   */
  #nextBatch(domain: string): Pick<SequenceBatch, 'height' | 'prev' | 'atMs' | 'authorityMs' | 'ids'> | null {
    const lane = this.#s.laneRecord(domain)
    const segments = this.#s.laneSegments(domain)
    if (lane === undefined || segments === null || lane.policy === null || !awaitsBatch(lane.waiting) || this.#s.certifiesBlind(domain)) return null
    const { chain, policy } = lane
    // The first batch under this step is out: the ones it goes on from are still to come here
    if (!lane.begun && this.#signedUnder(domain, lane.step)) return null
    if (this.#gathersUntil(domain) > this.#s.now()) return null
    const ceiling = this.#s.authorityFinal(this.#s.decisions.get(AUTHORITY_DOMAIN) ?? null)
    if (!Number.isFinite(ceiling)) return null
    const segment = segments.find(s => s.lane === 'settled-sequence' && s.until > chain.authorityMs && (s.until === Number.POSITIVE_INFINITY || !this.#s.lanes.runtime.ended(domain, s.until)))
    if (segment === undefined) return null
    const behind = this.#s.checkpointBases.get(domain)?.log.settled
    const base = this.#s.checkpointBases.get(domain)?.throughMs ?? Number.NEGATIVE_INFINITY
    const placed = new Set(lane.order)
    const taken = Math.max(chain.floorMs, segment.from)
    // The first one is later than the bindings: until it comes, the state they start with is the final one (`#start`)
    const bound = chain.height === 0 ? this.#s.boundSince(domain) ?? Number.NEGATIVE_INFINITY : Number.NEGATIVE_INFINITY
    // Nor is the first one under a step from before it
    const last = Math.max(chain.atMs, bound, lane.begun ? Number.NEGATIVE_INFINITY : (lane.epoch ?? 0) - 2)
    // The least time the batch can have closes the window of what is dated before this
    const floor = Math.max(taken, last + 1 - policy.windowMs)
    let expires = false
    const open: { id: string; t: number; entry: LogEntry }[] = []
    let lastSettled = Number.NEGATIVE_INFINITY
    for (const [id, entry] of this.#s.entries.known.get(domain) ?? []) {
      const t = entry.head.at!
      if (placed.has(id)) { lastSettled = Math.max(lastSettled, t); continue }
      if (t <= base || t < taken || lane.decisions.get(id) === 'refused') continue
      if (behind?.has(id) === true) continue
      if (this.#s.authorityView?.withdrawn(domain, id) === true) continue
      if (t < floor) expires = true
      // One whose content isn't here stays out until it comes
      else if (this.#s.contentHere(domain, entry)) open.push({ id, t, entry })
    }
    const view = this.#s.authorityView!, authorityMs = Math.max(chain.authorityMs, bound, ceiling), latest = view.registersAt(Number.MAX_SAFE_INTEGER)
    // Not final as far as the authority's checkpoint yet
    if (authorityMs < Math.max(0, view.startsAtMs)) return null
    const ready: typeof open = [], timely: typeof open = [], pending = view.registersAt(authorityMs) !== latest
    let waits: { readonly id: string; readonly t: number } | undefined, tooEarlyMs = Number.POSITIVE_INFINITY
    for (const f of open) {
      const stands = (placeMs: number) => this.#standingAt(f.entry, placeMs) !== null, will = () => pending && !stands(authorityMs) && stands(Number.MAX_SAFE_INTEGER)
      if (!this.#wasInTime(domain, f.entry, authorityMs) && (stands(authorityMs) || will())) { tooEarlyMs = Math.min(tooEarlyMs, f.t); continue }
      timely.push(f)
      // Only a change that isn't final gives its author the right, or its topic a program: it waits for that, and nothing else for it
      if (will()) waits ??= f
      else ready.push(f)
    }
    ready.sort(compareAuthored)
    // The latest it can be dated with nobody who is in time left behind, and the latest where it names entries: those go by an authority from within the window
    const latestMs = Math.max(last + 1, timely.reduce((ms, f) => Math.min(ms, f.t + policy.windowMs), this.#s.now()))
    this.#tooEarly.set(domain, tooEarlyMs + policy.windowMs + 1)
    if (tooEarlyMs < latestMs - policy.windowMs) expires = true
    const namingMs = Math.max(last + 1, Math.min(this.#s.now(), (ready[0]?.t ?? Number.POSITIVE_INFINITY) + policy.windowMs, authorityMs + policy.windowMs))
    // Those dated after a lane's end are for the next one, once this one ends
    const due = namingMs - authorityMs > policy.windowMs ? [] : ready.filter(f => f.t <= namingMs && (authorityMs < segment.until || f.t <= segment.until))
    if (waits !== undefined) this.#askAuthority(domain, this.#changeBefore(waits, authorityMs))
    else if (due.length === 0 && ready.length > 0 && ready[0]!.t > authorityMs && ready[0]!.t <= this.#s.now()) this.#askAuthority(domain, ready[0]!)
    const atMs = due.length > 0 ? namingMs : latestMs
    if (due.length > 0 && this.#heldUntil(domain, chain.height + 1, due.map(f => f.entry), policy.windowMs, authorityMs) !== null) return null
    const returns = due.length === 0 ? due : this.#givenBack(domain, due)
    // What fell away comes first and by itself, in its old order: a removal or a freeze is back before anybody can use the gap
    const ids = (returns.length > 0 ? returns : due).slice(0, MAX_BATCH_FACTS).map(f => f.id)
    if (ids.length === 0) {
      const passes = (position: number) => Number.isFinite(position) && chain.authorityMs < position && authorityMs >= position
      // The segment's first binding is in force already, and a step's with its first batch: nothing turns there
      const turns = !lane.begun || passes(segment.until) || segment.bindings.some((b, i) => i > 0 && sameStep(b.step, segment.bindings[i - 1]!.step) && passes(b.from - 1))
      const closes = Number.isFinite(lastSettled) && lastSettled >= chain.floorMs && atMs - policy.windowMs > lastSettled
      // Whoever was removed gets nothing in once a batch goes by that, whoever still hasn't heard of it. So it doesn't wait for the next entry
      const since = Math.max(chain.authorityMs, bound, this.#s.genesis!.createdAtMs), ends = this.#s.pageTurns().some(({ t, votesOnly }) => !votesOnly && t > since && t <= authorityMs)
      const shows = atMs >= chain.atMs + policy.quietMs && this.#owesState(domain, policy, chain, authorityMs)
      if (!turns && !ends && !closes && !expires && !shows) return null
    }
    return { height: chain.height + 1, prev: chain.head, atMs, authorityMs, ids }
  }

  /** By domain, when the window of the first entry that came before its author's right has passed: a batch refuses it then. */
  readonly #tooEarly = new Map<string, number>()

  /** By domain, the entry whose date the authority isn't final near enough to for a batch, and when its voters are asked again. */
  readonly #authorityAsked = new Map<string, { readonly t: number; readonly waitMs: number; readonly againMs: number }>()

  /** The latest change of the authority past `reached` that an entry which waits for one may wait for. */
  #changeBefore(waits: { readonly id: string; readonly t: number }, reached: number): { readonly id: string; readonly t: number } {
    let last: { readonly id: string; readonly t: number } | null = null
    for (const { id, head: { at } } of this.#s.authorityView!.entries().values()) if (at! > reached && at! <= waits.t && (last === null || at! > last.t)) last = { id, t: at! }
    return last ?? waits
  }

  /** The voters of the authority may not know that an entry waits here. They are asked for its date, and again if they don't answer, each time after twice as long. */
  #askAuthority(domain: string, { id, t }: { readonly id: string; readonly t: number }): void {
    const now = this.#s.now(), before = this.#authorityAsked.get(domain), again = before?.t === t
    if (again && now < before.againMs) return
    const waitMs = again ? Math.min(2 * before.waitMs, ASK_AGAIN_MAX_MS) : 2 * this.#s.patience(AUTHORITY_DOMAIN) + 1
    this.#authorityAsked.set(domain, { t, waitMs, againMs: now + waitMs })
    this.#s.askThrough(AUTHORITY_DOMAIN, id, t)
  }

  /** When this device first saw that it orders `domain` under a step, by both. */
  readonly #namedAt = new Map<string, number>()

  /** Until when this device gathers what others hold of `domain`, before its first batch in place of another orderer; 0 if it has nothing to wait for. */
  #gathersUntil(domain: string): number {
    const lane = this.#s.laneRecord(domain)
    if (lane === undefined || lane.begun || lane.policy === null || this.#s.gatherMs === 0) return 0
    // A step that keeps it an orderer: it has what it made itself
    const before = this.#s.lanes.bindings(this.#s.laneSegments(domain) ?? [], (name, position) => this.#s.resolveRegistry(name, position)).findLast(b => !sameStep(b.step, lane.step))
    if (before === undefined || this.#s.seatIn(before.policy) >= 0) return 0
    const place = stepPlace(domain, lane.step)
    let named = this.#namedAt.get(place)
    if (named === undefined) this.#namedAt.set(place, named = this.#s.now())
    return named + this.#s.gatherMs
  }

  /** Those of `open` that a batch had which fell away with an earlier orderer, in the order they were in. */
  #givenBack<T extends { readonly id: string }>(domain: string, open: readonly T[]): readonly T[] {
    const places = new Map(this.#s.lanes.runtime.leftOut(domain).map((id, i) => [id, i] as const))
    if (places.size === 0) return []
    const placed = open.flatMap(f => {
      const at = this.#s.entries.outerIds(domain, f.id).flatMap(a => places.get(a) ?? [])
      return at.length === 0 ? [] : [{ f, at: Math.min(...at) }]
    })
    return placed.sort((a, b) => a.at - b.at).map(p => p.f)
  }

  /**
   * Whether no batch names the state here yet: the last one settled entries, named another format or is not held (this
   * device started from a checkpoint there), or the authority changed since. A batch without entries changes neither
   * state, so none follows it.
   */
  #owesState(domain: string, policy: SequencePolicy, chain: SequenceChain, authorityMs: number): boolean {
    if (policy.stateBefore === undefined || chain.height === 0 || authorityMs < this.#s.authorityView!.startsAtMs) return false
    return this.#s.quietRoot(domain, policy.stateBefore) === null ||
      this.#s.lanes.runtime.lastBatch(domain)!.stateBefore!.authority !== this.#s.authorityRoots.rootOf(this.#s.authorityView!.registersAt(authorityMs))
  }

  /** The whole batch this device would certify next (`#nextBatch`); `app-state` while it does not know the application's state, or holds no key to write the next one with. */
  #ownBatch(domain: string, agreed?: (key: number) => boolean): SequenceBatch | 'app-state' | null {
    const next = this.#nextBatch(domain)
    if (next === null) return null
    const { chain, policy, step } = this.#s.laneRecord(domain)!, format = policy!.stateBefore, registers = this.#s.authorityView!.registersAt(next.authorityMs)
    const batch: SequenceBatch = { ...next, step, programs: programsRoot(registers.bindings, domain) }
    if (format === undefined) return batch
    const key = this.#nextStateKey(domain, chain, next.authorityMs, agreed), root = key === null ? null : this.#appStateFor(domain, chain, format, key)
    return root === null || key === null ? 'app-state' : { ...batch, stateBefore: { format, root, key, authority: this.#s.authorityRoots.rootOf(registers) } }
  }

  /** The key group of a domain that is private at `authorityMs`; null for a public one. */
  #keyGroupAt(domain: string, authorityMs: number): string | null {
    const content = this.#s.authorityView!.privacyAt(domain, authorityMs)?.content ?? 'public'
    return content === 'public' ? null : content.group
  }

  /** The number of the key the batch before wrote under; 0 where another group's keys hid that. */
  #lastStateKey(domain: string, chain: SequenceChain, group: string): number {
    return chain.stateKey > 0 && this.#keyGroupAt(domain, chain.authorityMs) === group ? chain.stateKey : 0
  }

  /** The epochs of `group` that the log had by `authorityMs`, by number. */
  #epochsNumberedAt(group: string, authorityMs: number): ReadonlyMap<number, string> {
    return epochsByNumber(this.#s.authorityView!.registersAt(authorityMs).groups.get(group))
  }

  /**
   * The number of the key the state after `chain` is written under: the last batch's. A private domain whose
   * batches never named a state writes all of it under the key the first to do so names (`named`).
   */
  #writtenKey(domain: string, chain: SequenceChain, named: number): number {
    const before = chain.height === 0 ? null : this.#keyGroupAt(domain, chain.authorityMs)
    return chain.stateKey > 0 || (chain.height > 0 && before === null) ? chain.stateKey : named
  }

  /** New state keys this device put to the vote, by `domain/key`: none is proposed again before `until`. */
  readonly #keyTrials = new Map<string, { readonly waitMs: number; readonly until: number }>()

  /** The numbers of the keys `domain`'s next batch may turn to that this device holds, the newest first. */
  #newStateKeys(domain: string, chain: SequenceChain, authorityMs: number): readonly number[] {
    const group = this.#keyGroupAt(domain, authorityMs)
    if (group === null) return []
    const last = this.#lastStateKey(domain, chain, group)
    return [...this.#epochsNumberedAt(group, authorityMs)].flatMap(([key, epoch]) => key > last && this.#s.getGroupKey(group, epoch) !== null ? [key] : []).sort((a, b) => b - a)
  }

  /**
   * The number of the key `domain`'s next batch writes under. A new one once this device has held it for a while, since
   * those who lack it do not vote for it, and where `agreed` says who holds it, once enough do. Where they are too few,
   * the domain goes on under the old key, and the new one is tried again less and less often. Null while there
   * is no key to name.
   */
  #nextStateKey(domain: string, chain: SequenceChain, authorityMs: number, agreed: (key: number) => boolean = () => true): number | null {
    const group = this.#keyGroupAt(domain, authorityMs)
    if (group === null) return 0
    const last = this.#lastStateKey(domain, chain, group), now = this.#s.now(), tried = (key: number) => this.#keyTrials.get(`${domain}/${key}`)?.until ?? 0
    const keys = this.#newStateKeys(domain, chain, authorityMs).filter(agreed)
    const next = keys.find(key => now >= tried(key) && (last === 0 || now >= (this.#s.keyHeldSince.get(`${group}@${this.#s.epochNumbered(group, key) ?? ''}`) ?? 0) + STATE_KEY_SETTLE_MS))
    // Without an old key to go on under, the one whose turn comes first
    return next ?? (last > 0 ? last : keys.sort((a, b) => tried(a) - tried(b))[0] ?? null)
  }

  /** A batch this device put to the vote: a new key in it has one chance, and the next after a wait that doubles. */
  #triedStateKey(domain: string, batch: SequenceBatch): void {
    const key = batch.stateBefore?.key ?? 0, at = `${domain}/${key}`, before = this.#keyTrials.get(at)
    if (key === 0 || key === this.#s.lanes.runtime.position(domain).chain.stateKey) return
    const waitMs = before === undefined ? STATE_KEY_SETTLE_MS : Math.min(before.waitMs * 2, STATE_KEY_RETRY_MAX_MS)
    this.#keyTrials.set(at, { waitMs, until: this.#s.now() + waitMs })
  }

  /** Whether the key `batch` names fits the domain. A member without a new key says nothing about the batch and doesn't vote for it. */
  #judgeStateKey(domain: string, key: number, chain: SequenceChain, authorityMs: number): BatchVerdict {
    const group = this.#keyGroupAt(domain, authorityMs)
    if (group === null || key === 0) return group === null && key === 0 ? 'valid' : 'invalid'
    const last = this.#lastStateKey(domain, chain, group), epoch = this.#epochsNumberedAt(group, authorityMs).get(key)
    if (key < last || epoch === undefined) return 'invalid'
    return key === last || this.#s.getGroupKey(group, epoch) !== null ? 'valid' : 'wait'
  }

  /** What this device makes of another member's batch over `domain`'s chain (`SequenceCommitteeHost.validate`). */
  #judgeBatch(domain: string, batch: SequenceBatch, chain: SequenceChain, stands: boolean): BatchVerdict {
    const lane = this.#s.laneRecord(domain)
    const policy = lane?.policy
    if (lane === undefined || policy === undefined || policy === null || lane.chain.height !== chain.height || lane.chain.head !== chain.head) return 'wait'
    if (lane.conflicts.length > 0 && lane.waiting?.kind === 'conflict') return 'invalid'
    // The entries that made its step may still be to come here, and a lower number is no sign of an earlier step (`StepName`)
    if (!sameStep(batch.step, lane.step)) return 'wait'
    // It names entries under an authority from too long ago, or one from before its own step
    if ((batch.ids.length > 0 && batch.authorityMs < batch.atMs - policy.windowMs) || batch.authorityMs < (lane.epoch ?? 0) - 1) return 'invalid'
    // What was final before the first batch stays so (`#start`)
    if (chain.height === 0 && batch.authorityMs < (this.#s.boundSince(domain) ?? Number.NEGATIVE_INFINITY)) return 'invalid'
    const quiet = this.#s.quietRoot(domain, policy.stateBefore)
    if (quiet !== null && batch.stateBefore?.root !== quiet) return 'invalid'
    const known = this.#s.entries.known.get(domain)
    const times = new Map<string, { readonly id: string; readonly t: number; readonly entry: LogEntry }>()
    for (const [id, entry] of known ?? []) for (const alias of [id, ...this.#s.entries.outerIds(domain, id)]) times.set(alias, { id, t: entry.head.at!, entry })
    const voided = this.#s.voidEntries.get(domain)
    const ceiling = this.#s.authorityFinal(this.#s.decisions.get(AUTHORITY_DOMAIN) ?? null)
    const floor = Math.max(chain.floorMs, batch.atMs - policy.windowMs)
    const placed = new Set(lane.order)
    let lacks = batch.authorityMs > ceiling || batch.authorityMs < this.#s.authorityView!.startsAtMs
    const named: LogEntry[] = []
    for (const id of batch.ids) {
      const f = times.get(id)
      // A member votes only for what it can settle itself: a certificate is then proof that a quorum holds the entries and their content
      if (f === undefined) { lacks ||= voided?.has(id) !== true; continue }
      // Late, or dated after the batch: no honest member names it
      if (!placed.has(f.id) && (f.t < floor || f.t > batch.atMs)) return 'invalid'
      if (!placed.has(f.id)) named.push(f.entry)
      if (!placed.has(f.id) && !this.#s.contentHere(domain, f.entry)) lacks = true
    }
    if (lacks) return 'wait'
    // A change that is final here and that the batch leaves out, however either is dated: whoever is removed gets nothing in any more because somebody keeps quiet about it
    if (!stands && (!this.#goesAlike(domain, named, batch.authorityMs, ceiling) || !this.#looksAlike(domain, named, batch.authorityMs, ceiling) ||
        named.some(entry => !this.#wasInTime(domain, entry, batch.authorityMs) && this.#standingAt(entry, batch.authorityMs) !== null))) return 'wait'
    // The authority is final through the batch's cut, so every member has the same there
    const registers = this.#s.authorityView!.registersAt(batch.authorityMs), state = batch.stateBefore
    if (batch.programs !== programsRoot(registers.bindings, domain)) return 'invalid'
    if (state === undefined) return 'valid'
    return state.authority !== this.#s.authorityRoots.rootOf(registers) ? 'invalid' : this.#judgeStateKey(domain, state.key, chain, batch.authorityMs)
  }

  sequenceHost(domain: string): SequenceHost {
    if (this.#s.laneSegments(domain) === null) throw new Error(`DOMAIN_LANE_AUTHORED: ${domain} settles no batches`)
    return {
      now: () => this.#s.now(),
      seat: () => {
        const lane = this.#s.laneRecord(domain)
        const policy = lane?.policy ?? null, epoch = lane?.epoch ?? null
        return lane !== undefined && policy !== null && epoch !== null && this.#s.seatIn(policy) >= 0 ? { policy, step: lane.step, epoch } : null
      },
      dueAt: () => this.#batchDueAt(domain),
      chain: () => this.#s.lanes.runtime.position(domain).chain,
      propose: (chain, agreed) => {
        if (this.#writingBehind(domain)) return null
        const batch = this.#ownBatch(domain, agreed)
        return batch === null || batch === 'app-state' || (batch.height === chain.height + 1 && batch.prev === chain.head) ? batch : null
      },
      stateKeys: () => {
        const { chain } = this.#s.lanes.runtime.position(domain), ceiling = this.#s.authorityFinal(this.#s.decisions.get(AUTHORITY_DOMAIN) ?? null)
        return Number.isFinite(ceiling) && ceiling >= this.#s.authorityView!.startsAtMs ? this.#newStateKeys(domain, chain, Math.max(chain.authorityMs, ceiling)) : []
      },
      proposed: batch => { this.#triedStateKey(domain, batch) },
      appState: (chain, format, key) => key === undefined ? this.#s.appStateAt(domain, chain.head, format) : this.#appStateFor(domain, chain, format, key),
      onAppState: listener => {
        const heard = (of: string) => { if (of === domain) listener() }
        this.#appStateListeners.add(heard)
        return () => { this.#appStateListeners.delete(heard) }
      },
      validate: (batch, chain, stands) => this.#judgeBatch(domain, batch, chain, stands),
      decided: async certificate => { await this.#s.ingestCertificates([certificate]) },
      certificates: () => this.#s.sequenceCertificates(domain),
    }
  }

  /** Ask the host for the state at the head the final fold stands at, unless it is known. */
  async askAppState(domain: string): Promise<void> {
    const e = this.#s.appStates.get(domain)
    if (e === undefined) return
    e.again = true
    if (e.asking) return
    e.asking = true
    try {
      while (e.again) {
        e.again = false
        const at = this.#foldedCut(domain), policy = this.#s.laneRecord(domain)?.policy, format = policy?.stateBefore
        if (at === null || policy == null || format === undefined) return
        const { chain } = this.#s.laneRecord(domain)!, ceiling = this.#s.authorityFinal(this.#s.decisions.get(AUTHORITY_DOMAIN) ?? null)
        const stateKey = this.#writtenKey(domain, chain, e.first?.head === at.head ? e.first.key : this.#nextStateKey(domain, chain, Number.isFinite(ceiling) ? Math.max(chain.authorityMs, ceiling) : this.#s.now()) ?? -1)
        // No key of the group here yet: whoever brings one asks again (`setGroupKey`)
        if (stateKey < 0 || (this.#s.appStateAt(domain, at.head, format) !== null && e.known!.key === stateKey)) return
        const quiet = this.#s.quietRoot(domain, format)
        let root: string | null = null
        // A committee's member keeps a root of its own that the others did not certify: the mismatch shows.
        // A sequencer has nobody to outvote it, so it is asked, and refused if it says the same again
        if (quiet !== null && e.known?.format === format && e.known.head === this.#s.lanes.runtime.lastBatch(domain)?.prev && (e.known.root === quiet || policy.kind !== 'sequencer')) {
          root = e.known.root
          e.error = null
        } else {
          try {
            root = await e.compute({ ...at, stateKey }, format)
            if (root !== null && !/^[0-9a-f]{64}$/u.test(root)) throw new Error('APP_STATE_INVALID: 32 bytes as lowercase hex')
            if (root !== null && quiet !== null && root !== quiet) throw new Error(`APP_STATE_CHANGED: the batch at height ${at.height} settled nothing and names ${quiet}, not ${root}`)
            e.error = null
          } catch (err) { root = null; e.error = err instanceof Error ? err.message : String(err) }
          if (this.#s.closing !== null || this.#s.appStates.get(domain) !== e) return
        }
        if (root === null) continue
        e.known = { head: at.head, format, key: stateKey, root }
        for (const listener of [...this.#appStateListeners]) listener(domain)
      }
    } finally { e.asking = false }
  }

  /** The settled height the final fold of a lane domain stands at; null while it is behind the chain. */
  #foldedCut(domain: string): SequenceCut | null {
    const lane = this.#s.laneRecord(domain), known = this.#s.entries.known.get(domain)
    if (lane === undefined) return null
    // The settled order only grows, so as many entries are the same entries
    const settled = lane.order.filter(id => known?.has(id) === true).length, folded = this.#s.settledHistory.get(domain)?.length ?? 0
    return folded === settled && (this.#s.settledEngines.get(domain)?.applied ?? 0) === folded ? { height: lane.chain.height, head: lane.chain.head } : null
  }

  /** The state after `chain` for a batch that names `key`. Where that decides what the state is written under, the application is asked again for another key. */
  #appStateFor(domain: string, chain: SequenceChain, format: string, key: number): string | null {
    const e = this.#s.appStates.get(domain), root = this.#s.appStateAt(domain, chain.head, format), written = this.#writtenKey(domain, chain, key)
    if (e === undefined || (root !== null && e.known!.key === written)) return root
    const group = this.#keyGroupAt(domain, this.#s.now()), epoch = group === null ? undefined : this.#epochsNumberedAt(group, this.#s.now()).get(key)
    if (written === key && group !== null && epoch !== undefined && this.#s.getGroupKey(group, epoch) !== null) {
      e.first = { head: chain.head, key }
      queueMicrotask(() => { void this.askAppState(domain) })
    }
    return null
  }

  /** `LogSession.publishBatches`. */
  async publishBatches(): Promise<readonly SequenceCertificate[]> {
    const signed: SequenceCertificate[] = []
    for (const domain of this.#s.domainSpecs.keys()) {
      const policy = this.#s.sequences(domain)
      if (policy === null || (this.#s.host !== null && !this.#s.at.certificates.has(domain))) continue
      if (this.#s.now() < this.#s.laneRecord(domain)!.chain.atMs + Math.max(1, policy.intervalMs) || this.#writingBehind(domain)) continue
      if (this.#signingBatch.has(domain)) continue
      this.#signingBatch.add(domain)
      try {
        const before = this.#s.signing === null ? null : await this.#signedBefore(this.#s.signing, domain)
        if (before !== null) {
          // Stopped before anyone had it: the same bytes once more
          if (before === 'missing') continue
          const { step } = this.#s.laneRecord(domain)!
          if ((await this.#s.ingestCertificates([before])).accepted.length > 0) {
            signed.push(before)
            await this.#settleSigned(this.#s.signing!, domain, before)
            continue
          }
          // Signed under a step that another took the place of since, it goes by
          if (sameStep(before.batch.step, step)) continue
        }
        // Before its first batch under a step it reads once more what the service holds: this device may come back from a backup
        if (!this.#s.laneRecord(domain)!.begun && this.#s.host !== null && this.#nextBatch(domain) !== null) {
          try { await this.#s.pullCertificates(domain) } catch { continue }
        }
        // This looks for declared content, the entries of which may go in at once if it is here
        this.#nextBatch(domain)
        await this.#s.declaredContent.looked()
        const batch = this.#ownBatch(domain)
        if (batch === null || batch === 'app-state') continue
        // Never a second batch at a height this device signed under this step, whatever its chain says
        const place = batchPlace(domain, batch)
        if (this.#s.signedBatches.has(place) || this.#s.sequenceCertificates(domain).some(c => batchPlace(domain, c.batch) === place)) continue
        const digest = sequenceBatchDigest(this.#s.logId, domain, batch)
        let certificate: SequenceCertificate
        if (this.#s.signing !== null) {
          const { bytes } = await this.#s.signing.sign({ domain, kind: 'batch', step: batch.step, n: batch.height }, () =>
            ({ id: digest, bytes: encodeKernelCbor(packCertificate(signSequencerCertificate(this.#s.orderingKey!, this.#s.logId, domain, batch))) }))
          certificate = unpackCertificate(this.#s.logId, domain, decodeKernelCbor(bytes))
        } else {
          certificate = signSequencerCertificate(this.#s.orderingKey!, this.#s.logId, domain, batch)
          this.#s.signedBatches.add(place)
          this.#s.store?.putCertificate({ certificate, digest, by: [] })
          await this.#s.store?.flush()
        }
        const { accepted } = await this.#s.ingestCertificates([certificate])
        if (accepted.length > 0) signed.push(certificate)
      } finally { this.#signingBatch.delete(domain) }
    }
    return signed
  }

  /**
   * Compare the batches held of `domain` with the journal before anything is signed there. What the log holds is
   * settled in the journal, which throws where this key signed something else or more than it knows.
   * A batch signed here that the log lacks comes back to be given again, also one under the step before this one,
   * so that the new one goes on from there. `'missing'` while nothing can be signed: what this key signed last under this step is not all here.
   */
  async #signedBefore(journal: ProtocolStepJournal, domain: string): Promise<SequenceCertificate | 'missing' | null> {
    const lane = this.#s.laneRecord(domain)!, { height } = lane.chain
    const held = this.#s.sequenceCertificates(domain).filter(c => !this.#comparedBatches.has(c))
    for (const c of held) {
      const known = await journal.lastUnder(domain, c.batch.step)
      // Another key's batch, from before or after this one sequenced the domain, says nothing about this journal
      if ((known === null || c.batch.height >= known.n) &&
          verifyMLDSA65Sync(hexToBytes(this.#s.orderingKey!.publicKeyHex), sequencerMessage(sequenceBatchDigest(this.#s.logId, domain, c.batch)), c.proof)) await this.#settleSigned(journal, domain, c)
      this.#comparedBatches.add(c)
    }
    const last = await journal.last(domain, 'batch')
    if (last === null) return null
    const signed = () => unpackCertificate(this.#s.logId, domain, decodeKernelCbor(last.bytes))
    if (!sameStep(last.step, lane.step)) {
      // Signed under a later step already: this device does not know of it yet
      if (await journal.lastUnder(domain, lane.step) !== null) return 'missing'
      return last.settled || lane.begun ? null : signed()
    }
    if (lane.begun && last.n <= height) {
      // The chain went past it without it: that place is gone
      if (!last.settled) await journal.settled({ domain, kind: 'batch', step: last.step, n: last.n }, last.id)
      return null
    }
    return last.n === height + 1 || !last.settled ? signed() : 'missing'
  }

  async #settleSigned(journal: ProtocolStepJournal, domain: string, { batch }: SequenceCertificate): Promise<void> {
    // The journal lets go of its bytes at the next height: by then the store has to have them
    await this.#s.store?.flush()
    await journal.settled({ domain, kind: 'batch', step: batch.step, n: batch.height }, sequenceBatchDigest(this.#s.logId, domain, batch))
  }

  /** The certificates held that were compared with the journal. */
  readonly #comparedBatches = new WeakSet<SequenceCertificate>()

  readonly #signingBatch = new Set<string>()

  /** Whether a batch under `step` is held here, or was signed. */
  #signedUnder(domain: string, step: StepName): boolean {
    return this.#s.sequenceCertificates(domain).some(c => sameStep(c.batch.step, step)) || [...this.#s.signedBatches].some(p => p.startsWith(stepPlace(domain, step)))
  }

  /** Whether a write of this device's own, dated and still being signed or folded, would fall behind the window of a batch made now. */
  #writingBehind(domain: string): boolean {
    const writing = this.#s.oldestWriting(domain), policy = this.#s.laneRecord(domain)?.policy
    return writing !== undefined && policy != null && writing + policy.windowMs < this.#s.now()
  }

  /** When this device next owes a batch as a sequencer (its clock), or null. */
  nextBatchDueAt(): number | null {
    let next = Number.POSITIVE_INFINITY
    for (const domain of this.#s.domainSpecs.keys()) if (this.#s.sequences(domain) !== null) next = Math.min(next, this.#batchDueAt(domain) ?? next)
    return Number.isFinite(next) ? next : null
  }

  /** When `domain`'s next batch falls due by this device's clock, whoever certifies it; null while there is nothing to settle. */
  #batchDueAt(domain: string): number | null {
    const lane = this.#s.laneRecord(domain)
    if (lane === undefined || lane.policy === null) return null
    const { chain, order, policy } = lane
    const earliest = Math.max(this.#s.now(), chain.atMs + Math.max(1, policy.intervalMs)), gathers = this.#gathersUntil(domain)
    if (gathers > this.#s.now()) return Math.max(earliest, gathers)
    if (this.#nextBatch(domain) !== null) return earliest
    const held = this.#heldSince.get(domain)
    if (held?.height === chain.height + 1 && held.sinceMs + this.#holdMs(policy.windowMs) > this.#s.now()) return Math.max(earliest, held.sinceMs + this.#holdMs(policy.windowMs))
    // The batch that closes the window behind the last settled entry
    const known = this.#s.entries.known.get(domain)
    let last = Number.NEGATIVE_INFINITY
    for (const id of order) last = Math.max(last, known?.get(id)?.head.at ?? Number.NEGATIVE_INFINITY)
    const closes = Number.isFinite(last) && last >= chain.floorMs ? last + policy.windowMs + 1 : Number.POSITIVE_INFINITY
    const ceiling = this.#s.authorityFinal(this.#s.decisions.get(AUTHORITY_DOMAIN) ?? null)
    const shows = Number.isFinite(ceiling) && this.#owesState(domain, policy, chain, Math.max(chain.authorityMs, ceiling)) ? chain.atMs + policy.quietMs : Number.POSITIVE_INFINITY
    const later = [this.#authorityAsked.get(domain)?.againMs, this.#tooEarly.get(domain)].filter(ms => ms !== undefined && ms > this.#s.now()) as number[], due = Math.min(closes, shows, ...later)
    return Number.isFinite(due) ? Math.max(earliest, due) : null
  }
}
