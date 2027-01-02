import { perfTime, setOwn } from '@chronolog/canonical'
import { keysChanged } from './layered-map.js'
import { authorityGenesisOf } from './log-session-genesis.js'
import { foldLogAuthority, inAuthoredOrder, placedAfter, type PlacedChange } from './log-entries.js'
import type { AuthorityCheck } from './authority-sources.js'
import type { DomainLogGenesis } from './log-session-types.js'
import type { VotersThen } from './voting-periods.js'
import { staticSignerSegments, withStops, withWeights, type NamedEnd, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'
/** Replay verified entries of the authority, each where it counts; index registers by time. */
import { FoldInterruptedError, type Ballot, type LawStands, type LogEntry, type LogRules, type Standing, type WhoMay } from '@chronolog/kernel'
import { bytesToHex, hexToBytes, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { COMMAND_WORD, isLogWord, isWord, PROGRAM_WORD } from '@chronolog/protocol'
import { isInWith } from './asked-right.js'
import { shownId } from './laws.js'
import { agreesOf, isReceiver, isSomebody, NOT_HELD, PAGE, placeOfName, setOf, targetKind, topicTarget, wayTo, type Place, type RowId, type Who } from '@chronolog/authority'
import { can as canOn, capsOf, goingBy, holdsWithin, isBindSealed, narrowedIn, onlyOf, rulesAsked, viaOf, withinUntil, wordsKnown, type AuthorityState, authorityStateOf } from './authority-rights.js'
import { goesBy } from './authority-relations.js'
import { nameOf } from './authority-rows.js'
import {
  domainFactKey, factsNamedIn, lawShownAt, shownAt, AuthorityRegisters, withheldFrom, domainFinalityAt, domainPrivacyAt, memberIndex, type RulesOrder,
  admissionOf, type BindRegister, domainSourceKey, sameValue,
} from './authority-registers.js'
import { signedInAs, introducing, canDecideDerivation, guestStanding, visitorOf, type GuestEntry } from './authority-credentials.js'
import { applyAuthorityEntry, assertionOf } from './authority-fold.js'
import { voterName, authorityPrincipals, endsOf, capable, guestLimitsOf, isAgentAccount, isJoined, signsAs, stopsVoting, votersFrom } from './authority-asked.js'
import { interpreterRefusal, registryAt } from './authority-names.js'
import { bindingProgramHash } from './named-bytes.js'
import { checkInlineProgram, PROGRAM_INLINE_MAX_BYTES, ProgramBodies } from './program-bodies.js'
import { signersOf } from './signed-root.js'
import { placeOfDomain, targetOfDomain, targetOfName } from './authority-acts.js'
import { decisionTopic } from './votes-binding.js'
import { kindsOf, deviceSubjectOf } from './authority-values.js'
import { laneOfPolicy, settlesTopics } from './domain-records.js'
import { holdsFromMs, VOTING_PERIODS } from './periods.js'
import type { DomainPrivacy, OrderingLane, VerifierBinding } from './log-session-types.js'

export interface AuthorityAt {
  readonly timeMs: number
  readonly registers: AuthorityRegisters
  /** What rights are asked of (`can`, `capsOf`, `holdersOf` of `authority-rights.ts`). */
  readonly state: AuthorityState
}

/**
 * The target a resource names: the page for the log's own id, a target as written
 * (`keys:`, `branch:`, `topic:`, `page`), else the topic of that name.
 */
export function resourceTarget(logId: string, resource: string): string {
  if (resource === logId || resource === PAGE) return PAGE
  return /^(?:keys|branch|topic):/u.test(resource) && targetKind(resource) !== null ? resource : targetOfName(resource)
}

/** Whether a question can be asked of a word: one of the log, and a program's only where the log has heard of it. */
const isAsked = (regs: AuthorityRegisters, word: string): boolean => isWord(word) && (!PROGRAM_WORD.test(word) || wordsKnown(regs).has(word))

/** What a question about somebody gives (`WhoMay`). */
type Asked = Pick<WhoMay, 'can' | 'words' | 'via' | 'only'>
/**
 * What those whom `knows` takes in may do by `state` at `timeMs`, by their ids. A command's word goes with `write`; a program's word is one only where the log has
 * heard of it (`wordsKnown`). What is asked and what is listed rest on the same rights, so whoever goes by a list comes to the same answer.
 */
const rightsIn = (regs: AuthorityRegisters, state: AuthorityState, timeMs: number, knows: (who: string) => boolean, subject: (who: string) => Who = deviceSubjectOf): Asked => ({
  can: (who, word, at, reads) => {
    if (!isAsked(regs, word)) return null
    return knows(who) && canOn(state, subject(who), COMMAND_WORD.test(word) ? 'write' : word, at, timeMs, reads)
  },
  words: (who, at) => knows(who) ? capsOf(state, subject(who), at, timeMs).filter(word => isLogWord(word) || PROGRAM_WORD.test(word)) : [],
  via: (who, word, at, reads) => {
    const line = isAsked(regs, word) && knows(who) ? viaOf(state, subject(who), COMMAND_WORD.test(word) ? 'write' : word, at, timeMs, reads)[0] : undefined
    return line === undefined ? null : { power: line.id, head: line.head === null ? null : nameOf(line.head) }
  },
  only: (who, word, at, reads) => isAsked(regs, word) && knows(who) ? onlyOf(state, subject(who), COMMAND_WORD.test(word) ? 'write' : word, at, timeMs, reads) : [],
})

/** What an account says of whoever acts as it: whether it is an agent's, and who answers for that. */
function ofAccount(regs: AuthorityRegisters, account: string | null | undefined): Pick<Standing, 'account' | 'agent' | 'answers'> {
  if (account == null) return {}
  const person = regs.agents.get(account)?.person
  return { account, ...(isAgentAccount(regs, account) ? { agent: true } : {}), ...(person == null ? {} : { answers: person }) }
}

/** The powers that an entry says its author goes by (the note `by`), and no others: none named, all that they have. Null: what it says can't be read, so it goes by nothing. */
function powersSaid({ notes }: Pick<LogEntry, 'notes'>): readonly RowId[] | null {
  const said = notes.filter(note => note.relation === 'by')
  return said.length === 0 ? [] : said.length > 1 ? null : goesBy.read(said[0]!.value)?.powers ?? null
}

/**
 * What a fact may change without changing who holds what on the page under the standard rules. Anything not named here counts as if it might. Bindings say whose a
 * topic is and how far its program's words are lent: nobody signs by that.
 */
const NO_SAY: ReadonlySet<string> = new Set(['bindings', 'timeMs', 'history', 'seals', 'withdrawn', 'withdrawnCopies', 'withdrawnRequests', 'hidden', 'displayNames', 'wrapKeys', 'releases'])
const SAME_SIGNERS = new WeakMap<AuthorityRegisters, { readonly before: AuthorityRegisters; readonly same: boolean }>()
/**
 * Whether the same keys sign after `next` as after `before`, with nothing worked out: only what has no say in it changed, and no right ran out
 * in between. A log with many topics has a fact for each, and who signs is asked for all of its history.
 */
function sameSigners(before: AuthorityRegisters, beforeMs: number, next: AuthorityRegisters, nextMs: number): boolean {
  const held = SAME_SIGNERS.get(next)
  if (held?.before === before) return held.same
  const [a, b] = [before, next] as unknown as readonly Record<string, unknown>[]
  const keyed = (v: unknown): v is ReadonlyMap<unknown, unknown> => v instanceof Map || v instanceof Set
  const same = Object.keys(b!).every(field => {
    const [was, is] = [a![field], b![field]]
    return NO_SAY.has(field) || was === is || (keyed(was) && keyed(is) && [...keysChanged(was, is)].length === 0)
  }) && !endsOf(next).some(end => end >= beforeMs && end < nextMs)
  SAME_SIGNERS.set(next, { before, same })
  return same
}

/**
 * Whether who may do what changed between two states of the log for somebody whom `before` knows already: a program may ask for anybody's rights at any
 * place, which its entry needn't name. Whoever came since is nobody that it was told of, like a circle or a role that is new, and only what an entry says changes this: what ran out by the clock doesn't.
 */
export function rightsChanged(before: AuthorityRegisters, next: AuthorityRegisters): boolean {
  const moved = <K extends string, V>(was: ReadonlyMap<K, V>, is: ReadonlyMap<K, V>, same: (a: V, b: V) => boolean, came: (v: V, key: K) => boolean = () => false): boolean => {
    for (const key of keysChanged(was, is)) {
      const [a, b] = [was.get(key), is.get(key)]
      if (a === undefined ? b !== undefined && !came(b, key) : b === undefined || (a !== b && !same(a, b))) return true
    }
    return false
  }
  const index = memberIndex(before), isNew = (subject: string): boolean => isSomebody(subject) && !index.memberOf.has(subject) && !before.powerOf.has(subject) &&
    !(subject.startsWith('acct:') ? index.devices.has(subject) || before.agents.has(subject.slice(5)) : before.devices.has(subject.slice(4) as PrincipalId))
  const listed = (was: ReadonlySet<string>, is: ReadonlySet<string>): boolean => [...keysChanged(was, is)].some(key => was.has(key) !== is.has(key))
  const until = (a: { readonly until?: number }, b: { readonly until?: number }): boolean => a.until === b.until
  // (by what they say: the rows of the genesis are other objects wherever they were made anew)
  return moved(before.powers, next.powers, sameValue, power => isNew(power.who)) || moved(before.groupMembers, next.groupMembers, until, m => isNew(m.member)) ||
    // (a group that nothing was given yet gives nobody anything by whoever fills it)
    moved(before.fills, next.fills, (a, b) => setOf(a.filled) === setOf(b.filled), (_, group) => !before.powerOf.has(group) && !index.memberOf.has(group)) ||
    moved(before.rules, next.rules, sameValue) || moved(before.words, next.words, (a, b) => sameValue(a.may, b.may), () => true) ||
    moved(before.bindings, next.bindings, (a, b) => a.owner === b.owner && sameValue(a.words, b.words), b => b.words === undefined) ||
    moved(before.admissions, next.admissions, (a, b) => a.tie === b.tie, (_, key) => isNew(admissionOf(key).who)) ||
    moved(before.agents, next.agents, (a, b) => a.person === b.person && a.key === b.key, (_, account) => isNew(`acct:${account}`)) ||
    moved(before.deputies, next.deputies, (a, b) => a.loan === b.loan, (_, key) => !before.devices.has(key)) ||
    moved(before.circles, next.circles, () => false, () => true) || moved(before.revoked, next.revoked, () => true) || moved(before.removedPeople, next.removedPeople, () => true) || listed(before.banned, next.banned)
}

export interface AuthorityCheckpointBase {
  readonly throughMs: number
  readonly entryCount: number
  readonly registers: AuthorityRegisters
  readonly inlineBodies?: Readonly<Record<string, Uint8Array>>
  /** Bindings before the cut whose programs topics still run (`AuthorityHint.programBindings`). */
  readonly programBindings?: readonly BindRegister[]
}

/**
 * A question about the authority before the checkpoint it started from, whose history is not held
 * here (`LogAuthorityView.startsAtMs`). The registers at the checkpoint are no answer: a member it no
 * longer names may have written before it. The caller loads the history first (`completeHistory`).
 */
export class AuthorityBeforeBaseError extends Error {
  readonly code = 'AUTHORITY_BEFORE_BASE' as const
  constructor(askedMs: number, startsAtMs: number) {
    super(`AUTHORITY_BEFORE_BASE: asked for the authority as of ${askedMs}, and it starts here from a checkpoint at ${startsAtMs}`)
  }
}

/** Where an entry is judged: up to which time rights that end hold, up to where the changes of the rules count (`position` without it), and its own date. */
export interface RulesPlace { readonly position: number; readonly placeMs?: number; readonly dateMs: number }

export class LogAuthorityView {
  readonly #genesis: DomainLogGenesis
  readonly #initial: AuthorityRegisters
  #base: AuthorityCheckpointBase | null = null
  /** Facts at or before the base, by id: they answer nothing until they are found to be all of them (`completeHistory`). */
  readonly #past = new Map<string, LogEntry>()
  /** The registers after each entry of the history through the base, once it is complete. */
  #pastSnapshots: ReadonlyMap<number, AuthorityRegisters> | null = null
  /** Every authority entry this replica holds, by entry id. */
  readonly #entries = new Map<string, LogEntry>()
  /** Up to when batches have placed all changes, where the rules have an order; the others count after that, in authored order. */
  #closedMs = Number.NEGATIVE_INFINITY
  /** By id, when a change counts that a batch placed. */
  readonly #placed = new Map<string, number>()
  /** The registers after each of these, the last with where the chain stands. */
  readonly #settled = new Map<number, AuthorityRegisters>()
  /** What is folded past them, and how many of these a batch placed since. */
  #rows: PlacedChange[] = []
  #done = 0
  /** Facts refused as late (`decideVotes`): never folded. */
  #excluded: ReadonlySet<string> = new Set()
  #timeline: ReturnType<typeof foldLogAuthority> | undefined
  readonly #times = new Map<number | string, AuthorityAt>()
  /** `snapshots()` as a list, for as long as they stay as they are. */
  #steps: (readonly [number, AuthorityRegisters])[] | undefined
  #version = 0
  /** Program bodies authority entries carried inline (registry entries), checked against their refs. */
  readonly programs = new ProgramBodies()

  readonly #onEntry: ((id: string) => void) | undefined
  /** What checks an entry that shows another log. */
  readonly #check: () => AuthorityCheck | undefined

  /** `onEntry` hears the id of each entry as it is first taken. */
  constructor(genesis: DomainLogGenesis, onEntry?: (id: string) => void, check: () => AuthorityCheck | undefined = () => undefined) {
    this.#genesis = genesis
    this.#check = check
    this.#onEntry = onEntry
    this.#initial = AuthorityRegisters.initial(authorityGenesisOf(genesis))
  }
  get size(): number { return (this.#base?.entryCount ?? 0) + this.#entries.size }
  /** Installed authority checkpoint base, if this replica started from one instead of genesis. */
  get base(): AuthorityCheckpointBase | null { return this.#base }
  /**
   * The first time this view answers for: every question about the authority as of an earlier one
   * throws (`AuthorityBeforeBaseError`). `-Infinity` where it holds the whole history.
   */
  get startsAtMs(): number { return this.#base === null || this.#pastSnapshots !== null ? Number.NEGATIVE_INFINITY : this.#base.throughMs }
  /** Changes whenever the fold changes. */
  get version(): number { return this.#version }
  has(factId: string): boolean { return this.#entries.has(factId) }
  latest(): AuthorityAt { return this.atTime(this.latestTimeMs) }
  /** The authority entries held (refused ones included). */
  entries(): ReadonlyMap<string, LogEntry> { return this.#entries }

  /** Start this authority view, which holds no entry up to `base.throughMs`, from a verified checkpoint base; later entries fold on top. */
  installBase(base: AuthorityCheckpointBase): void {
    const before = { base: this.#base, past: [...this.#past], pastSnapshots: this.#pastSnapshots }
    this.#base = base
    this.#unplaced()
    this.#past.clear()
    this.#pastSnapshots = null
    if (base.inlineBodies !== undefined) {
      for (const [ref, bytes] of Object.entries(base.inlineBodies)) {
        try {
          checkInlineProgram(ref, bytes, PROGRAM_INLINE_MAX_BYTES)
          this.programs.putInline(ref, bytes, PROGRAM_INLINE_MAX_BYTES)
        } catch {
          // Ignore mismatched inline bodies; the fold refuses any entry referencing them
        }
      }
    }
    this.#orUndo(() => { this.#refold() }, () => {
      this.#base = before.base
      this.#unplaced()
      this.#pastSnapshots = before.pastSnapshots
      for (const [id, fact] of before.past) this.#past.set(id, fact)
    })
  }

  /** Fold, or leave everything as the last fold had it: a fold throws when this device could not check a signature in it (`HostFaultError`). */
  #orUndo(fold: () => void, undo: () => void): void {
    try { fold() } catch (error) {
      undo()
      throw error
    }
  }

  /** Keep entries at or before the base (their signatures checked by the caller) towards its history. */
  keepPast(entries: readonly LogEntry[]): void {
    if (this.#pastSnapshots !== null) return
    for (const entry of entries) this.#past.set(entry.id, entry)
  }

  /** The entries kept towards the base's history. */
  pastEntries(): readonly LogEntry[] { return [...this.#past.values()] }

  /**
   * Take the entries kept (`keepPast`) for the history the base stands for. `complete`: they are, and from then on this view answers for every
   * time. `other`: they aren't those it was made of, by the digest in its registers. `wrong`: they are, and come to other registers.
   */
  completeHistory(entries = this.pastEntries()): 'complete' | 'other' | 'wrong' {
    const base = this.#base
    if (base === null || this.#pastSnapshots !== null) return 'complete'
    const history = foldLogAuthority(this.#genesis, placedAfter(Number.NEGATIVE_INFINITY, inAuthoredOrder(entries)), undefined, this.#check())
    if (history.registers.history !== base.registers.history) return 'other'
    if (authorityRegistersDigest(history.registers) !== authorityRegistersDigest(base.registers)) return 'wrong'
    this.#past.clear()
    for (const entry of entries) { this.#past.set(entry.id, entry); this.#keepInlineBodies(entry) }
    this.#pastSnapshots = history.snapshots
    this.#moved()
    return 'complete'
  }

  /** The history the base stands for, where somebody orders the rules, as `read` has it from the start with every batch. */
  completeFrom(read: LogAuthorityView): 'complete' | 'wrong' {
    const { throughMs, registers } = this.#base!
    if (authorityRegistersDigest(read.registersAt(throughMs)) !== authorityRegistersDigest(registers)) return 'wrong'
    this.#past.clear()
    for (const [id, entry] of read.#entries) if (read.#placed.has(id) && read.positionOf(entry) <= throughMs) { this.#past.set(id, entry); this.#keepInlineBodies(entry) }
    this.#pastSnapshots = new Map([...read.snapshots()].filter(([ms]) => ms <= throughMs))
    this.#moved()
    return 'complete'
  }

  /** The digest of every entry applied through `throughMs` (`AuthorityRegisters.history`), or through the start where that is later. */
  historyThrough(throughMs: number): string { return this.registersAt(Math.max(throughMs, this.startsAtMs, 0)).history }

  /** Take authority entries whose signatures the caller verified (they are not checked again on any refold); returns how many were new. */
  ingest(entries: readonly LogEntry[]): number {
    const fresh: LogEntry[] = []
    for (const entry of entries) {
      if (this.#entries.has(entry.id)) continue
      this.#entries.set(entry.id, entry)
      this.#onEntry?.(entry.id)
      this.#keepInlineBodies(entry)
      fresh.push(entry)
    }
    if (fresh.length > 0) {
      this.#orUndo(() => { if (!this.#extend(fresh)) this.#refold() }, () => {
        // Not folded, so not held: they are new when they come again
        for (const { id } of fresh) this.#entries.delete(id)
      })
    }
    return fresh.length
  }

  /**
   * Fold entries dated after every folded one onto the end of the timeline: the same fold a replay
   * makes, without checking and evaluating every earlier authority entry again. False (nothing
   * changed) when one of them sorts inside the timeline: the caller folds from the start.
   */
  #extend(fresh: readonly LogEntry[]): boolean {
    const timeline = this.#timeline
    if (timeline === undefined) return false
    const rows = this.#open(fresh)
    if (rows.length > 0 && rows[0]!.t <= timeline.latestTimeMs) return false
    const rules = authorityGenesisOf(this.#genesis)
    let { registers, latestTimeMs } = timeline
    const snapshots = new Map(timeline.snapshots)
    for (const { entry, t } of rows) {
      latestTimeMs = Math.max(latestTimeMs, t)
      const result = applyAuthorityEntry(rules, registers, entry, t, this.#check())
      if (result.ok) registers = result.registers
      snapshots.set(t, registers)
    }
    this.#rows.push(...rows)
    this.#timeline = { registers, latestTimeMs, snapshots }
    this.#moved()
    this.#version++
    return true
  }

  /** When `entry` counts: from its date on, or from later where a batch placed it so, or will. */
  positionOf(entry: LogEntry): number { return this.#placed.get(entry.id) ?? Math.max(entry.head.at!, this.#closedMs + 1) }

  /** Whether the state this view starts from has `entry`, or a time that is over for it. */
  behindBase({ id, at }: { readonly id: string; readonly at: number | null }): boolean {
    if (this.#base === null) return false
    const { throughMs, registers: { order } } = this.#base
    return order === null ? at! <= throughMs : at! < order.floorMs || order.recent.some(([one]) => one === id)
  }

  /** Those of `entries` that no batch placed and nothing refused, where they count. */
  #open(entries: Iterable<LogEntry>): PlacedChange[] {
    return placedAfter(this.#closedMs, inAuthoredOrder(entries).filter(e => !this.#excluded.has(e.id) && !this.#placed.has(e.id) && !this.behindBase({ id: e.id, at: e.head.at })))
  }

  /** Nothing is placed but by the state this view starts from. */
  #unplaced(): void {
    this.#steps = undefined
    this.#placed.clear()
    this.#settled.clear()
    this.#closedMs = this.#base?.registers.order?.atMs ?? Number.NEGATIVE_INFINITY
  }

  /** The batches fell away that this view was told of (`place`). */
  unplace(): void { this.#unplaced(); this.#refold() }

  /** The registers after the last batch, and as they were after the one at `atMs`; undefined where none is known. */
  settled(atMs = this.#closedMs): AuthorityRegisters | undefined { return this.#settled.get(atMs) ?? (atMs === (this.#base?.registers.order?.atMs ?? Number.NEGATIVE_INFINITY) ? this.#startRegisters() : undefined) }

  /** The registers after each of `entries`, were they the next ones to count after the batch at `atMs`. */
  * after(atMs: number, entries: readonly LogEntry[]): Iterable<AuthorityRegisters> {
    const rows = placedAfter(atMs, entries), { snapshots } = foldLogAuthority(this.#genesis, rows, { throughMs: atMs, registers: this.settled(atMs)! }, this.#check())
    for (const { t } of rows) yield snapshots.get(t)!
  }

  /** A batch places `ids`, in this order; the chain then stands at `order`. */
  place(ids: readonly string[], order: Omit<RulesOrder, 'recent'>): void {
    const rows = placedAfter(this.#closedMs, ids.flatMap(id => this.#entries.get(id) ?? [])), before = this.settled()!, next = this.#rows[this.#done + rows.length]
    // Mostly the entries stand as they were folded on arrival
    const asFolded = rows.every(({ entry, t }, i) => { const is = this.#rows[this.#done + i]; return is?.entry.id === entry.id && is.t === t }) && (next === undefined || next.t > order.atMs)
    const { snapshots } = asFolded ? this.#timeline! : foldLogAuthority(this.#genesis, rows, { throughMs: this.#closedMs, registers: before }, this.#check())
    let registers = before
    for (const { entry: { id }, t } of rows) { this.#placed.set(id, t); this.#settled.set(t, registers = snapshots.get(t)!) }
    registers = registers.clone()
    registers.order = { ...order, recent: [...before.order?.recent ?? [], ...rows.map(({ entry: { id, head } }) => [id, head.at!] as const)].filter(([, at]) => at >= order.floorMs) }
    this.#settled.set(order.atMs, registers)
    this.#closedMs = order.atMs
    if (!asFolded) { this.#refold(); return }
    this.#done += rows.length
    if (next === undefined) this.#timeline = { ...this.#timeline!, registers }
    this.#moved()
    this.#version++
  }

  /** The changes that no batch has placed yet, as they would count now. */
  unplaced(): readonly PlacedChange[] { return this.#rows.slice(this.#done) }

  /** The entries left out as refused. */
  get excluded(): ReadonlySet<string> { return this.#excluded }

  /** Leave out entries refused as late; returns whether the fold changed. */
  exclude(refused: ReadonlySet<string>): boolean {
    if (refused.size === this.#excluded.size && [...refused].every(id => this.#excluded.has(id))) return false
    const before = this.#excluded
    this.#excluded = new Set(refused)
    this.#orUndo(() => { this.#refold() }, () => { this.#excluded = before })
    return true
  }

  /** Keep the inline program bodies an entry carries that match their refs (the fold decides whether the entry counts). */
  #keepInlineBodies(entry: LogEntry): void {
    const keep = (ref: string, bytes: Uint8Array, maxBytes: number): void => {
      try {
        checkInlineProgram(ref, bytes, maxBytes)
        this.programs.putInline(ref, bytes, maxBytes)
      } catch {
        // A body that does not stand for its ref is not kept; the fold refuses its entry
      }
    }
    for (const statement of entry.says) {
      const a = statement.relation === 'registry_entry' ? assertionOf(statement) : null
      if (a?.relation === 'registry_entry' && a.body !== undefined) keep(a.ref, a.body, PROGRAM_INLINE_MAX_BYTES)
    }
  }

  /** The registers the timeline starts from: the genesis's, or those of a base whose history is not held. */
  #startRegisters(): AuthorityRegisters {
    return this.#base !== null && this.#pastSnapshots === null ? this.#base.registers : this.#initial
  }

  /** The registers at some time are others now. */
  #moved(): void {
    this.#times.clear()
    this.#steps = undefined
  }

  /** The registers after each author time this view holds, oldest first: from the genesis, or from the base. */
  * snapshots(): Iterable<readonly [number, AuthorityRegisters]> {
    if (this.#pastSnapshots !== null) yield* this.#pastSnapshots
    yield* this.#settled
    if (this.#timeline !== undefined) for (const at of this.#timeline.snapshots) if (at[0] > this.#closedMs || this.#settled.size === 0) yield at
  }

  /** The registers after every entry this replica folded: each register's whole segment history. */
  #latestRegisters(): AuthorityRegisters {
    return this.#timeline?.registers ?? this.#base?.registers ?? this.#initial
  }

  /** The privacy in force for `domain` at author time `position`. */
  privacyAt(domain: string, position: number): DomainPrivacy | undefined {
    return domainPrivacyAt(this.#latestRegisters(), domain, position)
  }

  /** The finality binding in force for `domain` at author time `position`. */
  finalityAt(domain: string, position: number): VerifierBinding | undefined {
    return domainFinalityAt(this.#latestRegisters(), domain, position)
  }

  /** The ordering lane in force for `domain` at author time `position`: its finality says which. */
  laneAt(domain: string, position: number): OrderingLane | undefined {
    const finality = this.finalityAt(domain, position)
    return finality === undefined ? undefined : laneOfPolicy(finality.policy)
  }

  /** How often the entries were folded from the start: each time what others folded on them may be another. */
  refolds = 0

  #refold(): void {
    this.refolds++
    this.#steps = undefined
    const rows = this.#open(this.#entries.values()), placed = this.#settled.size > 0 ? this.settled() : undefined
    const folded = perfTime('fold.authority', () => foldLogAuthority(this.#genesis, rows, placed === undefined ? this.#base ?? undefined : { throughMs: this.#closedMs, registers: placed }, this.#check()))
    this.#timeline = folded
    this.#rows = rows
    this.#done = 0
    this.#moved()
    this.#version++
  }

  /**
   * What of `entry` the authority would go by today had the log taken it when it was written: each of its statements without
   * which the authority would be another one. What somebody has said since took the place of the others.
   */
  stillSaid(entry: LogEntry): LogEntry['says'] {
    if (this.#base !== null && entry.head.at! <= this.#base.throughMs) return entry.says
    const placed = [...this.#placed.keys()].map(id => this.#entries.get(id)!), others = [...this.#entries.values()].filter(e => e.id !== entry.id && !this.#excluded.has(e.id) && !this.#placed.has(e.id))
    const rows = (all: readonly LogEntry[]): PlacedChange[] => [...placed, ...inAuthoredOrder(all)].map(e => ({ entry: e, t: e.id === entry.id ? entry.head.at! : this.positionOf(e) })).sort((a, b) => a.t - b.t)
    const stateWith = (says: LogEntry['says']): string => whatItSays(foldLogAuthority(this.#genesis, rows(says.length === 0 ? others : [...others, { ...entry, says }]), this.#base ?? undefined, this.#check()).registers)
    const today = stateWith(entry.says)
    return entry.says.filter(one => stateWith(entry.says.filter(s => s !== one)) !== today)
  }

  /** Whether `entry` would change what the authority says if somebody said it at `atMs`, after all there is. */
  wouldChange(entry: LogEntry, atMs: number): boolean {
    const { registers, timeMs } = this.latest(), applied = applyAuthorityEntry(authorityGenesisOf(this.#genesis), registers, entry, Math.max(atMs, timeMs + 1), this.#check())
    return applied.ok && whatItSays(applied.registers) !== whatItSays(registers)
  }

  /** Why an entry that is held has no effect, by the rules and what stands before it; null: it has. */
  whyWithout(entry: LogEntry): { readonly code: string; readonly reason: string } | null {
    const t = this.positionOf(entry)
    if (t - 1 < this.startsAtMs) return null
    const before = this.atTime(t - 1), applied = applyAuthorityEntry(authorityGenesisOf(this.#genesis), before.registers, entry, t, this.#check())
    return applied.ok ? null : { code: applied.code, reason: applied.reason }
  }

  /** When `who` stopped reading the log by an entry held here, and by which: null, it reads, never did, or its time just ran out. */
  stoppedReading(who: PrincipalId): { readonly atMs: number; readonly by: readonly LogEntry[] } | null {
    const genesis = authorityGenesisOf(this.#genesis), reads = (regs: AuthorityRegisters, at: number): boolean => capable(genesis, regs, who, 'read', PAGE, at)
    const states = [[Number.isFinite(this.startsAtMs) ? this.startsAtMs : 0, this.#startRegisters()] as const, ...this.snapshots()]
    for (let i = states.length - 1; i >= 0; i--) {
      const [atMs, regs] = states[i]!
      if (reads(regs, atMs)) return null
      if (i > 0 && reads(states[i - 1]![1], atMs)) return { atMs, by: [...this.#entries.values()].filter(e => !this.#excluded.has(e.id) && this.positionOf(e) === atMs) }
    }
    return null
  }

  /** Takes back an entry that nobody else has. */
  forget(id: string): void {
    if (!this.#entries.delete(id)) return
    this.#refold()
  }

  /**
   * The signers of the settlement policy of a domain per author time: its keys and every principal with `anchor` and
   * all of its `holders` words on the topic that began the domain (`signsAs`) in the state before that time, each with its weight (a named key's, else 1). Segments
   * start where the set changes. `from`: the earliest author time the caller decides; the first
   * segment holds for every earlier one, which says nothing about a time before this view starts. `ends`: where steps went on because
   * too few voters were left (`FinalitySegment.goesOn`). From there on those sign who do after the step.
   */
  signerSegments(domain: string, policy: Pick<ResolvedSettlement, 'holders' | 'keys' | 'weights' | 'weight' | 'oneLiarIn'>, from: number, ends: readonly NamedEnd[] = []): SignerSegment[] {
    const { holders, keys } = policy, target = targetOfDomain(domain), way = wayTo(placeOfDomain(domain))
    if (policy.oneLiarIn !== null) return this.#presentSegments(target, policy, from)
    if (holders.length === 0) return staticSignerSegments(policy)
    // Who signs for a time is decided by the state before it
    if (this.startsAtMs !== Number.NEGATIVE_INFINITY && from <= this.startsAtMs) throw new AuthorityBeforeBaseError(from, this.startsAtMs)
    const genesis = authorityGenesisOf(this.#genesis)
    const setOf = (regs: AuthorityRegisters, at: number): SignerSegment => {
      const out = new Set(keys)
      for (const p of authorityPrincipals(regs)) if (signsAs(genesis, regs, p, holders, target, at)) out.add(p)
      return withWeights(Number.NEGATIVE_INFINITY, [...out].sort(), policy)
    }
    const start = this.#startRegisters(), segments: SignerSegment[] = [setOf(start, Number.isFinite(this.startsAtMs) ? this.startsAtMs : 0)]
    let before = [Number.isFinite(this.startsAtMs) ? this.startsAtMs : 0, start] as const
    for (const [ms, regs] of this.snapshots()) {
      // (a binding on the way to the domain says whose it is and how far its words are lent, which counts there)
      const held = before[1], sameThere = (name: string): boolean => { const was = held.bindingOf(name), is = regs.bindingOf(name); return was === is || (was?.owner === is?.owner && sameValue(was?.words, is?.words)) }
      const same = way.every(sameThere) && sameSigners(held, before[0], regs, ms)
      before = [ms, regs]
      if (same) continue
      const { signers, weights } = setOf(regs, ms)
      const last = segments.at(-1)!
      if (signers.length === last.signers.length && signers.every((s, i) => s === last.signers[i])) continue
      // The state after the entries at `ms` holds for author times after it
      const next = { from: ms + 1, signers, ...(weights !== undefined ? { weights } : {}) }
      if (last.from === ms + 1) segments[segments.length - 1] = next
      else segments.push(next)
    }
    return ends.reduce((all, { throughMs, atMs }) => {
      const after = all.findLast(s => s.from <= atMs + 1)!
      return [...all.filter(s => s.from <= throughMs && s !== after), { ...after, from: after.from <= throughMs ? after.from : throughMs + 1 }, ...all.filter(s => s.from > atMs + 1)]
    }, segments)
  }

  /**
   * Those who decide the authority because they are there, period after period: the first of the groups drawn. One who may vote no more is stopped at once and is among them until the period ends: their votes count
   * for nothing, and what a decision takes stays the same. So nobody comes to decide alone by stopping others.
   */
  #presentSegments(target: string, policy: Pick<ResolvedSettlement, 'keys' | 'oneLiarIn'>, from: number): SignerSegment[] {
    if (this.startsAtMs !== Number.NEGATIVE_INFINITY && from <= this.startsAtMs) throw new AuthorityBeforeBaseError(from, this.startsAtMs)
    const genesis = authorityGenesisOf(this.#genesis), start = this.#startRegisters(), startMs = Number.isFinite(this.startsAtMs) ? this.startsAtMs : 0
    const voters = [votersFrom(start, policy, startMs), ...start.validators.voters.filter(v => v.from > startMs)], stops: { signer: string; fromMs: number; untilMs?: number }[] = []
    const look = (regs: AuthorityRegisters, atMs: number): void => {
      for (const v of regs.validators.voters) {
        if (v.from > voters.at(-1)!.from) voters.push(v)
        else if (v.from === voters.at(-1)!.from) voters[voters.length - 1] = v
      }
      for (const signer of new Set(voters.flatMap(v => v.groups[0]!))) {
        const open = stops.find(s => s.signer === signer && s.untilMs === undefined), may = !stopsVoting(genesis, regs, signer, target, atMs)
        if (may && open !== undefined) open.untilMs = atMs + 1
        else if (!may && open === undefined) stops.push({ signer, fromMs: atMs + 1 })
      }
    }
    for (const [ms, regs] of this.snapshots()) look(regs, ms)
    const [first, ...rest] = voters.map(({ from: since, groups, liars }) => ({ from: since, signers: groups[0]!, liars }))
    return withStops([{ ...first!, from: Number.NEGATIVE_INFINITY }, ...rest], stops)
  }

  /** Who votes on a domain from `ms` on where members do while they are there, in their groups, as far as the authority says it at `asOfMs`. */
  presentVoters(domain: string, policy: Pick<ResolvedSettlement, 'keys' | 'oneLiarIn'>, ms: number, asOfMs: number): Omit<VotersThen, 'policy'> {
    const regs = this.registersAt(asOfMs), target = targetOfDomain(domain), genesis = authorityGenesisOf(this.#genesis), { groups, liars, seed } = votersFrom(regs, policy, ms)
    return { seed, groups: groups.map(signers => {
      const stopped = signers.filter(key => stopsVoting(genesis, regs, key, target, asOfMs))
      return { signers, liars, ...stopped.length === 0 ? {} : { stopped } }
    }) }
  }

  get latestTimeMs(): number { return this.#timeline?.latestTimeMs ?? this.#base?.throughMs ?? 0 }

  /** The registers through `timeMs` (`atTime` without evaluating them). */
  registersAt(timeMs: number): AuthorityRegisters {
    if (timeMs < this.startsAtMs) throw new AuthorityBeforeBaseError(timeMs, this.startsAtMs)
    const steps = this.#steps ??= [...this.snapshots()]
    let lo = 0
    for (let hi = steps.length; lo < hi;) {
      const mid = (lo + hi) >> 1
      if (steps[mid]![0] > timeMs) hi = mid
      else lo = mid + 1
    }
    return lo === 0 ? this.#startRegisters() : steps[lo - 1]![1]
  }

  /**
   * The authority as of `placeMs`, its rights that end by the clock judged at `timeMs`. An entry that a batch settled goes by the changes up to
   * the batch's `authorityMs`, and by its own date for what had run out (docs/SOVEREIGN_DOMAINS.md §2). Everywhere else they are one.
   */
  atTime(timeMs: number, placeMs = timeMs): AuthorityAt {
    if (timeMs === Number.MAX_SAFE_INTEGER) timeMs = this.latestTimeMs
    if (placeMs === Number.MAX_SAFE_INTEGER) placeMs = this.latestTimeMs
    const key = placeMs === timeMs ? timeMs : `${placeMs} ${timeMs}`
    const cached = this.#times.get(key)
    if (cached) return cached
    const registers = this.registersAt(placeMs)
    const genesis = authorityGenesisOf(this.#genesis)
    const at = { timeMs, registers, state: perfTime('fold.authority.at', () => authorityStateOf(genesis, registers)) }
    if (this.#times.size > 64) this.#times.clear()
    this.#times.set(key, at)
    return at
  }

  /**
   * Whether `principalHex` holds capability `cap` on `resource` (a topic, a target, or the log
   * itself: `resourceTarget`) at `cutTimeMs`, by the changes up to `placeMs` (`atTime`).
   */
  can(principalHex: string, cap: string, resource: string, cutTimeMs: number, placeMs?: number): boolean {
    const at = this.atTime(cutTimeMs, placeMs)
    return canOn(at.state, deviceSubjectOf(principalHex), cap, resourceTarget(this.#genesis.logId, resource), at.timeMs)
  }

  /** Whether `program` is shown to keep `law` for what stands at `at`, and not convicted there since. */
  lawShown(program: string, law: string, at: Place, { position, placeMs }: Omit<RulesPlace, 'dateMs'>): LawStands | null {
    const regs = this.atTime(position, placeMs).registers
    if (!lawShownAt(regs, program, law, at)) return null
    const { by, from, output, atMs } = shownAt(regs, at).get(shownId(program, law))!
    return { by, from, output, atMs }
  }

  /** Whether a law that `topic` is held to isn't shown, at its place, of the program that runs there (`LogRules.unshown`). */
  unshown(topic: string, programHash: string, { position, placeMs }: Omit<RulesPlace, 'dateMs'>): boolean {
    const regs = this.atTime(position, placeMs).registers, name = regs.templateOf(topic)
    const last = regs.bindingOf(topic) ?? (name === undefined ? undefined : regs.bindingOf(name))
    // Where the next program waits for its time, the one before goes on under the laws that it had
    const runs = last?.programHash === programHash ? last : last?.earlier?.findLast(b => b.programHash === programHash) ?? last
    return runs?.laws?.some(law => !lawShownAt(regs, programHash, law, placeOfName(topic))) === true
  }

  /** By what right the author of `entry` writes `topic`, a topic of `domain`: a member's, a guest's, or none. */
  standing(entry: LogEntry, topic: string, domain: string, { position, placeMs, dateMs }: RulesPlace): Standing | null {
    const { registers: regs, state, timeMs } = this.atTime(position, placeMs), powers = powersSaid(entry), target = topicTarget(topic)
    if (powers === null) return null
    if (isJoined(regs, entry.by)) {
      const key = deviceSubjectOf(entry.by)
      return canOn(goingBy(state, key, powers), key, 'write', target, timeMs) ? this.#member(state, entry, powers, timeMs) : null
    }
    const found = guestStanding(authorityGenesisOf(this.#genesis), regs, entry, topic, dateMs)
    if (found === undefined) return null
    const { joins, ...guest } = found, who = { ...ofAccount(regs, guest.account), may: this.#visits(regs, entry, powers, dateMs) }
    if (powers.length > 0 && who.may.can(entry.by, 'write', target) !== true) return null
    return joins === true ? { ...who, joins } : { ...who, guest: { ...guest, limits: guestLimitsOf(regs, domain) } }
  }

  /** Who the author of `entry` is, whose key has joined. `may` is said only where the entry names the powers they go by: else it is what the log says of their key. */
  #member(state: AuthorityState, { by }: LogEntry, powers: readonly RowId[] | null, timeMs: number): Pick<Standing, 'account' | 'agent' | 'answers' | 'confirmed' | 'may'> {
    const { regs } = state, key = deviceSubjectOf(by)
    return {
      ...ofAccount(regs, regs.accountOf(by)), ...(withheldFrom(regs, key) === null ? { confirmed: true } : {}),
      ...(powers?.length === 0 ? {} : { may: rightsIn(regs, goingBy(state, key, powers ?? []), timeMs, who => powers !== null && who === by) }),
    }
  }

  /** What the author of `entry`, whose key hasn't joined, may do by the sign-in in it: worked out once somebody asks. */
  #visits(regs: AuthorityRegisters, entry: LogEntry, powers: readonly RowId[] | null, dateMs: number): Asked {
    const genesis = authorityGenesisOf(this.#genesis)
    let made: Asked | undefined
    const rights = () => {
      if (made !== undefined) return made
      const visitor = powers === null ? undefined : visitorOf(genesis, regs, entry, dateMs)
      return made = rightsIn(regs, goingBy(visitor?.state ?? authorityStateOf(genesis, regs), deviceSubjectOf(entry.by), powers ?? []), dateMs, who => visitor !== undefined && who === entry.by)
    }
    return { can: (...of) => rights().can(...of), words: (...of) => rights().words(...of), via: (...of) => rights().via(...of), only: (...of) => rights().only(...of) }
  }

  /** Who the author of `entry` is by the authority at a place, whether or not they may write anything (`LogRules.standsAs`). */
  #standsAs(entry: LogEntry, { registers: regs, state, timeMs }: AuthorityAt, dateMs: number): ReturnType<LogRules['standsAs']> {
    const powers = powersSaid(entry)
    if (isJoined(regs, entry.by)) return this.#member(state, entry, powers, timeMs)
    return { ...ofAccount(regs, regs.accountOf(entry.by) ?? signedInAs(state, entry, dateMs)), may: this.#visits(regs, entry, powers, dateMs) }
  }

  /**
   * What the root of the log says in `domain` to whoever folds an entry: by the changes up to `placeMs`, for what had ended by `position` (`atTime`).
   * `dateMs` is the entry's own date, for a sign-in that it carries.
   */
  rulesAt(domain: string, place: RulesPlace, session: Pick<LogRules, 'fuel' | 'proven'> & { readonly signedIn: (entry: LogEntry) => void }): LogRules {
    const { position, placeMs, dateMs } = place, at = this.atTime(position, placeMs), { registers: regs, timeMs } = at, genesis = authorityGenesisOf(this.#genesis), logId = this.#genesis.logId
    return {
      ...this.whoMay(position, placeMs),
      ...(session.proven === undefined ? {} : { proven: session.proven }),
      fuel: session.fuel,
      admit: (entry, topic) => {
        const standing = this.standing(entry, topic, domain, place)
        if (standing === null) return null
        if (standing.guest?.account != null) session.signedIn(entry)
        const approved = this.#approved(entry, topic, at.state), ballot = this.#ballot(entry.by, topic, at)
        return { ...standing, ...(approved === undefined ? {} : { approved }), ...(ballot === undefined ? {} : { ballot }) }
      },
      standsAs: entry => this.#standsAs(entry, at, dateMs),
      domainOf: name => this.domainOf(name, placeMs ?? position),
      reserved: (name, binds = false) => { const own = regs.settings.get(name); return regs.bindingOf(name) !== undefined || (!binds && own !== undefined && own.by === undefined) },
      introduces: (author, account, topic) => introducing(genesis, regs, author, account, topic, domain, timeMs),
      interpreter: name => (interpreterRefusal(regs, name, domain, timeMs + 1) === null ? registryAt(regs, name, timeMs + 1, placeOfDomain(domain))?.ref ?? null : null),
      source: name => regs.domainSources.get(domainSourceKey(domain, name)) ?? null,
      signers: () => ({ log: hexToBytes(logId), signers: signersOf(logId, regs) }),
      lawShown: (program, law, topic) => this.lawShown(program, law, placeOfName(topic), place),
      unshown: (topic, programHash) => this.unshown(topic, programHash, place),
      declares: topic => {
        const family = regs.templateOf(topic), bound = regs.bindingOf(topic) ?? (family === undefined ? undefined : regs.bindingOf(family))
        return bound === undefined ? null : { programHash: bound.programHash, words: bound.words ?? {} }
      },
    }
  }

  /** What counts voices: it is here as soon as a rule or a proposal needs it (`needsMore`). */
  #decides(): NonNullable<AuthorityCheck['decides']> {
    const decides = this.#check()?.decides
    if (decides === undefined) throw new FoldInterruptedError({ reason: 'host-fault', detail: 'DECIDES_NOT_LOADED' })
    return decides
  }

  /** Whether whoever signed `entry` was asked about it by the page that the rules for `topic` name, in an approval window. Undefined where none asks for that. */
  #approved(entry: LogEntry, topic: string, state: AuthorityState): boolean | undefined {
    const { regs } = state
    if (regs.rules.size === 0) return undefined
    // Those about what is written there, and about its program, which decides what becomes of that (`rebind` is asked for with `bind`). A second key is asked for by a rule beside that of the window (`AskedFirst.need`)
    const rules = [...new Map((['rebind', 'write'] as const).flatMap(what => rulesAsked(state, what, topic)).map(rule => [rule.id, rule])).values()].filter(rule => agreesOf(rule).some(({ together }) => together === true)), asks = rules.map(({ id }) => id)
    return !rules.some(rule => agreesOf(rule).some(({ from }) => from !== undefined)) ? undefined : entry.approved === true && this.#decides().metByEntry(state, asks, entry).length === asks.length
  }

  /** Which ballot of an open proposal of this log `topic` is of, where voices stand in a domain of their own (`<votes>/<vote>`), and who `author` is in it. */
  #ballot(author: PrincipalId, topic: string, { registers, state, timeMs }: AuthorityAt): Ballot | undefined {
    if (registers.proposals.size === 0 || !topic.includes('/')) return undefined
    for (const p of registers.proposals.values()) for (const ballot of p.ballots) {
      const { vote, rule, at, rolls } = ballot, row = registers.rules.get(rule)
      if (vote === undefined || row === undefined) continue
      const way = agreesOf(row).findIndex(({ votes }) => votes !== undefined && `${topic}/`.startsWith(`${decisionTopic(votes, vote)}/`)), people = rolls[way]
      if (typeof people !== 'number') continue
      if (ballot.passed !== undefined || timeMs > p.expiresAtMs) return undefined
      const { openedAt, voterIn } = this.#decides(), voter = voterIn(state, p, ballot, way, author)
      return {
        vote, at, people, kinds: [...new Set(p.assertions.flatMap(kindsOf))].sort(), openedMs: openedAt(p, row), expiresMs: p.expiresAtMs,
        voter: voter === null ? null : voterName(this.#genesis.logId, at, voter),
      }
    }
    return undefined
  }

  /** Whether nobody at all can put another program in the place of the one that `name` has now: a topic, or one like `account/*` that stands for many. */
  isBindSealed(name: string): boolean { return isBindSealed(this.latest().state, name) }

  /** Whether `principalHex` writes anything now, in `domain` or on the whole page (`holdsWithin`). */
  writes(principalHex: string, domain?: string): boolean {
    const at = this.latest()
    return holdsWithin(at.state, deviceSubjectOf(principalHex), 'write', at.timeMs, domain)
  }

  /**
   * Whether `principalHex` could write in `domain`, and that has ended by the clock before `atMs`: by a power, a membership or a seat in another log. By
   * the authority at `atMs`, or with `known` by the newest. No: they still may, never could, or somebody took it from them.
   */
  writeEnded(principalHex: string, domain: string, atMs: number, known = false): boolean {
    const { registers, state } = known ? this.latest() : this.atTime(atMs), key = `${principalHex} ${domain}`
    let until = this.#writeUntil.get(registers)
    if (until === undefined) this.#writeUntil.set(registers, until = new Map<string, number>())
    let end = until.get(key)
    if (end === undefined) until.set(key, end = withinUntil(state, deviceSubjectOf(principalHex), 'write', domain))
    return end !== NOT_HELD && end < atMs
  }
  readonly #writeUntil = new WeakMap<AuthorityRegisters, Map<string, number>>()

  /**
   * Who may do what at `cutTimeMs`, by the changes up to `placeMs` (`atTime`), among those who have joined. A key that hasn't has no rights here, whatever
   * is open to everybody: what it may do stands in its entry (`Standing.may`).
   */
  whoMay(cutTimeMs: number, placeMs?: number): WhoMay {
    const { registers: regs, state, timeMs } = this.atTime(cutTimeMs, placeMs)
    const joined = (who: string): boolean => regs.devices.has(who as PrincipalId) && !regs.revoked.has(who as PrincipalId), rights = rightsIn(regs, state, timeMs, joined)
    return {
      ...rights,
      narrowed: narrowedIn(regs).length > 0,
      holders: (word, at) => [...authorityPrincipals(regs)].filter(who => rights.can(who, word, at) === true).sort(),
      // Asked of the registers each time: who is in a circle can change while they stay the same object
      inCircle: (who, circle) => regs.circles.get(circle)?.has(who as PrincipalId) === true && rights.can(who, 'read', PAGE) === true,
    }
  }

  /**
   * What anybody may whom a power can name, by the authority as it was `at` and what hasn't run out at `nowMs`: a key (`pid:<id>`, which has to be in), an account, a group. It is how
   * `app.why` judges, and how screens ask. Programs ask `whoMay`, which knows keys alone.
   */
  named({ registers: regs, state }: AuthorityAt, nowMs: number): Pick<WhoMay, 'can' | 'words' | 'only'> {
    return rightsIn(regs, state, nowMs, who => isReceiver(who) && (!who.startsWith('pid:') || isJoined(regs, who.slice('pid:'.length))), who => who)
  }

  /** Who is in: who holds any word on the page besides `device` (`isInWith`) at `cutTimeMs`, sorted. */
  members(cutTimeMs: number, placeMs?: number): readonly PrincipalId[] {
    const { words } = this.whoMay(cutTimeMs, placeMs)
    return [...authorityPrincipals(this.atTime(cutTimeMs, placeMs).registers)].filter(who => isInWith(words(who, PAGE))).sort()
  }

  /** Whether `signerHex` holds `decide` on the page at `cutTimeMs` (a member, or a guest by the credential its entry carries). */
  canDecideDerivation(
    signerHex: string,
    cutTimeMs: number,
    opts?: { readonly entry?: GuestEntry; readonly timeMs?: number },
  ): boolean {
    const at = this.atTime(cutTimeMs)
    return canDecideDerivation(authorityGenesisOf(this.#genesis), at.registers, signerHex, opts)
  }

  /** The account member device `deviceHex` signed in as at `cutTimeMs`, if any. */
  account(deviceHex: string, cutTimeMs: number, placeMs?: number): string | undefined {
    return this.atTime(cutTimeMs, placeMs).registers.accountOf(deviceHex)
  }

  /** Whether the entry `id` of `domain` was withdrawn (`withdraw`) as of `cutTimeMs` (now, where absent). */
  withdrawn(domain: string, id: string, cutTimeMs?: number): boolean {
    const { withdrawn } = cutTimeMs === undefined ? this.latest().registers : this.atTime(cutTimeMs).registers
    return withdrawn.size > 0 && withdrawn.has(domainFactKey(domain, id))
  }

  /** When something of `domain` was withdrawn last. */
  lastWithdrawalMs(domain: string): number {
    const { withdrawn } = this.latest().registers
    return Math.max(...[...factsNamedIn(withdrawn, domain)].map(id => withdrawn.get(domainFactKey(domain, id))!), Number.NEGATIVE_INFINITY)
  }

  /** The height that settled the entry `id` of `domain` whose content is hidden (`hide`) now; undefined: it is not. */
  hidden(domain: string, id: string): number | undefined {
    const { hidden } = this.latest().registers
    return hidden.size === 0 ? undefined : hidden.get(domainFactKey(domain, id))
  }

  /** The domain that `name` is in, or was at the place `placeMs` in the rules (docs/ONE_TREE.md). */
  domainOf(name: string, placeMs?: number): string { return this.#latestRegisters().domainOf(name, placeMs) }

  /**
   * The bindings as of `cutTimeMs`. In a domain that settles each topic by itself, a program that takes the place of another does so with the first
   * period whose voters are fixed after that (`VOTING_PERIODS`), and `sinceMs` says when. By then every voter knows of it, so it changes nothing
   * that is in already. `nowMs`: what holds then, of all that is said by `cutTimeMs`.
   */
  bindings(cutTimeMs: number, nowMs = cutTimeMs): ReadonlyMap<string, BindRegister> {
    const { bindings, domainFinality } = this.atTime(cutTimeMs).registers
    const singly = (domain: string) => { const first = domainFinality.get(domain)?.[0]; return first !== undefined && settlesTopics(first.verifier) }
    let waits = this.#waits.get(bindings)
    if (waits?.under !== domainFinality) this.#waits.set(bindings, waits = { under: domainFinality, any: [...bindings.values()].some(b => b.revision > 0 && singly(b.domain)) })
    if (!waits.any) return bindings
    const held = [...bindings.values()].map(b => b.revision > 0 && singly(b.domain) ? this.#heldBy(b, nowMs) : b), key = held.map(b => `${b.domain}/${b.topics[0]!}/${b.revision}`).join('\n')
    const of = this.#holding.get(bindings) ?? new Map<string, ReadonlyMap<string, BindRegister>>()
    this.#holding.set(bindings, of)
    let out = of.get(key)
    if (out === undefined) of.set(key, out = new Map(held.map(b => [b.topics[0]!, b])))
    return out
  }
  /** Whether any of the bindings changed in a domain that settles each topic by itself. */
  readonly #waits = new WeakMap<object, { readonly under: unknown; readonly any: boolean }>()
  readonly #holding = new WeakMap<object, Map<string, ReadonlyMap<string, BindRegister>>>()
  readonly #held = new Map<string, BindRegister>()
  /** Of `last` and all it replaced, the one that holds at `ms`. The first one holds from its own date on. */
  #heldBy(last: BindRegister, ms: number): BindRegister {
    const { earlier = [], ...bound } = last, all = [...earlier, bound].map((b, i) => i === 0 ? b : { ...b, sinceMs: holdsFromMs(VOTING_PERIODS, b.sinceMs) })
    const at = Math.max(0, all.findLastIndex(b => b.sinceMs <= ms)), is = all[at]!, key = `${is.domain}/${is.topics.join()}/${is.revision}/${is.programHash}/${is.sinceMs}`
    let out = this.#held.get(key)
    // One object for each, as whoever compares two times goes by that
    if (out === undefined) this.#held.set(key, out = at === 0 ? is : { ...is, earlier: all.slice(0, at) })
    return out
  }

  /**
   * A binding of `domain` that named program `programHash` at any time this view folded, newest
   * first: a template's instance (`proc-tree/<pid>`) keeps the program it
   * was created with after its template is bound again, so a state restored from a checkpoint or a
   * kept fold names programs the bindings at its cut no longer do.
   */
  bindingOfProgram(domain: string, programHash: string): BindRegister | undefined {
    const find = (registers: AuthorityRegisters) => {
      for (const bound of registers.bindings.values()) for (const b of [bound, ...bound.earlier ?? []]) if (b.domain === domain && b.programHash === programHash) return b
      return undefined
    }
    const latest = find(this.#latestRegisters())
    if (latest !== undefined) return latest
    const snapshots: AuthorityRegisters[] = []
    for (const [, registers] of this.snapshots()) snapshots.push(registers)
    for (let i = snapshots.length - 1; i >= 0; i--) {
      const b = find(snapshots[i]!)
      if (b !== undefined) return b
    }
    const before = find(this.#startRegisters()) ?? find(this.#initial)
    if (before !== undefined) return before
    // Before an installed base's cut: the bindings it carries, each checked against its program hash
    for (const b of this.#base?.programBindings ?? []) {
      if (b.domain === domain && b.programHash === programHash && bindingProgramHash(b) === programHash) return b
    }
    return undefined
  }

  /** Every binding of `domain` this view knows, one per program: those replaced since and those its base carries too. */
  replacedBindings(domain: string): readonly BindRegister[] {
    const out = new Map<string, BindRegister>()
    const take = (b: BindRegister) => { if (b.domain === domain) out.set(b.programHash, b) }
    for (const b of this.#base?.programBindings ?? []) if (bindingProgramHash(b) === b.programHash) take(b)
    for (const [, registers] of this.snapshots()) for (const b of registers.bindings.values()) take(b)
    return [...out.values()]
  }

  /** `boundSince`, for the bindings it was made from. */
  #since: { readonly bindings: unknown; readonly of: Map<string, ReadonlyMap<string, number>> } = { bindings: undefined, of: new Map() }

  /**
   * When each topic of `domain` is first bound on-log (`BindRegister.boundMs`), a checkpoint's
   * topics included. A command dated before it finds the topic unbound (`DomainFoldEngine.setBoundSince`).
   */
  boundSince(domain: string): ReadonlyMap<string, number> {
    const { bindings } = this.#latestRegisters()
    if (this.#since.bindings !== bindings) this.#since = { bindings, of: new Map() }
    let out = this.#since.of.get(domain)
    if (out === undefined) this.#since.of.set(domain, out = new Map([...bindings.values()].flatMap(b => b.domain === domain ? b.topics.map((t, i) => [t, b.boundMs[i]!] as const) : [])))
    return out
  }
}

/** `value` with every map, set and byte array in one order and form, for a digest (`authorityRegistersDigest`). */
function canonicalForm(value: unknown): unknown {
  if (value instanceof Map) {
    const entries: [string, unknown][] = []
    for (const [k, v] of value as Map<unknown, unknown>) entries.push([JSON.stringify(canonicalForm(k)), canonicalForm(v)])
    entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    return { map: entries }
  }
  if (value instanceof Set) {
    const items: string[] = []
    for (const v of value as Set<unknown>) items.push(JSON.stringify(canonicalForm(v)))
    return { set: items.sort() }
  }
  if (value instanceof Uint8Array) return { bytes: bytesToHex(value) }
  if (Array.isArray(value)) return (value as unknown[]).map(canonicalForm)
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const key of Object.keys(value).sort()) {
      const v = (value as Record<string, unknown>)[key]
      if (v !== undefined) setOwn(out, key, canonicalForm(v))
    }
    return out
  }
  return value
}

/**
 * A digest of `registers` that does not depend on the order their maps and sets were filled in:
 * two folds that reach the same registers (a checkpoint's snapshot, a replay of the history it
 * stands for) give the same digest.
 */
export function authorityRegistersDigest(registers: AuthorityRegisters): string {
  return digestOf(registers.toRecord())
}

const digestOf = (record: object): string => bytesToHex(sha256Sync(new TextEncoder().encode(JSON.stringify(canonicalForm(record)))))

/** The same whatever entries said it, and when the last one came. */
export const whatItSays = (registers: AuthorityRegisters): string => digestOf({ ...registers.toRecord(), timeMs: 0, history: '' })
