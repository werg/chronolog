import { perfTime, setOwn } from '@chronolog/canonical'
import { authorityGenesisOf } from './log-session-genesis.js'
import { compareAuthored, foldLogAuthority } from './log-entries.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { staticSignerSegments, withWeights, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'
/** Replay verified authority facts in authored order (authorTime, factId); index registers by author time. */
import type { ReferenceResult } from '@chronolog/datalog'
import { computeFactId, type GuestStanding, type SignedFact } from '@chronolog/kernel'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { logCapabilitiesOf } from '@chronolog/protocol'
import type { Circles } from './circles.js'
import { can as canOn, capsOf, holdsWithin, PAGE, targetKind, type AuthorityState } from '@chronolog/authority'
import { domainFactKey,
  AuthorityRegisters,
  applyAuthorityFact,
  bindingProgramHash,
  authorityPrincipals,
  authorityStateOf,
  canDecideDerivation,
  deviceSubjectOf,
  domainFinalityAt,
  domainPrivacyAt,
  evaluationOf,
  expiriesBefore,
  guestStanding,
  isJoined,
  partToAssertion,
  signsAs,
  type AuthorityFoldSession,
  type BindRegister,
} from './datalog-authority.js'
import { checkInlineProgram, PROGRAM_INLINE_MAX_BYTES, ProgramBodies } from './program-bodies.js'
import { laneOfPolicy, RULE_SOURCE_MAX_BYTES } from './domain-records.js'
import { utf8 } from '@chronolog/canonical'
import type { DomainPrivacy, OrderingLane, VerifierBinding } from './log-session-types.js'

export interface AuthorityAt {
  readonly timeMs: number
  readonly registers: AuthorityRegisters
  readonly evaluation: ReferenceResult
  /** What the evaluator reads at this time (`@chronolog/authority` `can`, `capsOf`, `holders`). */
  readonly state: AuthorityState
}

/**
 * The target a resource names: the page for the log's own id, a target as written (`domain:`,
 * `keys:`, `branch:`, `topic:`, `page`), else the topic of that name.
 */
export function resourceTarget(logId: string, resource: string): string {
  if (resource === logId || resource === PAGE) return PAGE
  return /^(?:domain|keys|branch|topic):/u.test(resource) && targetKind(resource) !== null ? resource : `topic:${resource}`
}

/**
 * The words programs still ask in until reducers ask the evaluator itself (docs/AUTHORITY_MODEL.md
 * §5): each capability on the page as the action name `logCapabilitiesOf` maps to program words.
 */
const PROGRAM_ACTIONS: Readonly<Record<string, string>> = { read: 'read', write: 'write', admit: 'admit', courier: 'deliver_keys', bind: 'bind', govern: 'admin' }

/**
 * A member's program words (`LOG_CAPABILITIES`): its capabilities on the page as actions, the words
 * they grant (`logCapabilitiesOf`), and `agent` for a device signed in as an agent account (`agent:…`,
 * issued by a trusted issuer): programs keep people's decisions from agents (`ctx.can('agent')`).
 * The capabilities the log declares follow under their own names.
 */
function wordsOf(caps: readonly string[], account: string | undefined, declared: AuthorityRegisters['capabilities']): string[] {
  const words = logCapabilitiesOf(caps.flatMap(c => (PROGRAM_ACTIONS[c] !== undefined ? [PROGRAM_ACTIONS[c]] : [])))
  if (words.length > 0 && /^agent:./u.test(account ?? '')) words.push('agent')
  return [...words, ...caps.filter(c => declared.has(c))]
}

export interface AuthorityCheckpointBase {
  readonly throughMs: number
  readonly entryCount: number
  /** `LogCheckpointHeader.authority.history`. */
  readonly history: string
  readonly registers: AuthorityRegisters
  readonly inlineBodies?: Readonly<Record<string, Uint8Array>>
  /** Bindings before the cut whose programs topics still run (`LogCheckpointHeader.authority.programBindings`). */
  readonly programBindings?: readonly BindRegister[]
}

const NO_HISTORY = '0'.repeat(64)

/**
 * `from` carried on over `facts`, one hash per fact in authored order: however many checkpoints lie
 * between, the same facts give the same digest.
 */
function historyDigest(from: string, facts: readonly (readonly [string, SignedFact])[]): string {
  return facts.map(([id, fact]) => ({ id, t: fact.authorTime ?? 0 })).sort(compareAuthored)
    .reduce((digest, { id }) => bytesToHex(sha256Sync(utf8(`chronolog/authority-history/v1\n${digest}\n${id}`))), from)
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

export class LogAuthorityView {
  readonly #genesis: DomainLogGenesis
  readonly #initial: AuthorityRegisters
  #base: AuthorityCheckpointBase | null = null
  /** Facts at or before the base, by id: they answer nothing until they are found to be all of them (`completeHistory`). */
  readonly #past = new Map<string, SignedFact>()
  /** The registers after each fact of the history through the base, once it is complete. */
  #pastSnapshots: ReadonlyMap<number, AuthorityRegisters> | null = null
  /** Every authority fact this replica holds, by fact id. */
  readonly #facts = new Map<string, SignedFact>()
  /** Facts refused as late (`decideDomain`): never folded. */
  #excluded: ReadonlySet<string> = new Set()
  #timeline: ReturnType<typeof foldLogAuthority> | undefined
  #fold: AuthorityFoldSession | undefined
  readonly #times = new Map<number, AuthorityAt>()
  #version = 0
  /** A fold that this device could not finish may have left a part of itself in `#fold`: the next one starts again. */
  #torn = false
  /** Program bodies authority facts carried inline (registry entries, rule sets, hooks), checked against their refs. */
  readonly programs = new ProgramBodies()

  readonly #onFact: ((id: string) => void) | undefined

  /** `onFact` hears the id of each fact as it is first taken. */
  constructor(genesis: DomainLogGenesis, onFact?: (id: string) => void) {
    this.#genesis = genesis
    this.#onFact = onFact
    this.#initial = AuthorityRegisters.initial(authorityGenesisOf(genesis))
  }
  get size(): number { return (this.#base?.entryCount ?? 0) + this.#facts.size }
  /** Installed authority checkpoint base, if this replica started from one instead of genesis. */
  get base(): AuthorityCheckpointBase | null { return this.#base }
  /**
   * The first time this view answers for: every question about the authority as of an earlier one
   * throws (`AuthorityBeforeBaseError`). `-Infinity` where it holds the whole history.
   */
  get startsAtMs(): number { return this.#base === null || this.#pastSnapshots !== null ? Number.NEGATIVE_INFINITY : this.#base.throughMs }
  /** Changes whenever the fold changes. */
  get version(): number { return this.#version }
  has(factId: string): boolean { return this.#facts.has(factId) }
  latest(): AuthorityAt { return this.atTime(this.latestTimeMs) }
  /** The authority facts held (refused ones included). */
  facts(): ReadonlyMap<string, SignedFact> { return this.#facts }

  /** Start this authority view, which holds no fact up to `base.throughMs`, from a verified checkpoint base; later facts fold on top. */
  installBase(base: AuthorityCheckpointBase): void {
    const before = { base: this.#base, past: [...this.#past], pastSnapshots: this.#pastSnapshots }
    this.#base = base
    this.#past.clear()
    this.#pastSnapshots = null
    if (base.inlineBodies !== undefined) {
      for (const [ref, bytes] of Object.entries(base.inlineBodies)) {
        try {
          checkInlineProgram(ref, bytes, Math.max(PROGRAM_INLINE_MAX_BYTES, RULE_SOURCE_MAX_BYTES))
          this.programs.putInline(ref, bytes, Math.max(PROGRAM_INLINE_MAX_BYTES, RULE_SOURCE_MAX_BYTES))
        } catch {
          // Ignore mismatched inline bodies; the fold refuses any fact referencing them
        }
      }
    }
    this.#orUndo(() => { this.#refold() }, () => {
      this.#base = before.base
      this.#pastSnapshots = before.pastSnapshots
      for (const [id, fact] of before.past) this.#past.set(id, fact)
    })
  }

  /** Fold, or leave everything as the last fold had it: a fold throws when this device could not check a signature in it (`HostFaultError`). */
  #orUndo(fold: () => void, undo: () => void): void {
    try { fold() } catch (error) {
      undo()
      this.#torn = true
      throw error
    }
  }

  /** Keep facts at or before the base (their signatures checked by the caller) towards its history. */
  keepPast(facts: readonly SignedFact[]): void {
    if (this.#pastSnapshots !== null) return
    for (const fact of facts) this.#past.set(computeFactId(fact), fact)
  }

  /** The facts kept towards the base's history. */
  pastFacts(): readonly SignedFact[] { return [...this.#past.values()] }

  /**
   * Whether the facts kept (`keepPast`) are the history the base stands for: the facts it names,
   * and they fold to its very registers. From then on this view answers for every time. Any other
   * facts answer nothing: the base was forged, or one is missing (the admission of a member removed
   * since leaves no trace in the registers, so those alone do not show it).
   */
  completeHistory(facts = this.pastFacts()): boolean {
    const base = this.#base
    if (base === null || this.#pastSnapshots !== null) return true
    if (!this.isHistory(facts)) return false
    const history = foldLogAuthority(this.#genesis, facts, undefined, true)
    if (authorityRegistersDigest(history.registers) !== authorityRegistersDigest(base.registers)) return false
    this.#past.clear()
    for (const fact of facts) { this.#past.set(computeFactId(fact), fact); this.#keepInlineBodies(fact) }
    this.#pastSnapshots = history.snapshots
    this.#times.clear()
    return true
  }

  /** Whether `facts` are the very ones the base names, whatever they fold to. */
  isHistory(facts: readonly SignedFact[]): boolean {
    return this.#base === null || historyDigest(NO_HISTORY, facts.map(f => [computeFactId(f), f])) === this.#base.history
  }

  /**
   * The digest of every fact that counts through `throughMs`: without the ones refused as late, those
   * the base stands for included, all of them (`LogCheckpointHeader.authority.history`).
   */
  historyThrough(throughMs: number): string {
    return historyDigest(this.#base?.history ?? NO_HISTORY, [...this.#facts].filter(([id, f]) => (f.authorTime ?? 0) <= throughMs && !this.#excluded.has(id)))
  }

  /** Take authority facts whose signatures the caller verified (they are not checked again on any refold); returns how many were new. */
  ingest(facts: readonly SignedFact[]): number {
    const fresh: { readonly fact: SignedFact; readonly id: string; readonly t: number }[] = []
    for (const fact of facts) {
      const id = computeFactId(fact)
      if (this.#facts.has(id)) continue
      this.#facts.set(id, fact)
      this.#onFact?.(id)
      this.#keepInlineBodies(fact)
      fresh.push({ fact, id, t: fact.authorTime ?? 0 })
    }
    if (fresh.length > 0) {
      this.#orUndo(() => { if (this.#torn || !this.#extend(fresh)) this.#refold() }, () => {
        // Not folded, so not held: they are new when they come again
        for (const { id } of fresh) this.#facts.delete(id)
      })
    }
    return fresh.length
  }

  /**
   * Fold facts dated after every folded one onto the end of the timeline: the same fold a replay
   * makes, without checking and evaluating every earlier authority fact again. False (nothing
   * changed) when one of them sorts inside the timeline: the caller folds from the start.
   */
  #extend(fresh: readonly { readonly fact: SignedFact; readonly id: string; readonly t: number }[]): boolean {
    const timeline = this.#timeline
    if (timeline === undefined) return false
    const rows = fresh.filter(r => !this.#excluded.has(r.id)).sort(compareAuthored)
    if (rows.length > 0 && rows[0]!.t <= timeline.latestTimeMs) return false
    const rules = authorityGenesisOf(this.#genesis)
    let { registers, evaluation, latestTimeMs } = timeline
    const fold = this.#fold
    const snapshots = new Map(timeline.snapshots)
    for (const { fact, id, t } of rows) {
      latestTimeMs = Math.max(latestTimeMs, t)
      const result = applyAuthorityFact(rules, registers, evaluation, fact, t, true, fold, id)
      if (result.ok) {
        registers = result.registers
        if (fold === undefined) evaluation = result.evaluation
      }
      snapshots.set(t, registers)
    }
    if (fold !== undefined) evaluation = fold.snapshot()
    this.#timeline = { registers, evaluation, latestTimeMs, snapshots, fold: fold! }
    this.#times.clear()
    this.#version++
    return true
  }

  /** Leave out facts refused as late; returns whether the fold changed. */
  exclude(refused: ReadonlySet<string>): boolean {
    if (refused.size === this.#excluded.size && [...refused].every(id => this.#excluded.has(id))) return false
    const before = this.#excluded
    this.#excluded = new Set(refused)
    this.#orUndo(() => { this.#refold() }, () => { this.#excluded = before })
    return true
  }

  /** Keep the inline program bodies a fact carries that match their refs (the fold decides whether the fact counts). */
  #keepInlineBodies(fact: SignedFact): void {
    const keep = (ref: string, bytes: Uint8Array, maxBytes: number): void => {
      try {
        checkInlineProgram(ref, bytes, maxBytes)
        this.programs.putInline(ref, bytes, maxBytes)
      } catch {
        // A body that does not stand for its ref is not kept; the fold refuses its fact
      }
    }
    for (const part of fact.parts) {
      if (part.kind !== 'assertion' || (part.relation !== 'registry_entry' && part.relation !== 'authority_rules')) continue
      const a = partToAssertion(part)
      if (a?.relation === 'registry_entry' && a.body !== undefined) keep(a.ref, a.body, a.registry === 'rules' ? RULE_SOURCE_MAX_BYTES : PROGRAM_INLINE_MAX_BYTES)
      if (a?.relation === 'authority_rules') {
        if (a.source !== undefined) keep(a.rules, utf8(a.source), RULE_SOURCE_MAX_BYTES)
        for (const hook of [a.hooks?.authorize, a.hooks?.post]) if (hook !== undefined) keep(hook.ref, hook.wasm, PROGRAM_INLINE_MAX_BYTES)
      }
    }
  }

  /** The registers the timeline starts from: the genesis's, or those of a base whose history is not held. */
  #startRegisters(): AuthorityRegisters {
    return this.#base !== null && this.#pastSnapshots === null ? this.#base.registers : this.#initial
  }

  /** The registers after each author time this view holds, oldest first: from the genesis, or from the base. */
  *#snapshots(): Iterable<readonly [number, AuthorityRegisters]> {
    if (this.#pastSnapshots !== null) yield* this.#pastSnapshots
    if (this.#timeline !== undefined) yield* this.#timeline.snapshots
  }

  /** The registers after every fact this replica folded: each register's whole segment history. */
  #latestRegisters(): AuthorityRegisters {
    return this.#timeline?.registers ?? this.#base?.registers ?? this.#initial
  }

  /** The privacy in force for `domain` at author time `position` (`domain_privacy`; the genesis seeds it). */
  privacyAt(domain: string, position: number): DomainPrivacy | undefined {
    return domainPrivacyAt(this.#latestRegisters(), domain, position)
  }

  /** The finality binding in force for `domain` at author time `position` (`domain_finality`). */
  finalityAt(domain: string, position: number): VerifierBinding | undefined {
    return domainFinalityAt(this.#latestRegisters(), domain, position)
  }

  /** The ordering lane in force for `domain` at author time `position`: its finality says which. */
  laneAt(domain: string, position: number): OrderingLane | undefined {
    const finality = this.finalityAt(domain, position)
    return finality === undefined ? undefined : laneOfPolicy(finality.policy)
  }

  #refold(): void {
    const folded = perfTime('fold.authority', () => foldLogAuthority(
      this.#genesis,
      [...this.#facts].filter(([id]) => !this.#excluded.has(id)).map(([, f]) => f),
      undefined,
      true,
      this.#base ?? undefined,
    ))
    this.#timeline = folded
    this.#fold = folded.fold
    this.#torn = false
    this.#times.clear()
    this.#version++
  }

  /**
   * The signers of a settlement policy per author time: its keys and every principal holding one of
   * its roles in the state before that time, each with its weight (a named key's, else 1). Segments
   * start where the set changes. `from`: the earliest author time the caller decides; the first
   * segment holds for every earlier one, which says nothing about a time before this view starts.
   */
  signerSegments(policy: Pick<ResolvedSettlement, 'roles' | 'keys' | 'weights' | 'roleWeight'>, from: number): SignerSegment[] {
    const { roles, keys } = policy
    if (roles.length === 0) return staticSignerSegments(policy)
    // Who signs for a time is decided by the state before it
    if (this.startsAtMs !== Number.NEGATIVE_INFINITY && from <= this.startsAtMs) throw new AuthorityBeforeBaseError(from, this.startsAtMs)
    const genesis = authorityGenesisOf(this.#genesis)
    // A role names the anchor holders whose capabilities on the page include all of it (`signsAs`)
    const setOf = (regs: AuthorityRegisters, at: number): SignerSegment => {
      const out = new Set(keys)
      for (const p of authorityPrincipals(regs)) if (signsAs(genesis, regs, p, roles, at)) out.add(p)
      return withWeights(Number.NEGATIVE_INFINITY, [...out].sort(), policy)
    }
    const segments: SignerSegment[] = [setOf(this.#startRegisters(), Number.isFinite(this.startsAtMs) ? this.startsAtMs : 0)]
    for (const [ms, regs] of this.#snapshots()) {
      const { signers, weights } = setOf(regs, ms)
      const last = segments.at(-1)!
      if (signers.length === last.signers.length && signers.every((s, i) => s === last.signers[i])) continue
      // The state after the facts at `ms` holds for author times after it
      const next = { from: ms + 1, signers, ...(weights !== undefined ? { weights } : {}) }
      if (last.from === ms + 1) segments[segments.length - 1] = next
      else segments.push(next)
    }
    return segments
  }

  get latestTimeMs(): number { return this.#timeline?.latestTimeMs ?? this.#base?.throughMs ?? 0 }

  /** The registers through `timeMs` (`atTime` without evaluating them). */
  registersAt(timeMs: number): AuthorityRegisters {
    if (timeMs < this.startsAtMs) throw new AuthorityBeforeBaseError(timeMs, this.startsAtMs)
    let registers = this.#startRegisters()
    for (const [ms, snapshot] of this.#snapshots()) {
      if (ms > timeMs) break
      registers = snapshot
    }
    return registers
  }

  /** Whether the log took guest writes at any time (a grant opening a topic to non-members, `opensGuestWrites`). */
  everTookGuests(): boolean {
    return this.#latestRegisters().tookGuests
  }

  atTime(timeMs: number): AuthorityAt {
    if (timeMs === Number.MAX_SAFE_INTEGER) timeMs = this.latestTimeMs
    const cached = this.#times.get(timeMs)
    if (cached) return cached
    const registers = this.registersAt(timeMs)
    const genesis = authorityGenesisOf(this.#genesis)
    const evaluation = perfTime('fold.authority.at', () => evaluationOf(genesis, registers))
    const at = { timeMs, registers, evaluation, state: authorityStateOf(genesis, registers, evaluation) }
    if (this.#times.size > 64) this.#times.clear()
    this.#times.set(timeMs, at)
    return at
  }

  /**
   * Whether `principalHex` holds capability `cap` on `resource` (a topic, a target, or the log
   * itself: `resourceTarget`) at `cutTimeMs`, judged at that authority time.
   */
  can(principalHex: string, cap: string, resource: string, cutTimeMs: number): boolean {
    const at = this.atTime(cutTimeMs)
    return canOn(at.state, deviceSubjectOf(principalHex), cap, resourceTarget(this.#genesis.logId, resource), at.timeMs)
  }

  /** Whether `principalHex` writes anything now, in `domain` or on the whole page (`holdsWithin`). */
  writes(principalHex: string, domain?: string): boolean {
    const at = this.latest()
    return holdsWithin(at.state, deviceSubjectOf(principalHex), 'write', at.timeMs, domain)
  }

  readonly #declared = new WeakMap<AuthorityRegisters, readonly string[]>()

  /** The program capabilities the log declares at `cutTimeMs`, sorted: what programs may ask for besides the standard words. */
  declaredCapabilities(cutTimeMs: number): readonly string[] {
    const { registers } = this.atTime(cutTimeMs)
    let out = this.#declared.get(registers)
    if (out === undefined) this.#declared.set(registers, out = Object.freeze([...registers.capabilities.keys()].sort()))
    return out
  }

  /**
   * By evaluation, then by how many rights have ended by the table's time (`expiriesBefore`), and the declared names and the circles it was
   * made with: these may change and leave the evaluation as it was.
   */
  readonly #grants = new WeakMap<ReferenceResult, Map<string, { readonly circles: Circles; readonly table: Readonly<Record<string, readonly string[]>> }>>()

  /**
   * Each member's program words at `cutTimeMs` (`LOG_CAPABILITIES`): its capabilities on the page
   * as actions, the words they grant (`logCapabilitiesOf`), `agent` for an agent account's devices, and
   * each circle it is in by its id.
   */
  grants(cutTimeMs: number): Readonly<Record<string, readonly string[]>> {
    const at = this.atTime(cutTimeMs)
    const key = `${expiriesBefore(at.registers, at.timeMs)} ${this.declaredCapabilities(cutTimeMs).join()}`, { circles } = at.registers
    let tables = this.#grants.get(at.evaluation)
    if (tables === undefined) this.#grants.set(at.evaluation, tables = new Map<string, { readonly circles: Circles; readonly table: Readonly<Record<string, readonly string[]>> }>())
    const known = tables.get(key)
    if (known?.circles === circles) return known.table
    const circlesOf = new Map<string, string[]>()
    for (const [id, circle] of circles) for (const member of circle.keys()) circlesOf.set(member, [...(circlesOf.get(member) ?? []), id])
    const table: Record<string, string[]> = {}
    const principals = authorityPrincipals(at.registers)
    for (const p of [...principals].sort()) {
      const subject = deviceSubjectOf(p)
      const caps = wordsOf(capsOf(at.state, subject, PAGE, at.timeMs), at.state.accountOf(subject), at.registers.capabilities)
      if (caps.includes('read')) caps.push(...(circlesOf.get(subject.slice(4)) ?? []))
      if (caps.length > 0) table[p] = caps
    }
    Object.freeze(table)
    tables.set(key, { circles, table })
    return table
  }

  /**
   * The standing of a key that has not joined writing `topic` at `cutTimeMs` (`guestStanding`), from
   * the fact itself: a guest's, or, on a page open to it, a joining member's with its role's words.
   */
  guest(fact: SignedFact, topic: string, cutTimeMs: number, timeMs: number): GuestStanding | undefined {
    const at = this.atTime(cutTimeMs)
    // A joined device writes as itself: the common case answers from one lookup
    if (isJoined(at.registers, bytesToHex(fact.author))) return undefined
    const standing = guestStanding(authorityGenesisOf(this.#genesis), at.registers, fact, topic, timeMs)
    if (standing === undefined) return undefined
    const { joins, ...guest } = standing
    return joins === undefined ? guest : { account: standing.account, joins: { words: wordsOf(joins.caps, standing.account ?? undefined, at.registers.capabilities) } }
  }

  /** Whether `signerHex` holds `decide` on the page at `cutTimeMs` (a member, or a guest by the credential its fact carries). */
  canDecideDerivation(
    signerHex: string,
    cutTimeMs: number,
    opts?: { readonly fact?: Pick<SignedFact, 'author' | 'parts' | 'target'>; readonly timeMs?: number },
  ): boolean {
    const at = this.atTime(cutTimeMs)
    return canDecideDerivation(authorityGenesisOf(this.#genesis), at.registers, signerHex, opts)
  }

  /** The account member device `deviceHex` signed in as at `cutTimeMs`, if any. */
  account(deviceHex: string, cutTimeMs: number): string | undefined {
    return this.atTime(cutTimeMs).registers.accountOf(deviceHex)
  }

  /** Whether the fact or entry `id` of `domain` was withdrawn (`withdraw`) as of `cutTimeMs` (now, where absent). */
  withdrawn(domain: string, id: string, cutTimeMs?: number): boolean {
    const { withdrawn } = cutTimeMs === undefined ? this.latest().registers : this.atTime(cutTimeMs).registers
    return withdrawn.size > 0 && withdrawn.has(domainFactKey(domain, id))
  }

  /** The height that settled the fact or entry `id` of `domain` whose content is hidden (`hide`) now; undefined: it is not. */
  hidden(domain: string, id: string): number | undefined {
    const { hidden } = this.latest().registers
    return hidden.size === 0 ? undefined : hidden.get(domainFactKey(domain, id))
  }

  isSealed(action: string, resource: string, cutTimeMs: number): boolean {
    return this.atTime(cutTimeMs).registers.isSealed(action, resource)
  }

  reservedTopic(name: string, cutTimeMs: number): boolean {
    return this.atTime(cutTimeMs).registers.bindingOf(name) !== undefined || this.#genesis.domains.some(d => d.topics.includes(name))
  }

  bindings(cutTimeMs: number): ReadonlyMap<string, BindRegister> {
    return this.atTime(cutTimeMs).registers.bindings
  }

  /**
   * A binding of `domain` that named program `programHash` at any time this view folded, newest
   * first: a template's instance (`proc-tree/<pid>`) keeps the program it
   * was created with after its template is bound again, so a state restored from a checkpoint or a
   * kept fold names programs the bindings at its cut no longer do.
   */
  bindingOfProgram(domain: string, programHash: string): BindRegister | undefined {
    const find = (registers: AuthorityRegisters) => {
      for (const b of registers.bindings.values()) if (b.domain === domain && b.programHash === programHash) return b
      return undefined
    }
    const latest = find(this.#latestRegisters())
    if (latest !== undefined) return latest
    const snapshots: AuthorityRegisters[] = []
    for (const [, registers] of this.#snapshots()) snapshots.push(registers)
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
    for (const [, registers] of this.#snapshots()) for (const b of registers.bindings.values()) take(b)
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
  return bytesToHex(sha256Sync(new TextEncoder().encode(JSON.stringify(canonicalForm(registers.toRecord())))))
}
