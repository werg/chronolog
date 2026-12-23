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
import { can as canOn, capsOf, PAGE, targetKind, type AuthorityState } from '@chronolog/authority'
import {
  AuthorityRegisters,
  applyAuthorityFact,
  bindingProgramHash,
  authorityPrincipals,
  authorityStateOf,
  canDecideDerivation,
  deviceSubjectOf,
  domainFinalityAt,
  domainLaneAt,
  domainPrivacyAt,
  evaluationOf,
  expiriesBefore,
  guestStanding,
  isJoined,
  opensGuestWrites,
  partToAssertion,
  signsAs,
  type AuthorityFoldSession,
  type BindRegister,
} from './datalog-authority.js'
import { checkInlineProgram, PROGRAM_INLINE_MAX_BYTES, ProgramBodies } from './program-bodies.js'
import { RULE_SOURCE_MAX_BYTES } from './domain-records.js'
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
 */
function wordsOf(caps: readonly string[], account: string | undefined): string[] {
  const words = logCapabilitiesOf(caps.flatMap(c => (PROGRAM_ACTIONS[c] !== undefined ? [PROGRAM_ACTIONS[c]] : [])))
  if (words.length > 0 && /^agent:./u.test(account ?? '')) words.push('agent')
  return words
}

const EMPTY_TIMES: ReadonlyMap<string, number> = new Map()

export interface AuthorityCheckpointBase {
  readonly throughMs: number
  readonly entryCount: number
  readonly registers: AuthorityRegisters
  readonly inlineBodies?: Readonly<Record<string, Uint8Array>>
  /** Bindings before the cut whose programs topics still run (`LogCheckpointHeader.authority.programBindings`). */
  readonly programBindings?: readonly BindRegister[]
}

export class LogAuthorityView {
  readonly #genesis: DomainLogGenesis
  readonly #initial: AuthorityRegisters
  #base: AuthorityCheckpointBase | null = null
  /** The facts at or before the base's cut and their fold, once read (`takeHistory`): without them nothing before the cut can be judged. */
  #history: { readonly facts: ReadonlyMap<string, SignedFact>; readonly snapshots: ReadonlyMap<number, AuthorityRegisters> } | null = null
  /** Every authority fact this replica holds, by fact id. */
  readonly #facts = new Map<string, SignedFact>()
  /** Facts refused as late (`decideDomain`): never folded. */
  #excluded: ReadonlySet<string> = new Set()
  #timeline: ReturnType<typeof foldLogAuthority> | undefined
  #fold: AuthorityFoldSession | undefined
  readonly #times = new Map<number, AuthorityAt>()
  #version = 0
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
  /** Changes whenever the fold changes. */
  get version(): number { return this.#version }
  has(factId: string): boolean { return this.#facts.has(factId) }
  latest(): AuthorityAt { return this.atTime(this.latestTimeMs) }
  /** The authority facts held (refused ones included). */
  facts(): ReadonlyMap<string, SignedFact> { return this.#facts }
  /** Those the fold takes: without the ones refused as late, and the ones the base stands for. */
  counted(): ReadonlyMap<string, SignedFact> {
    return new Map([...this.#facts].filter(([id, f]) => !this.#excluded.has(id) && (this.#base === null || (f.authorTime ?? 0) > this.#base.throughMs)))
  }

  /** Start this authority view from a verified checkpoint base; facts after `base.throughMs` fold on top. */
  installBase(base: AuthorityCheckpointBase): void {
    this.#base = base
    this.#history = null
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
    for (const [id, fact] of this.#facts) {
      if ((fact.authorTime ?? 0) <= base.throughMs) this.#facts.delete(id)
    }
    this.#refold()
  }

  /** The facts behind the base's cut, or null: this view starts from the genesis, or has not read them. */
  get history(): ReadonlyMap<string, SignedFact> | null { return this.#history?.facts ?? null }

  /**
   * Keep the history the base stands for: `facts` at or before its cut and their fold, which the
   * caller found to end in the base's registers. The base alone says how the authority stands at its
   * cut; with these the view answers for any time before it as one that starts from the genesis does.
   */
  takeHistory(facts: readonly SignedFact[], snapshots: ReadonlyMap<number, AuthorityRegisters>): void {
    this.#history = { facts: new Map(facts.map(f => [computeFactId(f), f])), snapshots }
    for (const fact of facts) this.#keepInlineBodies(fact)
    this.#times.clear()
    this.#version++
  }

  /** The state before the first of `#snapshots`. */
  #firstRegisters(): AuthorityRegisters {
    return this.#history !== null ? this.#initial : this.#startRegisters()
  }

  /** The registers after the facts of each time, ascending: from the genesis, or from the base's cut while its history is not read. */
  *#snapshots(): Generator<readonly [number, AuthorityRegisters]> {
    if (this.#history !== null) yield* this.#history.snapshots
    for (const s of this.#timeline?.snapshots ?? []) if (this.#history === null || s[0] > this.#base!.throughMs) yield s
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
    if (fresh.length > 0 && !this.#extend(fresh)) this.#refold()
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
    for (const { fact, t } of rows) {
      latestTimeMs = Math.max(latestTimeMs, t)
      const result = applyAuthorityFact(rules, registers, evaluation, fact, t, true, fold)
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
    this.#excluded = new Set(refused)
    this.#refold()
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

  #startRegisters(): AuthorityRegisters {
    return this.#base?.registers ?? this.#initial
  }

  /** The registers after every fact this replica folded: each register's whole segment history. */
  #latestRegisters(): AuthorityRegisters {
    return this.#timeline?.registers ?? this.#startRegisters()
  }

  /** The privacy in force for `domain` at author time `position` (`domain_privacy`; the genesis seeds it). */
  privacyAt(domain: string, position: number): DomainPrivacy | undefined {
    return domainPrivacyAt(this.#latestRegisters(), domain, position)
  }

  /** The finality binding in force for `domain` at author time `position` (`domain_finality`). */
  finalityAt(domain: string, position: number): VerifierBinding | undefined {
    return domainFinalityAt(this.#latestRegisters(), domain, position)
  }

  /** The ordering lane in force for `domain` at author time `position` (`domain_lane`). */
  laneAt(domain: string, position: number): OrderingLane | undefined {
    return domainLaneAt(this.#latestRegisters(), domain, position)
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
    this.#times.clear()
    this.#version++
  }

  /**
   * The signers of a settlement policy per author time: its keys and every principal holding one of
   * its roles in the state before that time, each with its weight (a named key's, else 1). Segments
   * start where the set changes.
   */
  signerSegments(policy: Pick<ResolvedSettlement, 'roles' | 'keys' | 'weights'>): SignerSegment[] {
    const { roles, keys } = policy
    if (roles.length === 0) return staticSignerSegments(policy)
    const genesis = authorityGenesisOf(this.#genesis)
    // A role names the anchor holders whose capabilities on the page include all of it (`signsAs`)
    const setOf = (regs: AuthorityRegisters, at: number): SignerSegment => {
      const out = new Set(keys)
      for (const p of authorityPrincipals(regs)) if (signsAs(genesis, regs, p, roles, at)) out.add(p)
      return withWeights(Number.NEGATIVE_INFINITY, [...out].sort(), policy.weights)
    }
    const segments: SignerSegment[] = [setOf(this.#firstRegisters(), this.#history === null ? this.#base?.throughMs ?? 0 : 0)]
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
    let registers = this.#firstRegisters()
    for (const [ms, snapshot] of this.#snapshots()) {
      if (ms > timeMs) break
      registers = snapshot
    }
    return registers
  }

  /** Whether the log took guest writes at any time (a grant opening a topic to non-members, `opensGuestWrites`). */
  everTookGuests(): boolean {
    if (opensGuestWrites(this.#firstRegisters())) return true
    for (const [, snapshot] of this.#snapshots()) if (opensGuestWrites(snapshot)) return true
    return false
  }

  atTime(timeMs: number): AuthorityAt {
    if (timeMs === Number.MAX_SAFE_INTEGER) timeMs = this.latestTimeMs
    const cached = this.#times.get(timeMs)
    if (cached) return cached
    let registers = this.#firstRegisters()
    for (const [ms, snapshot] of this.#snapshots()) {
      if (ms > timeMs) break
      registers = snapshot
    }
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

  /** By evaluation, then by how many rights have ended by the table's time (`expiriesBefore`). */
  readonly #grants = new WeakMap<ReferenceResult, Map<number, Readonly<Record<string, readonly string[]>>>>()

  /**
   * Each member's program words at `cutTimeMs` (`LOG_CAPABILITIES`): its capabilities on the page
   * as actions, the words they grant (`logCapabilitiesOf`), and `agent` for an agent account's devices.
   */
  grants(cutTimeMs: number): Readonly<Record<string, readonly string[]>> {
    const at = this.atTime(cutTimeMs)
    const ended = expiriesBefore(at.registers, at.timeMs)
    let tables = this.#grants.get(at.evaluation)
    if (tables === undefined) this.#grants.set(at.evaluation, tables = new Map<number, Readonly<Record<string, readonly string[]>>>())
    const known = tables.get(ended)
    if (known !== undefined) return known
    const table: Record<string, string[]> = {}
    const principals = authorityPrincipals(at.registers)
    for (const p of [...principals].sort()) {
      const subject = deviceSubjectOf(p)
      const caps = wordsOf(capsOf(at.state, subject, PAGE, at.timeMs), at.state.accountOf(subject))
      if (caps.length > 0) table[p] = caps
    }
    Object.freeze(table)
    tables.set(ended, table)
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
    return joins === undefined ? guest : { account: standing.account, joins: { words: wordsOf(joins.caps, standing.account ?? undefined) } }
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
    return this.atTime(cutTimeMs).registers.accounts.get(deviceHex)
  }

  /** Whether fact `factId` was withdrawn (`withdraw`) as of `cutTimeMs`. */
  withdrawn(factId: string, cutTimeMs: number): boolean {
    const regs = this.atTime(cutTimeMs).registers
    return regs.withdrawn.size > 0 && regs.withdrawn.has(factId)
  }

  isSealed(action: string, resource: string, cutTimeMs: number): boolean {
    return this.atTime(cutTimeMs).registers.isSealed(action, resource)
  }

  reservedTopic(name: string, cutTimeMs: number): boolean {
    return this.bindings(cutTimeMs).has(name) || this.#genesis.domains.some(d => d.topics.includes(name))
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

  #boundSince: { readonly version: number; readonly byDomain: ReadonlyMap<string, ReadonlyMap<string, number>> } | null = null

  /**
   * When each topic of `domain` is first bound on-log (author time), across the whole timeline;
   * topics the genesis binds are absent. A command dated before it finds the topic unbound
   * (`DomainFoldEngine.setBoundSince`). One pass over the timeline per authority change.
   */
  boundSince(domain: string): ReadonlyMap<string, number> {
    if (this.#boundSince?.version !== this.#version) {
      const initial = new Set([...this.#initial.bindings.values()].map(b => `${b.domain}\0${b.topic}`))
      const byDomain = new Map<string, Map<string, number>>()
      for (const [ms, snapshot] of this.#snapshots()) {
        for (const b of snapshot.bindings.values()) {
          if (initial.has(`${b.domain}\0${b.topic}`)) continue
          let times = byDomain.get(b.domain)
          if (times === undefined) byDomain.set(b.domain, times = new Map<string, number>())
          if (!times.has(b.topic)) times.set(b.topic, ms)
        }
      }
      this.#boundSince = { version: this.#version, byDomain }
    }
    return this.#boundSince.byDomain.get(domain) ?? EMPTY_TIMES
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
