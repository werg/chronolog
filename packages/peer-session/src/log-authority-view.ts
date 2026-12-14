import { authorityGenesisOf } from './log-session-genesis.js'
import { compareAuthored, evaluateLogAuthority } from './log-entries.js'
import type { DomainLogGenesis } from './log-session-types.js'
import type { SettlementSignerRole, SignerSegment } from './log-anchors.js'
/** Replay verified authority facts in authored order (authorTime, factId); index registers by author time. */
import { vString, type ReferenceResult } from '@chronolog/datalog'
import { computeFactId, type SignedFact } from '@chronolog/kernel'
import { LOG_AUTHORITY_ACTIONS, logCapabilitiesOf } from '@chronolog/protocol'
import { AuthorityRegisters, applyAuthorityFact, authorityPrincipals, effectiveRole, canDecideDerivation, derivationDecidersOf, evaluateAuthority, guestStanding, type BindRegister, type DerivationDecidersRegister } from './datalog-authority.js'

export interface AuthorityAt {
  readonly timeMs: number
  readonly registers: AuthorityRegisters
  readonly evaluation: ReferenceResult
}

const AGENT_ACCOUNT = /^agent:./u

/**
 * Whether `evaluation` derives `can(principalHex, action, resource)`: a membership test, where
 * `queryCan` would also search out a provenance proof nobody reads.
 */
export function authorityAllows(evaluation: ReferenceResult, principalHex: string, action: string, resource: string): boolean {
  return evaluation.contains('can', [vString(principalHex), vString(action), vString(resource)])
}

export class LogAuthorityView {
  readonly #genesis: DomainLogGenesis
  readonly #initial: AuthorityRegisters
  /** Every authority fact this replica holds, by fact id. */
  readonly #facts = new Map<string, SignedFact>()
  /** Facts refused as late (`decideDomain`): never folded. */
  #excluded: ReadonlySet<string> = new Set()
  #timeline: ReturnType<typeof evaluateLogAuthority> | undefined
  readonly #times = new Map<number, AuthorityAt>()
  #version = 0

  constructor(genesis: DomainLogGenesis) {
    this.#genesis = genesis
    this.#initial = AuthorityRegisters.initial(authorityGenesisOf(genesis))
  }
  get size(): number { return this.#facts.size }
  /** Changes whenever the fold changes. */
  get version(): number { return this.#version }
  has(factId: string): boolean { return this.#facts.has(factId) }
  latest(): AuthorityAt { return this.atTime(this.latestTimeMs) }
  /** The authority facts held (refused ones included). */
  facts(): ReadonlyMap<string, SignedFact> { return this.#facts }

  /** Take authority facts whose signatures the caller verified (they are not checked again on any refold); returns how many were new. */
  ingest(facts: readonly SignedFact[]): number {
    const fresh: { readonly fact: SignedFact; readonly id: string; readonly t: number }[] = []
    for (const fact of facts) {
      const id = computeFactId(fact)
      if (this.#facts.has(id)) continue
      this.#facts.set(id, fact)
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
    let registers = timeline.registers
    let latestTimeMs = timeline.latestTimeMs
    const snapshots = new Map(timeline.snapshots)
    for (const { fact, t } of rows) {
      latestTimeMs = Math.max(latestTimeMs, t)
      const result = applyAuthorityFact(rules, registers, evaluateAuthority(rules, registers, t), fact, t)
      if (result.ok) registers = result.registers
      snapshots.set(t, registers)
    }
    this.#timeline = { registers, evaluation: evaluateAuthority(rules, registers, latestTimeMs), latestTimeMs, snapshots }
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

  #refold(): void {
    this.#timeline = evaluateLogAuthority(this.#genesis, [...this.#facts].filter(([id]) => !this.#excluded.has(id)).map(([, f]) => f), undefined, true)
    this.#times.clear()
    this.#version++
  }

  /**
   * The signers of a settlement policy per author time: its keys and every principal holding one of
   * `roles` in the state before that time. Segments start where the set changes.
   */
  signerSegments(roles: readonly SettlementSignerRole[], keys: readonly string[]): SignerSegment[] {
    const rules = authorityGenesisOf(this.#genesis)
    const setOf = (regs: AuthorityRegisters): string[] => {
      const out = new Set(keys)
      if (roles.length > 0) {
        for (const p of authorityPrincipals(regs)) {
          const role = effectiveRole(regs, rules, p)
          if (role !== null && (roles as readonly string[]).includes(role)) out.add(p)
        }
      }
      return [...out].sort()
    }
    const segments: SignerSegment[] = [{ from: Number.NEGATIVE_INFINITY, signers: setOf(this.#initial) }]
    if (roles.length === 0) return segments
    for (const [ms, regs] of this.#timeline?.snapshots ?? []) {
      const signers = setOf(regs)
      const last = segments.at(-1)!
      if (signers.length === last.signers.length && signers.every((s, i) => s === last.signers[i])) continue
      // The state after the facts at `ms` holds for author times after it
      if (last.from === ms + 1) segments[segments.length - 1] = { from: ms + 1, signers }
      else segments.push({ from: ms + 1, signers })
    }
    return segments
  }

  get latestTimeMs(): number { return this.#timeline?.latestTimeMs ?? 0 }

  /** The registers through `timeMs` (`atTime` without evaluating them). */
  registersAt(timeMs: number): AuthorityRegisters {
    let registers = this.#initial
    for (const [ms, snapshot] of this.#timeline?.snapshots ?? []) {
      if (ms > timeMs) break
      registers = snapshot
    }
    return registers
  }

  /** Whether the log took guest writes at any time (`guest_writes`). */
  everTookGuests(): boolean {
    if (this.#initial.guestWrites !== null) return true
    for (const [, snapshot] of this.#timeline?.snapshots ?? []) if (snapshot.guestWrites !== null) return true
    return false
  }

  atTime(timeMs: number): AuthorityAt {
    if (timeMs === Number.MAX_SAFE_INTEGER) timeMs = this.latestTimeMs
    const cached = this.#times.get(timeMs)
    if (cached) return cached
    let registers = this.#initial
    for (const [ms, snapshot] of this.#timeline?.snapshots ?? []) {
      if (ms > timeMs) break
      registers = snapshot
    }
    const at = { timeMs, registers, evaluation: evaluateAuthority(authorityGenesisOf(this.#genesis), registers, timeMs) }
    if (this.#times.size > 64) this.#times.clear()
    this.#times.set(timeMs, at)
    return at
  }

  /** Whether `principalHex` may `action` on `resource` (a topic, or the log itself) at `cutTimeMs`. */
  can(principalHex: string, action: string, resource: string, cutTimeMs: number): boolean {
    const { evaluation } = this.atTime(cutTimeMs)
    return authorityAllows(evaluation, principalHex, action, resource) || authorityAllows(evaluation, principalHex, action, this.#genesis.logId)
  }

  readonly #grants = new WeakMap<ReferenceResult, Readonly<Record<string, readonly string[]>>>()

  /**
   * Each member's capabilities at `cutTimeMs` (`LOG_CAPABILITIES`): the Datalog actions it holds, the
   * program words they grant (`logCapabilitiesOf`), and `agent` for an agent account's devices.
   */
  grants(cutTimeMs: number): Readonly<Record<string, readonly string[]>> {
    const at = this.atTime(cutTimeMs)
    let out = this.#grants.get(at.evaluation)
    if (out !== undefined) return out
    const table: Record<string, string[]> = {}
    const principals = authorityPrincipals(at.registers)
    for (const p of [...principals].sort()) {
      const caps = logCapabilitiesOf(LOG_AUTHORITY_ACTIONS.filter(action => authorityAllows(at.evaluation, p, action, this.#genesis.logId)))
      // A member's device signed in as an agent account (`agent:…`, issued by a trusted issuer)
      // is an agent: programs keep people's decisions from agents (`ctx.can('agent')`)
      if (caps.length > 0 && AGENT_ACCOUNT.test(at.registers.accounts.get(p) ?? '')) caps.push('agent')
      if (caps.length > 0) table[p] = caps
    }
    out = Object.freeze(table)
    this.#grants.set(at.evaluation, out)
    return out
  }

  /** A guest's standing for writing `topic` at `cutTimeMs` (`guestStanding`), from the fact itself. */
  guest(fact: SignedFact, topic: string, cutTimeMs: number, timeMs: number): { readonly account: string | null } | undefined {
    const at = this.atTime(cutTimeMs)
    if (at.registers.guestWrites === null) return undefined
    return guestStanding(authorityGenesisOf(this.#genesis), at.registers, fact, topic, timeMs)
  }

  /** Effective per-log derivation decider policy at `cutTimeMs` (`writer`+ roles only, no guests by default). */
  derivationDeciders(cutTimeMs = Number.MAX_SAFE_INTEGER): DerivationDecidersRegister {
    return derivationDecidersOf(this.atTime(cutTimeMs).registers)
  }

  /** Whether `signerHex` may decide derivations at `cutTimeMs` under the log's `derivation_deciders` register. */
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

  bindings(cutTimeMs: number): ReadonlyMap<string, BindRegister> {
    return this.atTime(cutTimeMs).registers.bindings
  }
}
