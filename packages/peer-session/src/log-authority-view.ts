import { authorityGenesisOf } from './log-session-genesis.js'
import { evaluateNotaryAuthority } from './log-notary.js'
import type { DomainLogGenesis, StoredLogEntry } from './log-session-types.js'
/** Replay verified authority receipts in (receivedAtMs, factId) order; index registers by receipt time. */
import { vString, type ReferenceResult } from '@chronolog/datalog'
import type { SignedFact } from '@chronolog/kernel'
import { LOG_AUTHORITY_ACTIONS, logCapabilitiesOf } from '@chronolog/protocol'
import { AuthorityRegisters, authorityPrincipals, canDecideDerivation, derivationDecidersOf, evaluateAuthority, guestStanding, type BindRegister, type DerivationDecidersRegister } from './datalog-authority.js'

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
  readonly #receipted = new Map<string, StoredLogEntry>()
  #timeline: ReturnType<typeof evaluateNotaryAuthority> | undefined
  readonly #times = new Map<number, AuthorityAt>()

  constructor(genesis: DomainLogGenesis) {
    this.#genesis = genesis
    this.#initial = AuthorityRegisters.initial(authorityGenesisOf(genesis))
  }
  get size(): number { return this.#receipted.size }
  has(factId: string): boolean { return this.#receipted.has(factId) }
  latest(): AuthorityAt { return this.atTime(this.latestTimeMs) }

  ingestReceipted(entries: readonly StoredLogEntry[]): number {
    const added = entries.filter(e => !this.#receipted.has(e.factId))
    if (!added.length) return 0
    const timeline = evaluateNotaryAuthority(this.#genesis, [...this.#receipted.values(), ...added])
    for (const e of added) this.#receipted.set(e.factId, e)
    this.#timeline = timeline
    this.#times.clear()
    return added.length
  }

  get latestTimeMs(): number { return this.#timeline?.latestTimeMs ?? 0 }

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
