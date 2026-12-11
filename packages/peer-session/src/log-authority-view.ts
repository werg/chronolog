/**
 * A participant's own fold of a log's authority domain. The service settles authority facts one
 * per statement, applying each at the statement's time with the sequencer chain of its epoch; a
 * participant replays the same facts the same way and gets the same registers, so `can`, seals and
 * program bindings come from the log, not from the service's word. States are kept at sparse
 * checkpoints; a fold walking heights upwards reads them incrementally.
 */
import { vString, type ReferenceResult } from '@chronolog/datalog'
import type { DomainSettlementStatement, SignedFact } from '@chronolog/kernel'
import { LOG_AUTHORITY_ACTIONS, logCapabilitiesOf } from '@chronolog/protocol'
import {
  AuthorityRegisters,
  applyAuthorityFact,
  authorityPrincipals,
  canDecideDerivation,
  derivationDecidersOf,
  evaluateAuthority,
  guestStanding,
  type AuthorityGenesis,
  type BindRegister,
  type DerivationDecidersRegister,
  type SequencerChain,
} from './datalog-authority.js'

/** One settled authority fact, with the statement that settled it. */
export interface AuthorityViewEntry {
  readonly height: number
  readonly epoch: number
  readonly timeMs: number
  readonly fact: SignedFact
  readonly factId: string
}

export interface AuthorityAt {
  readonly height: number
  readonly registers: AuthorityRegisters
  readonly evaluation: ReferenceResult
}

const CHECKPOINT_EVERY = 32
/**
 * Folded states kept besides the checkpoints. A fold asks for two heights in turn (a command's
 * linked height, then the latest for withdrawals); with one cursor each question refolded the
 * other's facts, re-checking their signatures, so a domain fold cost O(facts x authority facts).
 */
const RECENT_STATES = 4
const AGENT_ACCOUNT = /^agent:./u

/**
 * Whether `evaluation` derives `can(principalHex, action, resource)`: a membership test, where
 * `queryCan` would also search out a provenance proof nobody reads.
 */
export function authorityAllows(evaluation: ReferenceResult, principalHex: string, action: string, resource: string): boolean {
  return evaluation.contains('can', [vString(principalHex), vString(action), vString(resource)])
}

export class LogAuthorityView {
  readonly #genesisAt: (epoch: number) => AuthorityGenesis
  readonly #logId: string
  readonly #entries: AuthorityViewEntry[] = []
  readonly #ids = new Set<string>()
  /** States after the first `i` entries, for `i` a multiple of CHECKPOINT_EVERY. */
  readonly #checkpoints = new Map<number, AuthorityAt>()
  /** Recently folded states by entry count, least recently used first (`RECENT_STATES`). */
  readonly #recent = new Map<number, AuthorityAt>()
  /** Facts the service settled that this replay refused (divergence evidence). */
  readonly diverged: { readonly factId: string; readonly height: number; readonly code: string }[] = []
  /** The height the view starts from: 0, or a verified base's (`base`). Facts at or below it are known. */
  readonly baseHeight: number

  constructor(params: {
    readonly logId: string
    /** The authority genesis in force under sequencer epoch `epoch` (issuers follow takeovers). */
    readonly genesisAt: (epoch: number) => AuthorityGenesis
    /**
     * Start from the registers settled at `height` (checked against the sequencer's signed root
     * by the caller, `verifyAuthorityBase`) instead of the genesis: the view then folds only facts
     * settled above it, and answers for heights at or above it.
     */
    readonly base?: { readonly height: number; readonly registers: AuthorityRegisters; readonly evaluation: ReferenceResult }
  }) {
    this.#logId = params.logId
    this.#genesisAt = params.genesisAt
    if (params.base !== undefined) {
      this.baseHeight = params.base.height
      this.#checkpoints.set(0, { height: params.base.height, registers: params.base.registers, evaluation: params.base.evaluation })
    } else {
      this.baseHeight = 0
      const initial = AuthorityRegisters.initial(params.genesisAt(1))
      this.#checkpoints.set(0, { height: 0, registers: initial, evaluation: evaluateAuthority(params.genesisAt(1), initial, 0) })
    }
  }

  get height(): number {
    return this.#entries.at(-1)?.height ?? this.baseHeight
  }

  get size(): number {
    return this.#entries.length
  }

  has(factId: string): boolean {
    return this.#ids.has(factId)
  }

  /** Add settled authority facts (any order; already known ones are skipped). */
  ingest(entries: readonly AuthorityViewEntry[]): number {
    let added = 0
    let firstChanged = Infinity
    for (const e of entries) {
      if (this.#ids.has(e.factId) || e.height <= this.baseHeight) continue
      this.#ids.add(e.factId)
      const last = this.#entries.at(-1)
      if (last !== undefined && last.height > e.height) {
        const at = this.#entries.findIndex(x => x.height > e.height)
        this.#entries.splice(at, 0, e)
        firstChanged = Math.min(firstChanged, at)
      } else {
        this.#entries.push(e)
      }
      added += 1
    }
    if (firstChanged !== Infinity) {
      for (const k of [...this.#checkpoints.keys()]) if (k > firstChanged) this.#checkpoints.delete(k)
      for (const k of [...this.#recent.keys()]) if (k > firstChanged) this.#recent.delete(k)
      // Refusals from the fold being redone are decided again, under the facts now before them
      const redone = new Set(this.#entries.slice(firstChanged).map(e => e.factId))
      for (let i = this.diverged.length - 1; i >= 0; i--) if (redone.has(this.diverged[i]!.factId)) this.diverged.splice(i, 1)
    }
    return added
  }

  /** The authority after every fact settled at or below `height`. */
  at(height: number): AuthorityAt {
    // Entries at or below the height
    let lo = 0
    let hi = this.#entries.length
    while (lo < hi) {
      const mid = (lo + hi) >>> 1
      if (this.#entries[mid]!.height <= height) lo = mid + 1
      else hi = mid
    }
    const count = lo
    const known = this.#recent.get(count)
    if (known !== undefined) {
      this.#recent.delete(count)
      this.#recent.set(count, known)
      return known
    }
    // Fold from the closest state at or below `count`: a checkpoint, or a recently folded state
    let k = Math.floor(count / CHECKPOINT_EVERY) * CHECKPOINT_EVERY
    while (!this.#checkpoints.has(k)) k -= CHECKPOINT_EVERY
    let start = { count: k, at: this.#checkpoints.get(k)! }
    for (const [c, at] of this.#recent) if (c <= count && c > start.count) start = { count: c, at }
    let { registers, evaluation } = start.at
    for (let i = start.count; i < count; i++) {
      const e = this.#entries[i]!
      const genesis = this.#genesisAt(e.epoch)
      const current = evaluateAuthority(genesis, registers, e.timeMs)
      const res = applyAuthorityFact(genesis, registers, current, e.fact, e.timeMs)
      if (res.ok) {
        registers = res.registers
        evaluation = res.evaluation
      } else if (!this.diverged.some(d => d.factId === e.factId)) {
        this.diverged.push({ factId: e.factId, height: e.height, code: res.code })
      }
      if ((i + 1) % CHECKPOINT_EVERY === 0 && !this.#checkpoints.has(i + 1)) {
        this.#checkpoints.set(i + 1, { height: e.height, registers, evaluation })
      }
    }
    const at: AuthorityAt = { height: count === 0 ? this.baseHeight : this.#entries[count - 1]!.height, registers, evaluation }
    this.#recent.set(count, at)
    if (this.#recent.size > RECENT_STATES) this.#recent.delete(this.#recent.keys().next().value!)
    return at
  }

  latest(): AuthorityAt {
    return this.at(Number.MAX_SAFE_INTEGER)
  }

  /** Whether `principalHex` may `action` on `resource` (a topic, or the log itself) at `height`. */
  can(principalHex: string, action: string, resource: string, height: number): boolean {
    const { evaluation } = this.at(height)
    return authorityAllows(evaluation, principalHex, action, resource) || authorityAllows(evaluation, principalHex, action, this.#logId)
  }

  readonly #grants = new Map<AuthorityRegisters, Readonly<Record<string, readonly string[]>>>()

  /**
   * Each member's capabilities at `height` (`LOG_CAPABILITIES`): the Datalog actions it holds, the
   * program words they grant (`logCapabilitiesOf`), and `agent` for an agent account's devices.
   */
  grants(height: number): Readonly<Record<string, readonly string[]>> {
    const at = this.at(height)
    let out = this.#grants.get(at.registers)
    if (out !== undefined) return out
    const table: Record<string, string[]> = {}
    const principals = authorityPrincipals(at.registers)
    for (const p of [...principals].sort()) {
      const caps = logCapabilitiesOf(LOG_AUTHORITY_ACTIONS.filter(action => authorityAllows(at.evaluation, p, action, this.#logId)))
      // A member's device signed in as an agent account (`agent:…`, issued by a trusted issuer)
      // is an agent: programs keep people's decisions from agents (`ctx.can('agent')`)
      if (caps.length > 0 && AGENT_ACCOUNT.test(at.registers.accounts.get(p) ?? '')) caps.push('agent')
      if (caps.length > 0) table[p] = caps
    }
    out = Object.freeze(table)
    if (this.#grants.size > 64) this.#grants.delete(this.#grants.keys().next().value!)
    this.#grants.set(at.registers, out)
    return out
  }

  /** A guest's standing for writing `topic` at `height` (`guestStanding`), from the fact itself. */
  guest(fact: SignedFact, topic: string, height: number, timeMs: number): { readonly account: string | null } | undefined {
    const at = this.at(height)
    if (at.registers.guestWrites === null) return undefined
    return guestStanding(this.#genesisAt(this.#epochAt(height)), at.registers, fact, topic, timeMs)
  }

  /** Effective per-log derivation decider policy at `height` (`writer`+ roles only, no guests by default). */
  derivationDeciders(height = Number.MAX_SAFE_INTEGER): DerivationDecidersRegister {
    return derivationDecidersOf(this.at(height).registers)
  }

  /** Whether `signerHex` may decide derivations at `height` under the log's `derivation_deciders` register. */
  canDecideDerivation(
    signerHex: string,
    height: number,
    opts?: { readonly fact?: Pick<SignedFact, 'author' | 'parts' | 'target'>; readonly timeMs?: number },
  ): boolean {
    const at = this.at(height)
    return canDecideDerivation(this.#genesisAt(this.#epochAt(height)), at.registers, signerHex, opts)
  }

  /** The account member device `deviceHex` signed in as at `height`, if any. */
  account(deviceHex: string, height: number): string | undefined {
    return this.at(height).registers.accounts.get(deviceHex)
  }

  /** Whether fact `factId` was withdrawn (`withdraw`) as of `height`. */
  withdrawn(factId: string, height: number): boolean {
    const regs = this.at(height).registers
    return regs.withdrawn.size > 0 && regs.withdrawn.has(factId)
  }

  /** The sequencer epoch of the last fact settled at or below `height` (1 before any). */
  #epochAt(height: number): number {
    for (let i = this.#entries.length - 1; i >= 0; i--) if (this.#entries[i]!.height <= height) return this.#entries[i]!.epoch
    return this.#entries[0]?.epoch ?? 1
  }

  isSealed(action: string, resource: string, height: number): boolean {
    return this.at(height).registers.isSealed(action, resource)
  }

  bindings(height: number): ReadonlyMap<string, BindRegister> {
    return this.at(height).registers.bindings
  }
}

/** The authority genesis under sequencer epoch `epoch`: issuers move to successors at takeovers. */
export function authorityGenesisAtEpoch(
  base: AuthorityGenesis,
  chain: SequencerChain | null,
  epoch: number,
): AuthorityGenesis {
  if (chain === null || epoch <= 1) return base
  const issuers = new Set(base.trustedIssuers)
  for (let e = 1; e < epoch; e++) {
    const outgoing = chain.sequencers.get(e)
    const successor = chain.sequencers.get(e + 1)
    if (outgoing !== undefined && successor !== undefined && issuers.delete(outgoing)) issuers.add(successor)
  }
  return { ...base, trustedIssuers: [...issuers] }
}

/** The view entries of an authority page: each entry with the statement that settled it. */
export function authorityViewEntries(
  entries: readonly { readonly statementHeight: number; readonly publicFact?: SignedFact; readonly factId?: string }[],
  statements: ReadonlyMap<number, DomainSettlementStatement>,
  factIdOf: (fact: SignedFact) => string,
): AuthorityViewEntry[] {
  const out: AuthorityViewEntry[] = []
  for (const e of entries) {
    const st = statements.get(e.statementHeight)
    if (st === undefined || e.publicFact === undefined) continue
    // Always the id derived here: a service-given id could stand for another fact
    out.push({ height: st.height, epoch: st.epoch, timeMs: st.time, fact: e.publicFact, factId: factIdOf(e.publicFact) })
  }
  return out
}
