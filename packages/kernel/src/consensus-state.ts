import { bytesToHex } from '@chronolog/canonical'
import {
  computeStatementHash,
  verifyStatementSignature,
  type CommittedDependencyLinks,
  type DomainSettlementStatement,
} from './codec.js'

export type ContractKind = 'sequencer' | 'committee-raft' | 'committee-tendermint' | 'notary' | 'none'

export type FinalityFaultModel =
  | { readonly kind: 'none'; readonly revisable: true }
  | { readonly kind: 'single-sequencer'; readonly conditionalOnNonTakeover: true }
  | { readonly kind: 'raft-cft'; readonly majorityThreshold: number }
  | { readonly kind: 'tendermint-bft'; readonly byzantineThreshold: number }
  | { readonly kind: 'external-notary'; readonly verifierId: string }

export type DomainOrderMode = 'authored' | 'arrival' | 'order-program'
export type LateFactPolicy = 'clamp' | 'reject'
export type AuthorityLinkMode = 'linked' | 'co-settled' | 'co-settled-censorship-resistant'
export type StabilityLevel = 'provisional' | 'membership' | 'prefix'

export interface SettlementContract {
  readonly contractId: string
  readonly domain: string
  readonly epoch: number
  readonly kind: ContractKind
  readonly committee: ReadonlySet<string> // ML-DSA-65 public key hex
  readonly threshold: number
  readonly order: DomainOrderMode
  readonly latePolicy: LateFactPolicy
  readonly authorityMode: AuthorityLinkMode
  readonly maxLinkLagMs: number
  readonly watermarkLagMs: number
  readonly closedEnvironment: boolean
  readonly faultModel: FinalityFaultModel
  readonly takeoverClause?: {
    readonly governedSigners: ReadonlySet<string>
    readonly governedThreshold: number
    readonly timedStandbys?: ReadonlySet<string>
    readonly timedDelayMs?: number
    /** Committee domains releasing irreversible effects forbid weaker takeover over certified prefixes. */
    readonly protectCertifiedPrefix: boolean
  }
}

/**
 * Why `contract` cannot settle anything safely, or `null` if it can. A statement needs
 * `1 <= threshold <= |committee|` committee signatures (so a threshold of 0 never admits unsigned
 * statements), and committee quorums must intersect in a signer the fault model can blame: a Raft
 * (crash-tolerant) committee needs a strict majority (`2t > n`), a Tendermint (Byzantine-tolerant)
 * committee more than two thirds (`3t > 2n`). A takeover clause needs
 * `1 <= governedThreshold <= |governedSigners|` and, with timed standbys, a positive delay.
 */
export function settlementContractProblem(contract: SettlementContract): string | null {
  if (!Number.isSafeInteger(contract.epoch) || contract.epoch < 0) return 'epoch must be a non-negative integer'
  const n = contract.committee.size
  const t = contract.threshold
  if (contract.kind === 'none') {
    // A domain with no settlement contract settles nothing (`applyStatement` refuses every statement)
    return Number.isSafeInteger(t) && t >= 0 ? null : 'threshold must be a non-negative integer'
  }
  if (!Number.isSafeInteger(t) || t < 1 || t > n) return `threshold ${t} must be between 1 and the committee size ${n}`
  if (contract.kind === 'committee-raft' && 2 * t <= n) return `a raft committee of ${n} needs a strict majority (threshold > ${n / 2})`
  if (contract.kind === 'committee-tendermint' && 3 * t <= 2 * n) {
    return `a tendermint committee of ${n} needs more than two thirds (threshold > ${(2 * n) / 3})`
  }
  const clause = contract.takeoverClause
  if (clause !== undefined) {
    const g = clause.governedThreshold
    if (!Number.isSafeInteger(g) || g < 1 || g > clause.governedSigners.size) {
      return `governedThreshold ${g} must be between 1 and the number of governed signers ${clause.governedSigners.size}`
    }
    if (clause.timedDelayMs !== undefined && (!Number.isSafeInteger(clause.timedDelayMs) || clause.timedDelayMs <= 0)) {
      return 'timedDelayMs must be a positive integer'
    }
  }
  return null
}

function assertSettlementContract(contract: SettlementContract): void {
  const problem = settlementContractProblem(contract)
  if (problem !== null) throw new Error(`SETTLEMENT_CONTRACT_INVALID: ${problem}`)
}

/** How far ahead of a verifier's clock a statement may be dated (`applyStatement` `nowMs`). */
export const DEFAULT_MAX_FUTURE_SKEW_MS = 60_000

export interface ApplyStatementOptions {
  readonly linkedAuthorityTimeMs?: number
  readonly successorContract?: SettlementContract
  /**
   * The verifier's own clock (ms). A timed takeover is checked against it, never against the time
   * the standby signs: it needs `nowMs - anchor.time >= timedDelayMs` and may not be dated more
   * than `maxFutureSkewMs` ahead of it. Without it a timed takeover is refused
   * (`TAKEOVER_TIMED_NEEDS_VERIFIER_CLOCK`). When given, ordinary statements dated more than the
   * skew ahead are refused too, so a sequencer cannot postpone timed takeover by dating its last
   * statement into the future.
   */
  readonly nowMs?: number
  readonly maxFutureSkewMs?: number
}

export interface EquivocationEvidence {
  readonly kind: 'same-epoch-equivocation'
  readonly domain: string
  readonly epoch: number
  readonly height: number
  readonly statementHashA: string
  readonly statementHashB: string
  readonly offendingSigners: readonly string[]
}

export interface TakeoverConflictEvidence {
  readonly kind: 'competing-takeover-conflict'
  readonly domain: string
  readonly anchorHeight: number
  readonly preTakeoverEpoch: number
  readonly statementHashA: string
  readonly statementHashB: string
}

export interface SettledPrefixRecord {
  readonly height: number
  readonly epoch: number
  readonly statementHash: string
  readonly throughMs: number | null
  readonly time: number
  readonly deltaRoot: string
  readonly links: CommittedDependencyLinks
  readonly recoveryFence: number
  readonly irreversibleEffectReleased: boolean
}

/** A tracker's state without its history (`DomainSettlementTracker.snapshot`). */
export interface SettlementTrackerSnapshot {
  readonly contract: SettlementContract
  readonly tip: SettledPrefixRecord | null
  readonly tipSigners?: readonly string[]
  readonly maxIrreversibleEffectHeight?: number
  readonly recoveryFence: number
  readonly revokedRecoverySigners: readonly string[]
  readonly takeoverByAnchor: readonly (readonly [string, string])[]
  readonly haltedEquivocation: EquivocationEvidence | null
  readonly haltedTakeoverConflict: TakeoverConflictEvidence | null
}

export type StatementStepResult =
  | { readonly status: 'accepted'; readonly record: SettledPrefixRecord; readonly supersededPreviousEpoch?: number }
  | {
      readonly status: 'superseded'
      readonly reason: string
      readonly currentEpoch: number
      /**
       * Slashing evidence when the deposed epoch's signers also signed a conflicting statement at a
       * height of that epoch the tracker already holds. Recorded (`deposedEquivocations`), never a
       * halt: the epoch it convicts no longer settles anything.
       */
      readonly equivocation?: EquivocationEvidence
    }
  | { readonly status: 'equivocation'; readonly evidence: EquivocationEvidence }
  | { readonly status: 'takeover-conflict'; readonly evidence: TakeoverConflictEvidence }
  | { readonly status: 'rejected'; readonly reason: string }

/**
 * Height-stratified settlement verifier & domain state machine (§4.1–§4.7, §6.4).
 *
 * Enforces:
 *  - Height-stratified verification: statement `h + 1` verified strictly against state at `h`.
 *  - Monotonic `recoveryFence`: revoking a recovery principal advances the fence so a revoked
 *    standby can NEVER resurrect itself by anchoring a takeover at an earlier height.
 *  - Competing valid takeovers at the same height halt advancement as `takeover-conflict`; only a
 *    later governed takeover (which also recovers from an equivocation halt) goes on past a halt.
 *  - Ordinary statements never move the fence, and the fence never binds governed takeovers.
 *  - A takeover goes on from the exact anchor statement held (`predecessor`); a timed one only
 *    from the tip, measured on the verifier's clock (`nowMs`), never on the standby's signed time.
 *  - Equivocation by a deposed epoch is recorded (`deposedEquivocations`), never a halt.
 *  - Committee finality protection: weaker takeover cannot supersede a certified committee prefix
 *    that released irreversible effects.
 *  - Supersession vs. same-epoch equivocation: old-epoch statements above a takeover height are
 *    fenced as `superseded` without falsely slashing an honest partitioned primary.
 *  - Exact committed dependency links (`maxLinkLagMs`) preserved immutably per height.
 */
export class DomainSettlementTracker {
  #contract: SettlementContract
  readonly #history = new Map<number, SettledPrefixRecord>()
  readonly #byEpochHeight = new Map<string, { hash: string; signers: Set<string> }>()
  readonly #takeoverByAnchor = new Map<string, string>()
  #tipHeight = -1
  #tipHash: string | null = null
  #maxIrreversibleEffectHeight = -1
  #recoveryFence = 0
  #revokedRecoverySigners = new Set<string>()
  #haltedEquivocation: EquivocationEvidence | null = null
  #haltedTakeoverConflict: TakeoverConflictEvidence | null = null
  /** Equivocations of deposed epochs, the first per `(epoch, height)`: evidence, never a halt. */
  readonly #deposedEquivocations = new Map<string, EquivocationEvidence>()
  /** Takeover-conflict halts a later governed takeover moved past. */
  readonly #resolvedTakeoverConflicts: TakeoverConflictEvidence[] = []

  /** Throws `SETTLEMENT_CONTRACT_INVALID` for a contract `settlementContractProblem` refuses. */
  constructor(initialContract: SettlementContract) {
    assertSettlementContract(initialContract)
    this.#contract = initialContract
  }

  /**
   * What a tracker needs to go on from its tip: the contract, the tip, the recovery fence, the
   * takeovers it has seen and any halt. Bounded by the tracker's state, never its history, so a
   * service that persists it resumes a domain without replaying statements. A restored tracker
   * keeps only its tip record: it detects equivocation at later heights, and a takeover anchored
   * below its tip is checked against released effects it still holds.
   */
  snapshot(): SettlementTrackerSnapshot {
    const tip = this.#history.get(this.#tipHeight) ?? null
    const tipSigners =
      tip !== null ? [...(this.#byEpochHeight.get(`${tip.epoch}:${tip.height}`)?.signers ?? [])].sort() : []
    return {
      contract: this.#contract,
      tip,
      tipSigners,
      maxIrreversibleEffectHeight: this.#maxIrreversibleEffectHeight,
      recoveryFence: this.#recoveryFence,
      revokedRecoverySigners: [...this.#revokedRecoverySigners].sort(),
      takeoverByAnchor: [...this.#takeoverByAnchor.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      haltedEquivocation: this.#haltedEquivocation,
      haltedTakeoverConflict: this.#haltedTakeoverConflict,
    }
  }

  /** A tracker that goes on from `snapshot` (`snapshot()`), optionally under a new contract. */
  static restore(snapshot: SettlementTrackerSnapshot, contract?: SettlementContract): DomainSettlementTracker {
    const t = new DomainSettlementTracker(contract ?? snapshot.contract)
    if (snapshot.tip !== null) {
      t.#history.set(snapshot.tip.height, snapshot.tip)
      t.#tipHeight = snapshot.tip.height
      t.#tipHash = snapshot.tip.statementHash
      t.#byEpochHeight.set(`${snapshot.tip.epoch}:${snapshot.tip.height}`, {
        hash: snapshot.tip.statementHash,
        signers: new Set(snapshot.tipSigners ?? []),
      })
      if (snapshot.tip.irreversibleEffectReleased) {
        t.#maxIrreversibleEffectHeight = snapshot.tip.height
      }
    }
    if (snapshot.maxIrreversibleEffectHeight !== undefined && snapshot.maxIrreversibleEffectHeight > t.#maxIrreversibleEffectHeight) {
      t.#maxIrreversibleEffectHeight = snapshot.maxIrreversibleEffectHeight
    }
    // A fence above the tip names no settled revocation: only the (fixed) ordinary-statement path
    // could have put it there, and it would refuse every later timed takeover. Clamp it to the tip.
    const fence = Number.isSafeInteger(snapshot.recoveryFence) && snapshot.recoveryFence > 0 ? snapshot.recoveryFence : 0
    t.#recoveryFence = Math.min(fence, Math.max(0, t.#tipHeight))
    for (const s of snapshot.revokedRecoverySigners) t.#revokedRecoverySigners.add(s)
    for (const [k, v] of snapshot.takeoverByAnchor) t.#takeoverByAnchor.set(k, v)
    t.#haltedEquivocation = snapshot.haltedEquivocation
    t.#haltedTakeoverConflict = snapshot.haltedTakeoverConflict
    return t
  }

  get contract(): SettlementContract {
    return this.#contract
  }

  get tipHeight(): number {
    return this.#tipHeight
  }

  get recoveryFence(): number {
    return this.#recoveryFence
  }

  get halted(): boolean {
    return this.#haltedEquivocation !== null || this.#haltedTakeoverConflict !== null
  }

  /** Slashing evidence against deposed epochs (`applyStatement` returns each as it is found). */
  get deposedEquivocations(): readonly EquivocationEvidence[] {
    return [...this.#deposedEquivocations.values()]
  }

  /** Takeover conflicts that halted the domain until a governed takeover went on past them. */
  get resolvedTakeoverConflicts(): readonly TakeoverConflictEvidence[] {
    return [...this.#resolvedTakeoverConflicts]
  }

  getRecord(height: number): SettledPrefixRecord | undefined {
    return this.#history.get(height)
  }

  /** Advance the monotonic recovery fence when a recovery principal is revoked (§4.7). */
  revokeRecoveryPrincipal(signerHex: string, atHeight: number): void {
    if (!Number.isSafeInteger(atHeight) || atHeight < 0) throw new Error(`SETTLEMENT_INVALID_FENCE_HEIGHT:${atHeight}`)
    this.#revokedRecoverySigners.add(signerHex)
    if (atHeight > this.#recoveryFence) {
      this.#recoveryFence = atHeight
    }
  }

  /** Mark that an irreversible effect was released from a certified prefix height. */
  markIrreversibleEffectReleased(height: number): void {
    const rec = this.#history.get(height)
    if (!rec) throw new Error(`SETTLEMENT_HEIGHT_NOT_FOUND:${height}`)
    this.#history.set(height, { ...rec, irreversibleEffectReleased: true })
    if (height > this.#maxIrreversibleEffectHeight) {
      this.#maxIrreversibleEffectHeight = height
    }
  }

  /** Evaluate stability level & fault model for a fact at `factHeight` / `authorTimeMs`. */
  stabilityAt(params: {
    readonly factHeight: number | null
    readonly authorTimeMs: number | null
    readonly computationVerified: boolean
    readonly allImportsSettledAndVerified: boolean
  }): { readonly stability: StabilityLevel; readonly faultModel: FinalityFaultModel } {
    const faultModel = this.#contract.faultModel
    if (this.#contract.kind === 'none' || params.factHeight === null || params.factHeight > this.#tipHeight) {
      return { stability: 'provisional', faultModel }
    }
    const tip = this.#history.get(this.#tipHeight)
    if (
      this.#contract.order === 'authored' &&
      tip?.throughMs !== null &&
      tip?.throughMs !== undefined &&
      params.authorTimeMs !== null &&
      params.authorTimeMs > tip.throughMs
    ) {
      return { stability: 'provisional', faultModel }
    }
    if (!params.computationVerified) {
      return { stability: 'membership', faultModel }
    }
    if (this.#contract.closedEnvironment && !params.allImportsSettledAndVerified) {
      return { stability: 'membership', faultModel }
    }
    return { stability: 'prefix', faultModel }
  }

  applyStatement(stmt: DomainSettlementStatement, options?: ApplyStatementOptions): StatementStepResult {
    // A halt stops ordinary progress, but a governed takeover is how a log recovers from an
    // equivocating epoch or a takeover race, so one may still be applied (and lifts the halt once
    // accepted): no other principal can leave a domain where governance cannot take it over.
    const governed = stmt.takeover?.kind === 'governed'
    if (this.#haltedTakeoverConflict !== null && !governed) {
      return { status: 'takeover-conflict', evidence: this.#haltedTakeoverConflict }
    }
    if (this.#haltedEquivocation !== null && !governed) {
      return { status: 'equivocation', evidence: this.#haltedEquivocation }
    }
    if (stmt.domain !== this.#contract.domain) {
      return { status: 'rejected', reason: 'STATEMENT_DOMAIN_MISMATCH' }
    }
    if (this.#contract.kind === 'none') {
      return { status: 'rejected', reason: 'STATEMENT_DOMAIN_UNSETTLED' }
    }

    let stmtHash: string
    try {
      stmtHash = computeStatementHash(stmt)
    } catch {
      return { status: 'rejected', reason: 'STATEMENT_MALFORMED' }
    }
    const validSigners = new Set<string>()
    for (const sig of stmt.signatures) {
      if (verifyStatementSignature(stmt, sig)) {
        validSigners.add(bytesToHex(sig.signer))
      }
    }
    const skewMs = options?.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS
    const nowMs = options?.nowMs
    if (nowMs !== undefined && !Number.isFinite(nowMs)) {
      return { status: 'rejected', reason: 'VERIFIER_CLOCK_INVALID' }
    }

    // 1. Old-epoch statement after a takeover has bumped the epoch -> SUPERSEDED, never a halt.
    if (stmt.epoch < this.#contract.epoch) {
      // A conflicting statement of that SAME deposed epoch at a height it already signed, by one of
      // its signers, is equivocation: keep the evidence for slashing, but the epoch it convicts
      // settles nothing any more, so the current epoch goes on.
      const ehKey = `${stmt.epoch}:${stmt.height}`
      const seen = this.#byEpochHeight.get(ehKey)
      let equivocation: EquivocationEvidence | undefined
      if (seen && seen.hash !== stmtHash) {
        const offending = [...validSigners].filter(s => seen.signers.has(s)).sort()
        if (offending.length > 0) {
          equivocation = this.#deposedEquivocations.get(ehKey) ?? {
            kind: 'same-epoch-equivocation',
            domain: stmt.domain,
            epoch: stmt.epoch,
            height: stmt.height,
            statementHashA: seen.hash,
            statementHashB: stmtHash,
            offendingSigners: offending,
          }
          if (!this.#deposedEquivocations.has(ehKey)) this.#deposedEquivocations.set(ehKey, equivocation)
        }
      }
      return {
        status: 'superseded',
        reason: `Statement epoch ${stmt.epoch} superseded by active epoch ${this.#contract.epoch}`,
        currentEpoch: this.#contract.epoch,
        ...(equivocation !== undefined ? { equivocation } : {}),
      }
    }

    // 2. Takeover statement (epoch bump via takeover clause, §4.7)
    if (stmt.takeover !== undefined) {
      const clause = this.#contract.takeoverClause
      if (!clause) return { status: 'rejected', reason: 'TAKEOVER_NO_CLAUSE' }
      const meta = stmt.takeover
      if (meta.kind !== 'governed' && meta.kind !== 'timed') {
        return { status: 'rejected', reason: 'TAKEOVER_UNKNOWN_KIND' }
      }
      if (stmt.epoch !== meta.preTakeoverEpoch + 1) {
        return { status: 'rejected', reason: 'TAKEOVER_INVALID_EPOCH_BUMP' }
      }
      if (stmt.height !== meta.anchorHeight + 1) {
        return { status: 'rejected', reason: 'TAKEOVER_INVALID_HEIGHT' }
      }
      // The takeover goes on from the exact statement this tracker settled at its anchor, in the
      // epoch it ends. (An anchor no longer held is refused below, before anything changes.)
      const anchorRec = this.#history.get(meta.anchorHeight)
      if (anchorRec !== undefined) {
        if (anchorRec.epoch !== meta.preTakeoverEpoch) {
          return { status: 'rejected', reason: 'TAKEOVER_ANCHOR_EPOCH_MISMATCH' }
        }
        if (stmt.predecessor !== anchorRec.statementHash) {
          return { status: 'rejected', reason: 'TAKEOVER_PREDECESSOR_MISMATCH' }
        }
      }

      // Verify takeover authorization helper (never halt on unauthenticated competing takeover!)
      const activeSigners = [...validSigners].filter(s => !this.#revokedRecoverySigners.has(s))
      let authorized = false
      if (meta.kind === 'governed') {
        const count = activeSigners.filter(s => clause.governedSigners.has(s)).length
        authorized = count >= clause.governedThreshold
      } else if (clause.timedStandbys) {
        authorized = activeSigners.some(s => clause.timedStandbys!.has(s))
      }

      // A timed takeover claims the outgoing sequencer was silent for `timedDelayMs` after its
      // anchor. The standby signs `stmt.time` itself, so the delay is measured on the verifier's
      // clock (`nowMs`), and the takeover may not be dated past it (beyond the skew).
      const timedClockProblem = (): string | null => {
        if (clause.timedDelayMs === undefined) return 'TAKEOVER_TIMED_NO_DELAY'
        if (anchorRec === undefined) return 'TAKEOVER_ANCHOR_UNKNOWN'
        if (nowMs === undefined) return 'TAKEOVER_TIMED_NEEDS_VERIFIER_CLOCK'
        if (stmt.time > nowMs + skewMs) return 'TAKEOVER_TIMED_FUTURE_DATED'
        if (nowMs - anchorRec.time < clause.timedDelayMs || stmt.time - anchorRec.time < clause.timedDelayMs) {
          return 'TAKEOVER_TIMED_DELAY_NOT_MET'
        }
        return null
      }

      // Competing VALID takeover at the same (preTakeoverEpoch, anchorHeight) -> HALT. One that is
      // unauthorized, or timed but early or future-dated, is refused without halting.
      const anchorKey = `${meta.preTakeoverEpoch}:${meta.anchorHeight}`
      const existingTakeover = this.#takeoverByAnchor.get(anchorKey)
      if (existingTakeover !== undefined && existingTakeover !== stmtHash) {
        if (!authorized) {
          return { status: 'rejected', reason: 'TAKEOVER_UNAUTHORIZED_OR_REVOKED' }
        }
        const problem = meta.kind === 'timed' ? timedClockProblem() : null
        if (problem !== null) return { status: 'rejected', reason: problem }
        const evidence: TakeoverConflictEvidence = {
          kind: 'competing-takeover-conflict',
          domain: stmt.domain,
          anchorHeight: meta.anchorHeight,
          preTakeoverEpoch: meta.preTakeoverEpoch,
          statementHashA: existingTakeover,
          statementHashB: stmtHash,
        }
        this.#haltedTakeoverConflict = evidence
        return { status: 'takeover-conflict', evidence }
      }

      // Committee finality protection: forbid weaker takeover superseding certified prefix with released effects
      if (clause.protectCertifiedPrefix) {
        if (meta.kind === 'timed') {
          return { status: 'rejected', reason: 'COMMITTEE_TIMED_TAKEOVER_FORBIDDEN' }
        }
        if (this.#maxIrreversibleEffectHeight > meta.anchorHeight) {
          return { status: 'rejected', reason: 'COMMITTEE_CERTIFIED_PREFIX_PROTECTED' }
        }
        if (meta.anchorHeight < this.#tipHeight) {
          for (let h = meta.anchorHeight + 1; h <= this.#tipHeight; h++) {
            if (this.#history.get(h)?.irreversibleEffectReleased) {
              return { status: 'rejected', reason: 'COMMITTEE_CERTIFIED_PREFIX_PROTECTED' }
            }
          }
        }
      }

      // Monotonic recovery fence: a revoked recovery principal (timed standby) cannot resurrect
      // itself by anchoring below the height it was revoked at. Governed takeovers are how the log
      // is recovered, so the fence never binds them.
      if (meta.kind === 'timed' && meta.anchorHeight < this.#recoveryFence) {
        return { status: 'rejected', reason: 'TAKEOVER_BELOW_RECOVERY_FENCE' }
      }

      if (!authorized) {
        return { status: 'rejected', reason: 'TAKEOVER_UNAUTHORIZED_OR_REVOKED' }
      }
      // Prevent epoch-skipping or duplicate same-epoch takeover at another anchor overwriting tip
      if (meta.preTakeoverEpoch !== this.#contract.epoch) {
        return { status: 'rejected', reason: 'TAKEOVER_EPOCH_MISMATCH' }
      }
      if (meta.anchorHeight > this.#tipHeight) {
        return { status: 'rejected', reason: 'TAKEOVER_ANCHOR_BEYOND_TIP' }
      }
      // An anchor this tracker no longer holds (a restored tracker keeps only its tip) cannot be
      // checked, so the takeover fails closed.
      if (anchorRec === undefined) {
        return { status: 'rejected', reason: 'TAKEOVER_ANCHOR_UNKNOWN' }
      }
      if (meta.kind === 'timed') {
        // Statements past the anchor are evidence the sequencer was not silent: go on from the tip
        if (meta.anchorHeight !== this.#tipHeight) {
          return { status: 'rejected', reason: 'TAKEOVER_TIMED_ANCHOR_NOT_TIP' }
        }
        const problem = timedClockProblem()
        if (problem !== null) return { status: 'rejected', reason: problem }
      }
      const successor = options?.successorContract
      if (successor !== undefined) {
        if (successor.domain !== this.#contract.domain || successor.epoch !== stmt.epoch) {
          return { status: 'rejected', reason: 'TAKEOVER_SUCCESSOR_CONTRACT_MISMATCH' }
        }
        if (settlementContractProblem(successor) !== null) {
          return { status: 'rejected', reason: 'TAKEOVER_SUCCESSOR_CONTRACT_INVALID' }
        }
      }

      this.#takeoverByAnchor.set(anchorKey, stmtHash)
      const prevEpoch = this.#contract.epoch
      this.#contract = successor ?? { ...this.#contract, epoch: stmt.epoch }
      // The deposed epoch's statements past the anchor are void: drop them from the settled history
      for (let h = stmt.height; h <= this.#tipHeight; h++) this.#history.delete(h)
      // A halt convicted the epoch (or the transition) this governed takeover now moves past: keep
      // equivocation evidence, and lift both halts
      if (this.#haltedEquivocation !== null) {
        const halted = this.#haltedEquivocation
        const key = `${halted.epoch}:${halted.height}`
        if (!this.#deposedEquivocations.has(key)) this.#deposedEquivocations.set(key, halted)
        this.#haltedEquivocation = null
      }
      if (this.#haltedTakeoverConflict !== null) {
        this.#resolvedTakeoverConflicts.push(this.#haltedTakeoverConflict)
        this.#haltedTakeoverConflict = null
      }
      const record: SettledPrefixRecord = {
        height: stmt.height,
        epoch: stmt.epoch,
        statementHash: stmtHash,
        throughMs: stmt.throughMs,
        time: stmt.time,
        deltaRoot: stmt.delta,
        links: stmt.links,
        // Only governance may advance the fence here, and never past the takeover itself
        recoveryFence:
          meta.kind === 'governed'
            ? Math.max(this.#recoveryFence, Math.min(stmt.height, stmt.recoveryFence))
            : this.#recoveryFence,
        irreversibleEffectReleased: false,
      }
      this.#history.set(stmt.height, record)
      this.#byEpochHeight.set(`${stmt.epoch}:${stmt.height}`, { hash: stmtHash, signers: new Set(activeSigners) })
      this.#tipHeight = stmt.height
      this.#tipHash = stmtHash
      this.#recoveryFence = record.recoveryFence
      return { status: 'accepted', record, supersededPreviousEpoch: prevEpoch }
    }

    // 3. Normal height-stratified progression in current epoch
    if (stmt.epoch !== this.#contract.epoch) {
      return { status: 'rejected', reason: 'STATEMENT_FUTURE_EPOCH_WITHOUT_TRANSITION' }
    }

    // Check quorum against committee settled strictly at height h
    const commSigners = [...validSigners].filter(s => this.#contract.committee.has(s))
    if (commSigners.length < this.#contract.threshold) {
      return { status: 'rejected', reason: 'STATEMENT_INSUFFICIENT_QUORUM' }
    }

    // Same-epoch equivocation at this height: some signer of the held statement signed this one too.
    // Valid thresholds make two quorums of one committee intersect, so a conflicting quorum always
    // names an offender; one sharing no signer with the held statement (e.g. a takeover statement
    // signed by governance) blames no one and is refused below as a height gap.
    const ehKey = `${stmt.epoch}:${stmt.height}`
    const existing = this.#byEpochHeight.get(ehKey)
    if (existing !== undefined && existing.hash !== stmtHash) {
      const offending = commSigners.filter(s => existing.signers.has(s)).sort()
      if (offending.length > 0) {
        const evidence: EquivocationEvidence = {
          kind: 'same-epoch-equivocation',
          domain: stmt.domain,
          epoch: stmt.epoch,
          height: stmt.height,
          statementHashA: existing.hash,
          statementHashB: stmtHash,
          offendingSigners: offending,
        }
        this.#haltedEquivocation = evidence
        return { status: 'equivocation', evidence }
      }
    }

    // Exact predecessor height & hash progression
    const expectedHeight = this.#tipHeight + 1
    if (stmt.height !== expectedHeight) {
      return { status: 'rejected', reason: `STATEMENT_HEIGHT_GAP:expected=${expectedHeight},got=${stmt.height}` }
    }
    if (stmt.predecessor !== this.#tipHash) {
      return { status: 'rejected', reason: 'STATEMENT_PREDECESSOR_MISMATCH' }
    }

    // Deterministic link staleness check (`maxLinkLagMs`, §4.4)
    if (
      options?.linkedAuthorityTimeMs !== undefined &&
      stmt.time - options.linkedAuthorityTimeMs > this.#contract.maxLinkLagMs
    ) {
      return { status: 'rejected', reason: 'STATEMENT_LINK_STALE' }
    }
    if (nowMs !== undefined && stmt.time > nowMs + skewMs) {
      return { status: 'rejected', reason: 'STATEMENT_FUTURE_DATED' }
    }

    this.#byEpochHeight.set(ehKey, { hash: stmtHash, signers: new Set(commSigners) })
    const record: SettledPrefixRecord = {
      height: stmt.height,
      epoch: stmt.epoch,
      statementHash: stmtHash,
      throughMs: stmt.throughMs,
      time: stmt.time,
      deltaRoot: stmt.delta,
      links: stmt.links,
      // An ordinary statement never moves the fence: only revoking a recovery principal
      // (`revokeRecoveryPrincipal`) or a governed takeover does. Otherwise a sequencer could sign
      // `recoveryFence: MAX_SAFE_INTEGER` and refuse every later takeover.
      recoveryFence: this.#recoveryFence,
      irreversibleEffectReleased: false,
    }
    this.#history.set(stmt.height, record)
    this.#tipHeight = stmt.height
    this.#tipHash = stmtHash
    return { status: 'accepted', record }
  }
}
