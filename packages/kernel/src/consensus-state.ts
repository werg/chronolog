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
  | { readonly status: 'superseded'; readonly reason: string; readonly currentEpoch: number }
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
 *  - Competing takeovers at the same height halt advancement as `takeover-conflict`.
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

  constructor(initialContract: SettlementContract) {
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
    t.#recoveryFence = snapshot.recoveryFence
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

  getRecord(height: number): SettledPrefixRecord | undefined {
    return this.#history.get(height)
  }

  /** Advance the monotonic recovery fence when a recovery principal is revoked (§4.7). */
  revokeRecoveryPrincipal(signerHex: string, atHeight: number): void {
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

  applyStatement(
    stmt: DomainSettlementStatement,
    options?: {
      readonly linkedAuthorityTimeMs?: number
      readonly successorContract?: SettlementContract
    },
  ): StatementStepResult {
    if (this.#haltedEquivocation !== null) {
      return { status: 'equivocation', evidence: this.#haltedEquivocation }
    }
    if (this.#haltedTakeoverConflict !== null) {
      return { status: 'takeover-conflict', evidence: this.#haltedTakeoverConflict }
    }
    if (stmt.domain !== this.#contract.domain) {
      return { status: 'rejected', reason: 'STATEMENT_DOMAIN_MISMATCH' }
    }

    const stmtHash = computeStatementHash(stmt)
    const validSigners = new Set<string>()
    for (const sig of stmt.signatures) {
      if (verifyStatementSignature(stmt, sig)) {
        validSigners.add(bytesToHex(sig.signer))
      }
    }

    // 1. Old-epoch statement after a takeover has bumped the epoch -> SUPERSEDED, NOT slashable equivocation!
    if (stmt.epoch < this.#contract.epoch) {
      // Check if it conflicts with another statement within that SAME old epoch -> true equivocation!
      const ehKey = `${stmt.epoch}:${stmt.height}`
      const seen = this.#byEpochHeight.get(ehKey)
      if (seen && seen.hash !== stmtHash) {
        const offending = [...validSigners].filter(s => seen.signers.has(s)).sort()
        if (offending.length > 0) {
          const evidence: EquivocationEvidence = {
            kind: 'same-epoch-equivocation',
            domain: stmt.domain,
            epoch: stmt.epoch,
            height: stmt.height,
            statementHashA: seen.hash,
            statementHashB: stmtHash,
            offendingSigners: offending,
          }
          this.#haltedEquivocation = evidence
          return { status: 'equivocation', evidence }
        }
      }
      return {
        status: 'superseded',
        reason: `Statement epoch ${stmt.epoch} superseded by active epoch ${this.#contract.epoch}`,
        currentEpoch: this.#contract.epoch,
      }
    }

    // 2. Takeover statement (epoch bump via takeover clause, §4.7)
    if (stmt.takeover !== undefined) {
      const clause = this.#contract.takeoverClause
      if (!clause) return { status: 'rejected', reason: 'TAKEOVER_NO_CLAUSE' }
      if (stmt.epoch !== stmt.takeover.preTakeoverEpoch + 1) {
        return { status: 'rejected', reason: 'TAKEOVER_INVALID_EPOCH_BUMP' }
      }

      // Verify takeover authorization helper (never halt on unauthenticated competing takeover!)
      const activeSigners = [...validSigners].filter(s => !this.#revokedRecoverySigners.has(s))
      let authorized = false
      if (stmt.takeover.kind === 'governed') {
        const count = activeSigners.filter(s => clause.governedSigners.has(s)).length
        authorized = count >= clause.governedThreshold
      } else if (stmt.takeover.kind === 'timed' && clause.timedStandbys) {
        authorized = activeSigners.some(s => clause.timedStandbys!.has(s))
      }

      // Competing AUTHORIZED takeover detection at same (preTakeoverEpoch, anchorHeight) -> HALT!
      const anchorKey = `${stmt.takeover.preTakeoverEpoch}:${stmt.takeover.anchorHeight}`
      const existingTakeover = this.#takeoverByAnchor.get(anchorKey)
      if (existingTakeover !== undefined && existingTakeover !== stmtHash) {
        if (!authorized) {
          return { status: 'rejected', reason: 'TAKEOVER_UNAUTHORIZED_OR_REVOKED' }
        }
        const evidence: TakeoverConflictEvidence = {
          kind: 'competing-takeover-conflict',
          domain: stmt.domain,
          anchorHeight: stmt.takeover.anchorHeight,
          preTakeoverEpoch: stmt.takeover.preTakeoverEpoch,
          statementHashA: existingTakeover,
          statementHashB: stmtHash,
        }
        this.#haltedTakeoverConflict = evidence
        return { status: 'takeover-conflict', evidence }
      }

      // Committee finality protection: forbid weaker takeover superseding certified prefix with released effects
      if (clause.protectCertifiedPrefix) {
        if (stmt.takeover.kind === 'timed') {
          return { status: 'rejected', reason: 'COMMITTEE_TIMED_TAKEOVER_FORBIDDEN' }
        }
        if (this.#maxIrreversibleEffectHeight > stmt.takeover.anchorHeight) {
          return { status: 'rejected', reason: 'COMMITTEE_CERTIFIED_PREFIX_PROTECTED' }
        }
        if (stmt.takeover.anchorHeight < this.#tipHeight) {
          for (let h = stmt.takeover.anchorHeight + 1; h <= this.#tipHeight; h++) {
            if (this.#history.get(h)?.irreversibleEffectReleased) {
              return { status: 'rejected', reason: 'COMMITTEE_CERTIFIED_PREFIX_PROTECTED' }
            }
          }
        }
      }

      // Monotonic recovery fence: revoked recovery principals CANNOT resurrect themselves by anchoring < fence!
      if (stmt.takeover.anchorHeight < this.#recoveryFence) {
        return { status: 'rejected', reason: 'TAKEOVER_BELOW_RECOVERY_FENCE' }
      }

      if (!authorized) {
        return { status: 'rejected', reason: 'TAKEOVER_UNAUTHORIZED_OR_REVOKED' }
      }

      if (stmt.takeover.anchorHeight > this.#tipHeight && this.#tipHeight >= 0) {
        return { status: 'rejected', reason: 'TAKEOVER_ANCHOR_BEYOND_TIP' }
      }
      if (stmt.height !== stmt.takeover.anchorHeight + 1) {
        return { status: 'rejected', reason: 'TAKEOVER_INVALID_HEIGHT' }
      }
      const anchorRec = this.#history.get(stmt.takeover.anchorHeight)
      if (stmt.takeover.kind === 'timed' && clause.timedDelayMs !== undefined && anchorRec !== undefined) {
        if (stmt.time - anchorRec.time < clause.timedDelayMs) {
          return { status: 'rejected', reason: 'TAKEOVER_TIMED_DELAY_NOT_MET' }
        }
      }
      // Prevent epoch-skipping or duplicate same-epoch takeover at another anchor overwriting tip
      if (stmt.takeover.preTakeoverEpoch !== this.#contract.epoch) {
        return { status: 'rejected', reason: 'TAKEOVER_EPOCH_MISMATCH' }
      }

      this.#takeoverByAnchor.set(anchorKey, stmtHash)
      const prevEpoch = this.#contract.epoch
      if (options?.successorContract) {
        this.#contract = options.successorContract
      } else {
        this.#contract = { ...this.#contract, epoch: stmt.epoch }
      }
      const record: SettledPrefixRecord = {
        height: stmt.height,
        epoch: stmt.epoch,
        statementHash: stmtHash,
        throughMs: stmt.throughMs,
        time: stmt.time,
        deltaRoot: stmt.delta,
        links: stmt.links,
        recoveryFence: Math.max(this.#recoveryFence, Math.min(stmt.height, stmt.recoveryFence)),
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

    // Check same-epoch equivocation at this height
    const ehKey = `${stmt.epoch}:${stmt.height}`
    const existing = this.#byEpochHeight.get(ehKey)
    if (existing !== undefined && existing.hash !== stmtHash) {
      const offending = commSigners.filter(s => existing.signers.has(s)).sort()
      const evidence: EquivocationEvidence = {
        kind: 'same-epoch-equivocation',
        domain: stmt.domain,
        epoch: stmt.epoch,
        height: stmt.height,
        statementHashA: existing.hash,
        statementHashB: stmtHash,
        offendingSigners: offending.length > 0 ? offending : commSigners.sort(),
      }
      this.#haltedEquivocation = evidence
      return { status: 'equivocation', evidence }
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

    this.#byEpochHeight.set(ehKey, { hash: stmtHash, signers: new Set(commSigners) })
    const record: SettledPrefixRecord = {
      height: stmt.height,
      epoch: stmt.epoch,
      statementHash: stmtHash,
      throughMs: stmt.throughMs,
      time: stmt.time,
      deltaRoot: stmt.delta,
      links: stmt.links,
      recoveryFence: Math.max(this.#recoveryFence, stmt.recoveryFence),
      irreversibleEffectReleased: false,
    }
    this.#history.set(stmt.height, record)
    this.#tipHeight = stmt.height
    this.#tipHash = stmtHash
    this.#recoveryFence = record.recoveryFence
    return { status: 'accepted', record }
  }
}
