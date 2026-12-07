/**
 * Multi-log Atomicity: Joint Facts (Admission-Atomic, Coupled Fold Execution, Deterministic 2PC
 * with Durable Reservations) and Cross-Clock Sagas (§8.6).
 */

export interface JointFactEnvelope {
  readonly txId: string
  readonly sharedContractId: string
  readonly participants: readonly string[] // participating log IDs
  readonly deadlinePosition: number        // shared clock position K for deterministic 2PC
  readonly mode: 'admission-atomic' | 'coupled-fold' | 'deterministic-2pc'
}

export type TwoPhaseDecision = 'pending' | 'committed' | 'aborted'

export interface TwoPhaseParticipantState {
  readonly logId: string
  readonly status: 'none' | 'ready' | 'refused'
  readonly settledPosition: number | null
  readonly reservationId: string | null
}

export interface ReservationEntry {
  readonly reservationId: string
  readonly txId: string
  readonly resourceKey: string
  readonly amount: number
  readonly deadlinePosition: number
  readonly released: boolean
}

/**
 * Deterministic Two-Phase Commit coordinator for mutually blind logs sharing one clock (§8.6).
 *
 * - `ready` acquires a durable reservation/lock (preventing concurrent local double-spends).
 * - Commit becomes irrevocable once ALL participants settle `ready` at or before `deadlinePosition`.
 * - Abort becomes irrevocable on any `refused` or once the shared clock reaches `deadlinePosition`
 *   without all participants ready, automatically releasing all reservations.
 */
export class DeterministicTwoPhaseCoordinator {
  readonly #txs = new Map<
    string,
    {
      readonly envelope: JointFactEnvelope
      readonly participants: Map<string, TwoPhaseParticipantState>
      decision: TwoPhaseDecision
    }
  >()
  readonly #reservations = new Map<string, ReservationEntry>()

  register(envelope: JointFactEnvelope): void {
    if (this.#txs.has(envelope.txId)) return
    const participants = new Map<string, TwoPhaseParticipantState>()
    for (const logId of envelope.participants) {
      participants.set(logId, { logId, status: 'none', settledPosition: null, reservationId: null })
    }
    this.#txs.set(envelope.txId, { envelope, participants, decision: 'pending' })
  }

  /** Acquire a durable reservation when a participant prepares (`ready`). Blocks double-spend! */
  prepareReady(params: {
    readonly txId: string
    readonly logId: string
    readonly settledPosition: number
    readonly resourceKey: string
    readonly amount: number
    readonly availableBalance: number
  }): { readonly ok: true; readonly reservationId: string } | { readonly ok: false; readonly reason: string } {
    const tx = this.#txs.get(params.txId)
    if (!tx) return { ok: false, reason: 'TX_NOT_FOUND' }
    if (tx.decision !== 'pending') return { ok: false, reason: `TX_ALREADY_${tx.decision.toUpperCase()}` }
    if (params.settledPosition > tx.envelope.deadlinePosition) {
      return { ok: false, reason: 'TX_PAST_DEADLINE' }
    }
    const existingReserved = this.reservedAmount(params.resourceKey)
    if (params.availableBalance - existingReserved < params.amount) {
      this.recordRefuse(params.txId, params.logId, params.settledPosition)
      return { ok: false, reason: 'INSUFFICIENT_UNRESERVED_BALANCE' }
    }
    const reservationId = `res:${params.txId}:${params.logId}`
    this.#reservations.set(reservationId, {
      reservationId,
      txId: params.txId,
      resourceKey: params.resourceKey,
      amount: params.amount,
      deadlinePosition: tx.envelope.deadlinePosition,
      released: false,
    })
    tx.participants.set(params.logId, {
      logId: params.logId,
      status: 'ready',
      settledPosition: params.settledPosition,
      reservationId,
    })
    return { ok: true, reservationId }
  }

  recordRefuse(txId: string, logId: string, settledPosition: number): void {
    const tx = this.#txs.get(txId)
    if (!tx || tx.decision !== 'pending') return
    tx.participants.set(logId, { logId, status: 'refused', settledPosition, reservationId: null })
    tx.decision = 'aborted'
    this.#releaseReservations(txId)
  }

  /** Deterministic evaluation at shared-clock position `currentPosition`. */
  evaluateAt(txId: string, currentPosition: number): TwoPhaseDecision {
    const tx = this.#txs.get(txId)
    if (!tx) throw new Error(`TX_NOT_FOUND:${txId}`)
    if (tx.decision !== 'pending') return tx.decision

    let allReady = true
    for (const p of tx.participants.values()) {
      if (p.status === 'refused') {
        tx.decision = 'aborted'
        this.#releaseReservations(txId)
        return 'aborted'
      }
      if (p.status !== 'ready' || p.settledPosition === null || p.settledPosition > tx.envelope.deadlinePosition) {
        allReady = false
      }
    }
    if (allReady) {
      tx.decision = 'committed'
      return 'committed'
    }
    if (currentPosition >= tx.envelope.deadlinePosition) {
      tx.decision = 'aborted'
      this.#releaseReservations(txId)
      return 'aborted'
    }
    return 'pending'
  }

  reservedAmount(resourceKey: string): number {
    let sum = 0
    for (const r of this.#reservations.values()) {
      if (!r.released && r.resourceKey === resourceKey) sum += r.amount
    }
    return sum
  }

  #releaseReservations(txId: string): void {
    for (const [id, r] of this.#reservations.entries()) {
      if (r.txId === txId && !r.released) {
        this.#reservations.set(id, { ...r, released: true })
      }
    }
  }
}

export interface CoupledStep<State> {
  readonly logId: string
  readonly state: State
  readonly apply: (state: State) => { readonly ok: true; readonly next: State } | { readonly ok: false; readonly reason: string }
}

/**
 * Coupled multi-domain fold execution coordinator (§8.6) for participants holding both logs'
 * state and keys over one shared clock. All-or-nothing atomic commit or full rollback.
 */
export function executeCoupledJointStep<State>(
  steps: readonly CoupledStep<State>[],
):
  | { readonly ok: true; readonly nextStates: ReadonlyMap<string, State> }
  | { readonly ok: false; readonly failedLogId: string; readonly reason: string } {
  const nextStates = new Map<string, State>()
  for (const step of steps) {
    const res = step.apply(step.state)
    if (!res.ok) {
      return { ok: false, failedLogId: step.logId, reason: res.reason }
    }
    nextStates.set(step.logId, res.next)
  }
  return { ok: true, nextStates }
}

export interface SagaStepSpec {
  readonly stepId: string
  readonly targetLogId: string
  readonly prepareEffectId: string
  readonly commitEffectId: string
  readonly compensateEffectId: string
}

export type SagaStatus = 'preparing' | 'committing' | 'completed' | 'compensating' | 'compensated'

/**
 * On-log Saga state machine for workflows spanning logs on different clocks (§8.6).
 * Idempotent by stable effect identity; guarantees eventual completion or compensation.
 */
export class CrossLogSaga {
  readonly #steps: readonly SagaStepSpec[]
  readonly #prepared = new Set<string>()
  readonly #committed = new Set<string>()
  readonly #compensated = new Set<string>()
  readonly #failed = new Set<string>()
  readonly #seenEffects = new Set<string>()
  #status: SagaStatus = 'preparing'

  constructor(readonly sagaId: string, steps: readonly SagaStepSpec[]) {
    this.#steps = steps
  }

  get status(): SagaStatus {
    return this.#status
  }

  onEffectImported(effectId: string, kind: 'prepared' | 'failed' | 'committed' | 'compensated', stepId: string): {
    readonly status: SagaStatus
    readonly emitEffects: readonly { readonly effectId: string; readonly targetLogId: string; readonly action: 'commit' | 'compensate' }[]
  } {
    const dedupKey = `${effectId}:${kind}`
    if (this.#seenEffects.has(dedupKey)) return { status: this.#status, emitEffects: [] }
    this.#seenEffects.add(dedupKey)

    const emit: Array<{ effectId: string; targetLogId: string; action: 'commit' | 'compensate' }> = []
    if (kind === 'prepared' && this.#status === 'preparing') {
      this.#prepared.add(stepId)
      if (this.#prepared.size === this.#steps.length) {
        this.#status = 'committing'
        for (const s of this.#steps) {
          emit.push({ effectId: s.commitEffectId, targetLogId: s.targetLogId, action: 'commit' })
        }
      }
    } else if (kind === 'failed' && this.#status === 'preparing') {
      this.#failed.add(stepId)
      this.#status = 'compensating'
      for (const s of this.#steps) {
        if (this.#prepared.has(s.stepId)) {
          emit.push({ effectId: s.compensateEffectId, targetLogId: s.targetLogId, action: 'compensate' })
        }
      }
      if (emit.length === 0) this.#status = 'compensated'
    } else if (kind === 'committed' && this.#status === 'committing') {
      this.#committed.add(stepId)
      if (this.#committed.size === this.#steps.length) this.#status = 'completed'
    } else if (kind === 'compensated' && this.#status === 'compensating') {
      this.#compensated.add(stepId)
      const needed = this.#steps.filter(s => this.#prepared.has(s.stepId)).length
      if (this.#compensated.size >= needed) this.#status = 'compensated'
    }

    return { status: this.#status, emitEffects: emit }
  }
}
