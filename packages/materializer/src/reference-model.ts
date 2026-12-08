/** Independent restricted reference model for differential tests; never a production executor. */
import { checkSealsMonotonicity, isControlTopic, type JsonValue, type OperationVisibility } from '@chronolog/protocol'
import { isParanoidAdmissionMode } from './kernel-seals.js'
import { computeFrozenTopicsPure } from './topic-constraints.js'
import type { KernelTraceEvent } from './kernel-trace.js'

export interface ReferenceKernelState {
  readonly privateLog: boolean
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly appliedOpIds: readonly string[]
}

export interface ReferenceKernelUpdate {
  readonly topic: string
  readonly input: JsonValue
}

export interface ReferenceKernelOperation {
  readonly opId: string
  readonly author: string
  readonly authorTimestampMs: number
  readonly visibility: OperationVisibility
  readonly updates: readonly ReferenceKernelUpdate[]
}

export type ReferenceReducerInvoke = (
  topic: string,
  state: JsonValue | undefined,
  input: JsonValue,
  workingTopics: Readonly<Record<string, JsonValue>>,
  op: ReferenceKernelOperation,
) => { readonly ok: true; readonly state: JsonValue } | { readonly ok: false; readonly code: string }


export type ReferenceStepResult =
  | { readonly outcome: 'accepted'; readonly state: ReferenceKernelState; readonly trace: KernelTraceEvent }
  | { readonly outcome: 'rejected'; readonly code: string; readonly state: ReferenceKernelState; readonly trace: KernelTraceEvent }

/**
 * Restricted reference model for partition, seal, freeze and rollback properties.
 * Production execution, including interpretation, retries and metering, lives in TopicKernel.
 *
 * Enforces:
 * 1. Idempotency (`opId` never applied twice),
 * 2. Strict two-way partition contract on `privateLog: true` (`$*` public-only, app encrypted-only),
 * 3. Pre-execution verification freeze guard (`verification_refuted`),
 * 4. Immediate in-loop `$seals` monotonicity (zero speculative weakening in multi-update ops),
 * 5. Atomic rollback on any rejection (state is returned completely unchanged).
 */
//@ requires true
//@ ensures res.outcome === 'rejected' => res.state === state
export function stepReferenceOperation(
  state: ReferenceKernelState,
  op: ReferenceKernelOperation,
  invokeReducer: ReferenceReducerInvoke,
): ReferenceStepResult {
  const paranoidBefore = isParanoidAdmissionMode(state.topics.$admission)
  const frozenBefore = computeFrozenTopicsPure(state.topics)
  const touchedTopics = op.updates.map(u => u.topic)

  if (state.appliedOpIds.includes(op.opId)) {
    return {
      outcome: 'rejected',
      code: 'duplicate_op',
      state,
      trace: { action: 'apply-rejected', opId: op.opId, visibility: op.visibility, topics: touchedTopics, code: 'duplicate_op', paranoid: paranoidBefore, frozenTopics: frozenBefore },
    }
  }

  // Strict two-way partition contract on private logs
  if (state.privateLog) {
    for (const u of op.updates) {
      const ctrl = isControlTopic(u.topic)
      if (op.visibility === 'public' && !ctrl) {
        return {
          outcome: 'rejected',
          code: 'partition:public_app_write_forbidden',
          state,
          trace: { action: 'apply-rejected', opId: op.opId, visibility: op.visibility, topics: touchedTopics, code: 'partition:public_app_write_forbidden', paranoid: paranoidBefore, frozenTopics: frozenBefore },
        }
      }
      if (op.visibility === 'encrypted' && ctrl) {
        return {
          outcome: 'rejected',
          code: 'partition:encrypted_control_write_forbidden',
          state,
          trace: { action: 'apply-rejected', opId: op.opId, visibility: op.visibility, topics: touchedTopics, code: 'partition:encrypted_control_write_forbidden', paranoid: paranoidBefore, frozenTopics: frozenBefore },
        }
      }
    }
  }

  // Check pre-execution freeze on every non-control topic touched by this op
  const frozenSet = new Set(frozenBefore)
  for (const u of op.updates) {
    if (!isControlTopic(u.topic) && frozenSet.has(u.topic)) {
      return {
        outcome: 'rejected',
        code: 'verification_refuted',
        state,
        trace: { action: 'refutation-frozen', opId: op.opId, visibility: op.visibility, topics: touchedTopics, code: 'verification_refuted', paranoid: paranoidBefore, frozenTopics: frozenBefore },
      }
    }
  }

  // Execute updates sequentially with immediate in-loop `$seals` monotonicity & atomic rollback
  const working: Record<string, JsonValue> = { ...state.topics }
  let sealTouched = false
  for (const u of op.updates) {
    const beforeSeals = working.$seals
    const res = invokeReducer(u.topic, working[u.topic], u.input, working, op)
    if (!res.ok) {
      return {
        outcome: 'rejected',
        code: res.code,
        state,
        trace: { action: 'apply-rejected', opId: op.opId, visibility: op.visibility, topics: touchedTopics, code: res.code, paranoid: paranoidBefore, frozenTopics: frozenBefore },
      }
    }
    working[u.topic] = res.state
    if (u.topic === '$seals') {
      sealTouched = true
      const mono = checkSealsMonotonicity(beforeSeals, working.$seals, working.$builders)
      if (!mono.ok) {
        return {
          outcome: 'rejected',
          code: mono.code,
          state,
          trace: { action: 'apply-rejected', opId: op.opId, visibility: op.visibility, topics: touchedTopics, code: mono.code, paranoid: paranoidBefore, frozenTopics: frozenBefore },
        }
      }
    }
  }

  const nextState: ReferenceKernelState = {
    privateLog: state.privateLog,
    topics: working,
    appliedOpIds: [...state.appliedOpIds, op.opId],
  }
  const paranoidAfter = isParanoidAdmissionMode(working.$admission)
  const frozenAfter = computeFrozenTopicsPure(working)
  return {
    outcome: 'accepted',
    state: nextState,
    trace: {
      action: sealTouched ? 'seal-updated' : 'apply-accepted',
      opId: op.opId,
      visibility: op.visibility,
      topics: touchedTopics,
      paranoid: paranoidAfter,
      frozenTopics: frozenAfter,
    },
  }
}

export { computeFrozenTopicsPure } from './topic-constraints.js'
export type { KernelTraceEvent } from './kernel-trace.js'
