import {
  checkSealsMonotonicity,
  isControlTopic,
  normalizeBuildersState,
  normalizeSealsState,
  effectiveNormalizedRefutation,
  type JsonValue,
  type NormalizedSpecSeal,
  type OperationVisibility,
} from '@chronolog/protocol'

export interface SyncKernelState {
  readonly privateLog: boolean
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly appliedOpIds: readonly string[]
}

export interface SyncKernelUpdate {
  readonly topic: string
  readonly input: JsonValue
}

export interface SyncKernelOp {
  readonly opId: string
  readonly author: string
  readonly authorTimestampMs: number
  readonly visibility: OperationVisibility
  readonly updates: readonly SyncKernelUpdate[]
}

export type SyncReducerInvoke = (
  topic: string,
  state: JsonValue | undefined,
  input: JsonValue,
  workingTopics: Readonly<Record<string, JsonValue>>,
  op: SyncKernelOp,
) => { readonly ok: true; readonly state: JsonValue } | { readonly ok: false; readonly code: string }

export interface KernelTraceEvent {
  readonly action: 'apply-accepted' | 'apply-rejected' | 'seal-updated' | 'refutation-frozen'
  readonly opId: string
  readonly visibility: OperationVisibility
  readonly topics: readonly string[]
  readonly code?: string
  readonly paranoid: boolean
  readonly frozenTopics: readonly string[]
}

export type SyncStepResult =
  | { readonly outcome: 'accepted'; readonly state: SyncKernelState; readonly trace: KernelTraceEvent }
  | { readonly outcome: 'rejected'; readonly code: string; readonly state: SyncKernelState; readonly trace: KernelTraceEvent }

function isParanoid(admission: JsonValue | undefined): boolean {
  return admission !== null && admission !== undefined && typeof admission === 'object' && !Array.isArray(admission) &&
    (admission as Readonly<Record<string, JsonValue>>).mode === 'paranoid'
}

function countPinnedNormalizedVotes(
  votes: Readonly<Record<string, string>>,
  target: string | null,
  pinned: ReadonlySet<string>,
): number {
  if (target === null) return 0
  let agree = 0
  for (const [voter, out] of Object.entries(votes)) {
    if (pinned.has(voter) && out === target) agree++
  }
  return agree
}

function challengeRefutesSeal(
  ch: ReturnType<typeof normalizeBuildersState>['challenges'][string],
  seal: NormalizedSpecSeal,
  expectedFaultEngine?: string,
): boolean {
  if (seal.governance !== 'sealed') {
    return effectiveNormalizedRefutation(ch) !== null
  }
  const pinned = new Set(seal.verifierKeys ?? [])
  const threshold = seal.threshold ?? 1
  const faultEngine = expectedFaultEngine === undefined ? seal.engineRef : expectedFaultEngine
  let active = false
  for (const r of ch.rounds) {
    if (r.status === 'claim-refuted' || r.status === 'both-refuted') {
      if (countPinnedNormalizedVotes(r.votes, r.resolvedOutput, pinned) >= threshold) active = true
    } else if (r.status === 'claim-upheld') {
      if (countPinnedNormalizedVotes(r.votes, ch.claimedOutput, pinned) >= threshold) active = false
    }
  }
  const hasProof = ch.proof !== null
  if (ch.status === 'claim-refuted' || ch.status === 'both-refuted') {
    if (hasProof || countPinnedNormalizedVotes(ch.votes, ch.resolvedOutput, pinned) >= threshold) active = true
  } else if (ch.status === 'claim-upheld') {
    if (hasProof || countPinnedNormalizedVotes(ch.votes, ch.claimedOutput, pinned) >= threshold) active = false
  } else if (ch.status === 'faulted') {
    if (faultEngine.length > 0 && ch.fault === faultEngine) active = false
  }
  return active
}

/** Compute the sorted set of currently frozen topic names purely from topic state. */
//@ requires true
export function computeFrozenTopicsPure(topics: Readonly<Record<string, JsonValue>>): readonly string[] {
  const seals = normalizeSealsState(topics.$seals)
  const builders = normalizeBuildersState(topics.$builders)
  const paranoid = isParanoid(topics.$admission)
  const reducersRaw = topics.$reducers
  const reducersObj = (reducersRaw !== null && reducersRaw !== undefined && typeof reducersRaw === 'object' && !Array.isArray(reducersRaw))
    ? reducersRaw as Readonly<Record<string, JsonValue>>
    : undefined
  const topicBindings = reducersObj?.topics
  const importsMap = (reducersObj?.imports !== null && reducersObj?.imports !== undefined && typeof reducersObj?.imports === 'object' && !Array.isArray(reducersObj?.imports))
    ? reducersObj.imports as Readonly<Record<string, JsonValue>>
    : {}
  if (topicBindings === null || topicBindings === undefined || typeof topicBindings !== 'object' || Array.isArray(topicBindings)) {
    return []
  }
  const frozen = new Set<string>()
  for (const [topic, topicSpecs] of Object.entries(seals.specs)) {
    const binding = (topicBindings as Readonly<Record<string, JsonValue>>)[topic]
    if (binding === null || binding === undefined || typeof binding !== 'object' || Array.isArray(binding)) continue
    const bObj = binding as Readonly<Record<string, JsonValue>>
    const verifs = bObj.verifications
    const buildDrv = typeof bObj.derivation === 'string' ? bObj.derivation : null
    const rawMod = typeof bObj.module === 'string' ? bObj.module : null
    const aliasedVal = rawMod !== null ? importsMap[rawMod] : undefined
    const aliasedMod = typeof aliasedVal === 'string' ? aliasedVal : rawMod
    for (const [specId, seal] of Object.entries(topicSpecs)) {
      if (seal.onRefuted !== 'freeze' && !paranoid) continue
      if (verifs !== null && verifs !== undefined && typeof verifs === 'object' && !Array.isArray(verifs)) {
        const vref = (verifs as Readonly<Record<string, JsonValue>>)[specId]
        if (vref !== null && vref !== undefined && typeof vref === 'object' && !Array.isArray(vref)) {
          const drvRef = (vref as Readonly<Record<string, JsonValue>>).drvRef
          const outputRef = (vref as Readonly<Record<string, JsonValue>>).outputRef
          for (const ch of Object.values(builders.challenges)) {
            if (ch.drvRef === drvRef && ch.claimedOutput === outputRef && challengeRefutesSeal(ch, seal)) {
              frozen.add(topic)
            }
          }
        }
      }
      if (seal.kind === 'lean-cert' && buildDrv !== null && aliasedMod !== null) {
        const buildFaultEngine = seal.buildEngineRef ?? ''
        for (const ch of Object.values(builders.challenges)) {
          if (ch.drvRef === buildDrv && ch.claimedOutput === aliasedMod && challengeRefutesSeal(ch, seal, buildFaultEngine)) {
            frozen.add(topic)
          }
        }
      }
    }
  }
  return [...frozen].sort()
}

/**
 * Pure, synchronous, zero-I/O transition core of Chronolog's `TopicKernel`.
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
export function stepOperationCore(
  state: SyncKernelState,
  op: SyncKernelOp,
  invokeReducer: SyncReducerInvoke,
): SyncStepResult {
  const paranoidBefore = isParanoid(state.topics.$admission)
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

  const nextState: SyncKernelState = {
    privateLog: state.privateLog,
    topics: working,
    appliedOpIds: [...state.appliedOpIds, op.opId],
  }
  const paranoidAfter = isParanoid(working.$admission)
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
