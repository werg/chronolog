import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { consensusContractId, normalizeConsensusContract, normalizeSettlementDelta, normalizeSettlementStatement, settlementScopesEqual, settlementStatementId,
  type ConsensusContract, type InputSettlementFrontier, type SettlementInput, type SettlementStatement } from '@chronolog/authority/settlement'
import type { ContentAddressedStore } from '@chronolog/records'

export interface SessionConsensusState { readonly contract: ConsensusContract; readonly frontier: InputSettlementFrontier | null; readonly ready: boolean }
export type PrepareSettlementResult = { readonly kind: 'prepared'; readonly statement: SettlementStatement }
  | { readonly kind: 'pending' | 'unsupported'; readonly reason: string }
export type ValidateSettlementResult = { readonly kind: 'ready' } | { readonly kind: 'missing'; readonly requirements: readonly string[] }
  | { readonly kind: 'invalid' | 'unsupported'; readonly reason: string }
interface SettlementOwner {
  readonly logId: string
  readonly cas: ContentAddressedStore
  readonly current: () => SessionConsensusState | null
  readonly inputs: () => readonly SettlementInput[]
  readonly contains: (input: SettlementInput) => boolean
  readonly held: (input: SettlementInput) => boolean
  readonly accepted: (id: string) => boolean
  readonly readiness: (contract: ConsensusContract, statement: SettlementStatement, proof: JsonValue, delta: readonly SettlementInput[]) => Promise<boolean>
}
export async function prepareSessionSettlement(owner: SettlementOwner, options: {
  readonly throughMs: number | bigint; readonly next?: ConsensusContract; readonly context?: JsonValue
}): Promise<PrepareSettlementResult> {
  const state = owner.current()
  if (state === null) return { kind: 'unsupported', reason: 'NO_CONSENSUS_CONTRACT' }
  if (!state.ready) return { kind: 'pending', reason: 'SETTLEMENT_FRONTIER_UNAVAILABLE' }
  const throughMs = Number(options.throughMs)
  if (!Number.isSafeInteger(throughMs) || throughMs < 0 || throughMs < (state.frontier?.statement.throughMs ?? 0)) throw new Error('SETTLEMENT_BOUNDARY_INVALID')
  const next = options.next === undefined ? null : normalizeConsensusContract(options.next)
  if (next !== null && (next.epoch !== state.contract.epoch + 1 || !settlementScopesEqual(next.scope, state.contract.scope))) throw new Error('SETTLEMENT_SUCCESSOR_INVALID')
  const inputs = owner.inputs().filter(input => !owner.contains(input)).sort((a, b) => {
    const aKey = a.kind + ':' + a.id, bKey = b.kind + ':' + b.id
    return aKey < bKey ? -1 : aKey > bKey ? 1 : 0
  })
  if (inputs.length > 65_536) return { kind: 'unsupported', reason: 'SETTLEMENT_DELTA_INPUT_BUDGET' }
  const delta = normalizeSettlementDelta({ format: 'chronolog-settlement-delta/v1', inputs })
  const bytes = utf8(canonicalJson(delta as unknown as JsonValue, { maxBytes: 8 * 1024 * 1024, maxNodes: 262_144, maxDepth: 8 }))
  const hash = await owner.cas.put(bytes, [], 'public')
  return { kind: 'prepared', statement: { format: 'chronolog-input-settlement/v1', logId: owner.logId,
    contract: consensusContractId(state.contract), epoch: state.contract.epoch, height: (state.frontier?.statement.height ?? 0) + 1,
    predecessor: state.frontier?.id ?? null, throughMs, delta: 'cas:sha256-' + hash, next, context: options.context ?? null } }
}
export async function validateSessionSettlement(owner: SettlementOwner, raw: SettlementStatement, readiness?: JsonValue): Promise<ValidateSettlementResult> {
  try {
    const statement = normalizeSettlementStatement(raw), current = owner.current()
    if (current === null) return { kind: 'unsupported', reason: 'NO_CONSENSUS_CONTRACT' }
    if (!current.ready) return { kind: 'missing', requirements: ['settlement/frontier'] }
    if (owner.accepted(settlementStatementId(statement))) return { kind: 'ready' }
    if (statement.logId !== owner.logId || statement.contract !== consensusContractId(current.contract) || statement.epoch !== current.contract.epoch ||
        statement.height !== (current.frontier?.statement.height ?? 0) + 1 || statement.predecessor !== (current.frontier?.id ?? null) ||
        statement.throughMs < (current.frontier?.statement.throughMs ?? 0) || statement.next !== null && !settlementScopesEqual(statement.next.scope, current.contract.scope)) return { kind: 'invalid', reason: 'SETTLEMENT_FRONTIER_MISMATCH' }
    const hash = statement.delta.slice(11), node = await owner.cas.get(hash, 'public')
    if (node === null) return { kind: 'missing', requirements: ['cas/' + hash] }
    const delta = normalizeSettlementDelta(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(node.bytes)))
    const missing = delta.inputs.filter(input => !owner.held(input)).map(input => input.kind + '/' + input.id)
    if (missing.length > 0) return { kind: 'missing', requirements: missing }
    if (statement.next !== null && readiness !== undefined && !await owner.readiness(statement.next, statement, readiness, delta.inputs)) return { kind: 'invalid', reason: 'SETTLEMENT_READINESS_REQUIRED' }
    return { kind: 'ready' }
  } catch (error) { return { kind: 'invalid', reason: error instanceof Error ? error.message : String(error) } }
}
