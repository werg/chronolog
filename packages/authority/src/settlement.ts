import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, signMLDSA65, type JsonValue, type SigningPrivateKey } from '@chronolog/protocol'

/** Partition-scoped settlement domain: whole log, public control, one encrypted key group, or a disjoint public topic set. */
export type SettlementScope =
  | 'public'
  | 'log'
  | { readonly kind: 'group'; readonly group: string }
  | { readonly kind: 'topics'; readonly topics: readonly string[] }

/** A sovereign verifier pinned by genesis or the preceding certified epoch transition. */
export interface ConsensusContract {
  readonly format: 'chronolog-consensus-contract/v1'
  readonly epoch: number
  readonly scope: SettlementScope
  readonly verifier: { readonly module: string; readonly export: string }
  readonly config: JsonValue
}
export interface SettlementInput { readonly kind: 'operation' | 'envelope'; readonly id: string }
export interface SettlementDelta { readonly format: 'chronolog-settlement-delta/v1'; readonly inputs: readonly SettlementInput[] }
export interface SettlementStatement {
  readonly format: 'chronolog-input-settlement/v1'
  readonly logId: string
  readonly contract: string
  readonly epoch: number
  readonly height: number
  readonly predecessor: string | null
  /** Inclusive authored time. The preceding boundary is exclusive. Receipt inclusion is separate. */
  readonly throughMs: number
  readonly delta: string
  readonly next: ConsensusContract | null
  /** Verifier-owned read challenges, governance intentions or application claims. */
  readonly context: JsonValue
}
export interface SettlementProof { readonly commit: JsonValue; readonly readiness: JsonValue | null }
export interface InputSettlementFrontier {
  readonly id: string
  readonly statement: SettlementStatement
  readonly activeContract: ConsensusContract
}
export interface SettlementOperation {
  readonly opId: string
  readonly authorTimestampMs: bigint
  readonly visibility: 'public' | 'encrypted'
  readonly group?: string
  readonly topics?: readonly string[]
  readonly envelopeDigests?: readonly string[]
}
/** An immutable evaluated input cut. Its methods contain no application computation claim. */
export interface InputSettlement {
  readonly frontier: InputSettlementFrontier
  readonly scope: SettlementScope
  classify(operation: SettlementOperation): 'included' | 'excluded' | 'open'
  contains(input: SettlementInput): boolean
  extends(frontierId: string): boolean
  /** Receipt deltas after an accepted ancestor, oldest first; no computation or history replay. */
  inputsSince(ancestorId?: string): Iterable<SettlementInput>
  /** Height-ordered receipt batches after an accepted ancestor, oldest first (for append-only SMR interpretation). */
  batchesSince?(ancestorId?: string): Iterable<{ readonly height: number; readonly inputs: readonly SettlementInput[] }>
}
export const SETTLEMENT_CANONICAL_LIMITS = Object.freeze({ maxBytes: 2 * 1024 * 1024, maxNodes: 65_536, maxDepth: 32 })
const canonical = (value: JsonValue) => canonicalJson(value, SETTLEMENT_CANONICAL_LIMITS)
const hash = (value: unknown) => bytesToHex(sha256Sync(utf8(canonical(value as JsonValue))))
const ref = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value)
const TOPIC_NAME = /^[A-Za-z0-9_./-]{1,256}$/u
const object = (value: unknown): Record<string, unknown> => {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('SETTLEMENT_OBJECT_INVALID')
  return value as Record<string, unknown>
}
function keys(value: Record<string, unknown>, expected: readonly string[]): void {
  if (Object.keys(value).length !== expected.length || expected.some(key => !Object.hasOwn(value, key))) throw new Error('SETTLEMENT_FIELDS_INVALID')
}
const integer = (value: unknown, minimum = 0): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum
export function normalizeSettlementScope(raw: unknown): SettlementScope {
  if (raw === 'public' || raw === 'log') return raw
  const value = object(raw)
  if (value.kind === 'group') {
    keys(value, ['kind', 'group'])
    if (typeof value.group !== 'string' || (value.group !== 'default' && !ref(value.group))) throw new Error('CONSENSUS_SCOPE_INVALID')
    return { kind: 'group', group: value.group }
  }
  if (value.kind === 'topics') {
    keys(value, ['kind', 'topics'])
    if (!Array.isArray(value.topics) || value.topics.length < 1 || value.topics.length > 16) throw new Error('CONSENSUS_SCOPE_INVALID')
    const topics: string[] = []
    for (const item of value.topics) {
      if (typeof item !== 'string' || item.startsWith('$') || !TOPIC_NAME.test(item)) throw new Error('CONSENSUS_SCOPE_INVALID')
      topics.push(item)
    }
    topics.sort((a, b) => a < b ? -1 : a > b ? 1 : 0)
    for (let i = 1; i < topics.length; i++) if (topics[i] === topics[i - 1]) throw new Error('CONSENSUS_SCOPE_INVALID')
    return { kind: 'topics', topics }
  }
  throw new Error('CONSENSUS_SCOPE_INVALID')
}
export function settlementScopeKey(scope: SettlementScope): string {
  if (scope === 'public' || scope === 'log') return scope
  return scope.kind === 'group' ? `group:${scope.group}` : `topics:${scope.topics.join(',')}`
}
export function settlementScopesEqual(a: SettlementScope, b: SettlementScope): boolean {
  return settlementScopeKey(a) === settlementScopeKey(b)
}
export function settlementScopesOverlap(a: SettlementScope, b: SettlementScope): boolean {
  if (a === 'log' || b === 'log') return true
  if (a === 'public' || b === 'public') return a === b
  if (a.kind !== b.kind) return true
  if (a.kind === 'group' && b.kind === 'group') return a.group === b.group
  if (a.kind === 'topics' && b.kind === 'topics') {
    const set = new Set(a.topics)
    return b.topics.some(topic => set.has(topic))
  }
  return true
}
export function settlementOperationInScope(scope: SettlementScope, operation: SettlementOperation): boolean {
  if (scope === 'log') return true
  if (scope === 'public') return operation.visibility === 'public'
  if (scope.kind === 'group') return operation.visibility === 'public' || operation.group === scope.group
  if (operation.visibility !== 'public') return false
  if (operation.topics === undefined || operation.topics.length === 0) return true
  return operation.topics.some(topic => topic.startsWith('$') || scope.topics.includes(topic))
}
export function normalizeConsensusContract(raw: unknown): ConsensusContract {
  const value = object(raw); keys(value, ['format', 'epoch', 'scope', 'verifier', 'config'])
  const verifier = object(value.verifier); keys(verifier, ['module', 'export'])
  if (value.format !== 'chronolog-consensus-contract/v1' || !integer(value.epoch) ||
      typeof verifier.module !== 'string' ||
      !/^cas:sha256-[0-9a-f]{64}$/u.test(verifier.module) || typeof verifier.export !== 'string' ||
      !/^[A-Za-z_$][A-Za-z0-9_$]{0,127}$/u.test(verifier.export)) throw new Error('CONSENSUS_CONTRACT_INVALID')
  let scope: SettlementScope
  try { scope = normalizeSettlementScope(value.scope) } catch { throw new Error('CONSENSUS_CONTRACT_INVALID') }
  // Own the canonical data; the configuration cannot mutate after its identity is checked.
  const config = JSON.parse(canonical(value.config as JsonValue)) as JsonValue
  return { format: value.format, epoch: value.epoch, scope, verifier: { module: verifier.module, export: verifier.export }, config }
}
const contractIdMemo = new WeakMap<ConsensusContract, string>()
export function consensusContractId(value: ConsensusContract): string {
  if (Object.isFrozen(value)) {
    const hit = contractIdMemo.get(value)
    if (hit !== undefined) return hit
    const id = hash(['chronolog/consensus-contract/v1', normalizeConsensusContract(value)])
    contractIdMemo.set(value, id)
    return id
  }
  return hash(['chronolog/consensus-contract/v1', normalizeConsensusContract(value)])
}
export function normalizeSettlementStatement(raw: unknown): SettlementStatement {
  const value = object(raw); keys(value, ['format', 'logId', 'contract', 'epoch', 'height', 'predecessor', 'throughMs', 'delta', 'next', 'context'])
  if (value.format !== 'chronolog-input-settlement/v1' || !ref(value.logId) || !ref(value.contract) ||
      !integer(value.epoch) || !integer(value.height, 1) || !(value.predecessor === null || ref(value.predecessor)) ||
      !integer(value.throughMs) || typeof value.delta !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(value.delta)) throw new Error('SETTLEMENT_STATEMENT_INVALID')
  const next = value.next === null ? null : normalizeConsensusContract(value.next)
  if (next !== null && next.epoch !== value.epoch + 1) throw new Error('SETTLEMENT_EPOCH_INVALID')
  return { format: value.format, logId: value.logId, contract: value.contract, epoch: value.epoch, height: value.height,
    predecessor: value.predecessor, throughMs: value.throughMs, delta: value.delta, next,
    context: JSON.parse(canonical(value.context as JsonValue)) as JsonValue }
}
export function normalizeSettlementDelta(raw: unknown): SettlementDelta {
  const value = object(raw); keys(value, ['format', 'inputs'])
  if (value.format !== 'chronolog-settlement-delta/v1' || !Array.isArray(value.inputs) || value.inputs.length > 65_536) throw new Error('SETTLEMENT_DELTA_INVALID')
  let previous = ''
  const inputs = (value.inputs as readonly unknown[]).map((raw): SettlementInput => {
    const item = object(raw); keys(item, ['kind', 'id'])
    if ((item.kind !== 'operation' && item.kind !== 'envelope') || !ref(item.id)) throw new Error('SETTLEMENT_INPUT_INVALID')
    const key = item.kind + ':' + item.id
    if (key <= previous) throw new Error('SETTLEMENT_INPUT_ORDER_INVALID')
    previous = key
    return { kind: item.kind, id: item.id }
  })
  return { format: value.format, inputs }
}
const statementIdMemo = new WeakMap<SettlementStatement, string>()
export function settlementStatementId(value: SettlementStatement): string {
  if (Object.isFrozen(value)) {
    const hit = statementIdMemo.get(value)
    if (hit !== undefined) return hit
    const id = hash(['chronolog/input-settlement/v1', normalizeSettlementStatement(value)])
    statementIdMemo.set(value, id)
    return id
  }
  return hash(['chronolog/input-settlement/v1', normalizeSettlementStatement(value)])
}
export function settlementSigningMessage(statement: SettlementStatement, phase: 'commit' | 'readiness' = 'commit'): string {
  return canonical(['chronolog/input-settlement-signature/v1', phase, normalizeSettlementStatement(statement)] as unknown as JsonValue)
}
export async function signSettlementStatement(statement: SettlementStatement, key: SigningPrivateKey, phase: 'commit' | 'readiness' = 'commit'): Promise<{ readonly signer: string; readonly signature: string }> {
  return { signer: bytesToHex(key.publicKey()), signature: bytesToHex(await signMLDSA65(key, utf8(settlementSigningMessage(statement, phase)))) }
}
