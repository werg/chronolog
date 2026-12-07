import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { consensusContractId, normalizeConsensusContract, normalizeSettlementDelta, normalizeSettlementStatement, operationInPartition, partitionsEqual, settlementStatementId,
  SETTLEMENT_CANONICAL_LIMITS, type ConsensusContract, type InputSettlement, type InputSettlementFrontier, type SettlementInput, type SettlementOperation, type Partition, type SettlementStatement } from '@chronolog/authority/settlement'
import type { RawAdmissionEvaluation } from '@chronolog/authority'
import type { ContentAddressedStore } from '@chronolog/records'
import { MissingDependencyError } from './sandbox-errors.js'

/** Optional height-stratified takeover fence & authority metadata attached to settlement evidence. */
export interface SettlementTakeoverEvidence {
  readonly kind: 'governed' | 'timed'
  readonly anchorHeight: number
  readonly preTakeoverEpoch: number
  readonly newEpoch: number
  readonly recoveryFence: number
  readonly committeeFinality?: boolean
}

interface Accepted {
  readonly frontier: InputSettlementFrontier
  readonly delta: readonly SettlementInput[]
  readonly parent: Accepted | null
}
interface Verification { readonly index: number; readonly accepted: Accepted }
export type SettlementProgram = (contract: ConsensusContract, statement: SettlementStatement, proof: JsonValue,
  phase: 'commit' | 'readiness', previous: InputSettlementFrontier | null, delta: readonly SettlementInput[]) => Promise<boolean>
const keyOf = (input: SettlementInput) => input.kind + ':' + input.id
function freeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') { for (const child of Object.values(value)) freeze(child); Object.freeze(value) }
  return value
}
const decoder = new TextDecoder('utf-8', { fatal: true })

function coverage(accepted: Accepted, scope: Partition, inputs: ReadonlyMap<string, number>, intervals: readonly { readonly height: number; readonly through: bigint }[], ancestors: ReadonlySet<string>): InputSettlement {
  const intervalCount = intervals.length, height = accepted.frontier.statement.height
  return Object.freeze({ frontier: accepted.frontier, partition: scope,
    *inputsSince(ancestorId?: string): Iterable<SettlementInput> {
      const suffix: Accepted[] = []
      let cursor: Accepted | null = accepted
      while (cursor !== null && cursor.frontier.id !== ancestorId) { suffix.push(cursor); cursor = cursor.parent }
      if (ancestorId !== undefined && cursor === null) throw new Error('SETTLEMENT_ANCESTOR_UNKNOWN')
      for (let index = suffix.length - 1; index >= 0; index--) yield* suffix[index]!.delta
    },
    *batchesSince(ancestorId?: string): Iterable<{ readonly height: number; readonly inputs: readonly SettlementInput[] }> {
      const suffix: Accepted[] = []
      let cursor: Accepted | null = accepted
      while (cursor !== null && cursor.frontier.id !== ancestorId) { suffix.push(cursor); cursor = cursor.parent }
      if (ancestorId !== undefined && cursor === null) throw new Error('SETTLEMENT_ANCESTOR_UNKNOWN')
      for (let index = suffix.length - 1; index >= 0; index--) {
        const item = suffix[index]!
        yield { height: item.frontier.statement.height, inputs: item.delta }
      }
    },
    contains: (input: SettlementInput) => (inputs.get(keyOf(input)) ?? Infinity) <= height,
    extends: (id: string) => ancestors.has(id),
    classify(operation: SettlementOperation): 'included' | 'excluded' | 'open' {
      if (!operationInPartition(scope, operation)) return 'open'
      let low = 0, high = intervalCount
      while (low < high) { const mid = (low + high) >>> 1; if (intervals[mid]!.through < operation.authorTimestampMs) low = mid + 1; else high = mid }
      if (low === intervalCount) return 'open'
      const interval = intervals[low]
      if (interval === undefined) return 'open'
      const limit = interval.height
      const opHeight = inputs.get('operation:' + operation.opId)
      if (opHeight !== undefined && opHeight <= limit) return 'included'
      const digests = operation.envelopeDigests
      if (digests !== undefined) {
        for (let i = 0; i < digests.length; i++) {
          const envHeight = inputs.get('envelope:' + digests[i]!)
          if (envHeight !== undefined && envHeight <= limit) return 'included'
        }
      }
      return 'excluded'
    },
  })
}
/** One incremental certificate cache behind the existing on-log admission evaluator. */
export class SettlementAdmission {
  readonly #initial: ConsensusContract
  readonly #initialId: string
  readonly #cas: ContentAddressedStore
  readonly #run: SettlementProgram
  readonly #logId: string
  readonly #accepted = new Map<string, Accepted>()
  readonly #checked = new Set<string>()
  readonly #missing = new Set<string>()
  #projection: { head: Accepted; inputs: Map<string, number>; intervals: { height: number; through: bigint }[]; ancestors: Set<string> } | null = null
  get missing(): readonly string[] { return [...this.#missing] }
  #coverage(accepted: Accepted): InputSettlement {
    const suffix: Accepted[] = []
    let cursor: Accepted | null = accepted
    while (cursor !== null && cursor !== this.#projection?.head) { suffix.push(cursor); cursor = cursor.parent }
    const projection = cursor === null || this.#projection === null
      ? { head: accepted, inputs: new Map<string, number>(), intervals: [] as { height: number; through: bigint }[], ancestors: new Set<string>() }
      : this.#projection
    for (const item of suffix.reverse()) {
      for (const input of item.delta) if (!projection.inputs.has(keyOf(input))) projection.inputs.set(keyOf(input), item.frontier.statement.height)
      projection.intervals.push({ height: item.frontier.statement.height, through: BigInt(item.frontier.statement.throughMs) })
      projection.ancestors.add(item.frontier.id)
    }
    projection.head = accepted; this.#projection = projection
    // Later append-only entries cannot change a captured prefix: lookups are bounded by height.
    return coverage(accepted, this.#initial.partition, projection.inputs, projection.intervals, new Set(projection.ancestors))
  }
  constructor(options: { readonly initial: ConsensusContract; readonly logId: string; readonly cas: ContentAddressedStore; readonly run: SettlementProgram }) {
    this.#initial = freeze(normalizeConsensusContract(options.initial))
    this.#initialId = consensusContractId(this.#initial)
    if (this.#initial.epoch !== 0) throw new Error('CONSENSUS_INITIAL_EPOCH_INVALID')
    this.#cas = options.cas; this.#run = options.run; this.#logId = options.logId
  }
  async evaluate(evidence: readonly unknown[], publicOps: readonly SettlementOperation[]): Promise<{
    readonly raw: RawAdmissionEvaluation
    readonly settlement: InputSettlement | null
  }> {
    this.#missing.clear()
    const candidates: { index: number; id: string; statement: SettlementStatement; proof: { commit: JsonValue; readiness: JsonValue | null }; identity: string }[] = []
    for (const [index, raw] of evidence.entries()) {
      if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) continue
      const item = raw as Readonly<Record<string, unknown>>
      if (item.kind !== 'settlement') continue
      try {
        const statement = normalizeSettlementStatement(item.payload)
        if (statement.logId !== this.#logId || item.data === null || typeof item.data !== 'object' || Array.isArray(item.data)) continue
        const data = item.data as Readonly<Record<string, JsonValue>>
        if (Object.keys(data).length !== 2 || data.commit === undefined || data.readiness === undefined) continue
        const proof = { commit: data.commit, readiness: data.readiness }
        const identity = bytesToHex(sha256Sync(utf8(canonicalJson([statement, proof] as unknown as JsonValue, { ...SETTLEMENT_CANONICAL_LIMITS, maxBytes: 8 * 1024 * 1024 }))))
        candidates.push({ index, id: settlementStatementId(statement), statement, proof, identity })
      } catch { /* malformed evidence is not an authority */ }
    }
    candidates.sort((a, b) => a.statement.height !== b.statement.height ? a.statement.height - b.statement.height : a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
    const verified: Verification[] = []
    for (const candidate of candidates) {
      const { statement, proof, index, identity, id } = candidate
      const parent = statement.predecessor === null ? null : this.#accepted.get(statement.predecessor)
      if (parent === undefined) continue
      const contract = parent?.frontier.activeContract ?? this.#initial
      if (statement.contract !== consensusContractId(contract) || statement.epoch < contract.epoch ||
          (statement.epoch > contract.epoch && (statement.next === null || statement.next.epoch !== statement.epoch)) ||
          statement.height !== (parent?.frontier.statement.height ?? 0) + 1 ||
          statement.throughMs < (parent?.frontier.statement.throughMs ?? 0) ||
          (statement.next !== null && !partitionsEqual(statement.next.partition, contract.partition)) ||
          (statement.next === null && proof.readiness !== null)) continue
      let accepted = this.#checked.has(identity) ? this.#accepted.get(id) : undefined
      if (accepted === undefined) {
        const hash = statement.delta.slice(11), node = await this.#cas.get(hash, 'public')
        if (node === null) { this.#missing.add(hash); continue }
        let delta
        try { delta = normalizeSettlementDelta(JSON.parse(decoder.decode(node.bytes))) } catch { continue }
        try {
          if (!await this.#run(contract, statement, proof.commit, 'commit', parent?.frontier ?? null, delta.inputs)) continue
          if (statement.next !== null && (proof.readiness === null || !await this.#run(statement.next, statement, proof.readiness, 'readiness', parent?.frontier ?? null, delta.inputs))) continue
        } catch (error) {
          if (error instanceof MissingDependencyError) { this.#missing.add(error.hash); continue }
          throw error
        }
        const frontier = freeze({ id, statement, activeContract: statement.next ?? contract })
        accepted = { frontier, delta: delta.inputs, parent }
        this.#accepted.set(id, accepted); this.#checked.add(identity)
      }
      verified.push({ index, accepted })
    }
    const children = new Map<string | null, Map<string, Accepted>>()
    const byEpochHeight = new Map<string, Map<string, { readonly index: number; readonly accepted: Accepted }>>()
    for (const { index, accepted } of verified) {
      const predecessor = accepted.frontier.statement.predecessor, siblings = children.get(predecessor) ?? new Map<string, Accepted>()
      siblings.set(accepted.frontier.id, accepted); children.set(predecessor, siblings)
      const ehKey = `${accepted.frontier.statement.contract}:${accepted.frontier.statement.epoch}:${accepted.frontier.statement.height}`
      const bucket = byEpochHeight.get(ehKey) ?? new Map<string, { readonly index: number; readonly accepted: Accepted }>()
      bucket.set(accepted.frontier.id, { index, accepted })
      byEpochHeight.set(ehKey, bucket)
    }

    // Track monotonic recoveryFence, supersession vs same-epoch equivocation, and competing takeovers.
    const supersededEvidenceIndices: number[] = []
    const equivocations: { readonly signer: string; readonly reason: string }[] = []
    let maxRecoveryFence = 0
    for (const { accepted } of verified) {
      const h = accepted.frontier.statement.height
      if (h > maxRecoveryFence && accepted.frontier.statement.next !== null) {
        maxRecoveryFence = h
      }
    }

    // Same-epoch cryptographic equivocation: two distinct settled statements at the exact SAME (contract, epoch, height).
    for (const bucket of byEpochHeight.values()) {
      if (bucket.size > 1) {
        equivocations.push({ signer: 'contract:' + this.#initialId, reason: 'conflicting_settlement_successors' })
      }
    }

    let chosen: Accepted | null = null, equivocated = equivocations.length > 0
    for (;;) {
      const siblings = children.get(chosen?.frontier.id ?? null)
      if (siblings === undefined || siblings.size === 0) break
      if (siblings.size !== 1) {
        // Distinguish same-epoch conflict (equivocation) vs epoch supersession (higher epoch replaces older epoch).
        const values = [...siblings.values()]
        const maxEpoch = Math.max(...values.map(v => v.frontier.statement.epoch))
        const highestEpochSiblings = values.filter(v => v.frontier.statement.epoch === maxEpoch)
        const minEpoch = Math.min(...values.map(v => v.frontier.statement.epoch))
        if (highestEpochSiblings.length === 1 && maxEpoch > minEpoch) {
          // Valid higher-epoch takeover supersedes old-epoch statements without slashing as equivocation.
          const winner = highestEpochSiblings[0]!
          for (const item of verified) {
            if (item.accepted.frontier.statement.epoch < maxEpoch &&
                item.accepted.frontier.statement.height >= winner.frontier.statement.height) {
              supersededEvidenceIndices.push(item.index)
            }
          }
          chosen = winner
          continue
        }
        equivocated = true
        if (equivocations.length === 0) {
          equivocations.push({
            signer: 'contract:' + this.#initialId,
            reason: maxEpoch > minEpoch ? 'competing_takeover_conflict' : 'conflicting_settlement_successors',
          })
        }
        break
      }
      chosen = [...siblings.values()][0]!
    }
    const settlement = chosen === null ? null : this.#coverage(chosen)
    const includedOpIds: string[] = [], excludedOpIds: string[] = []
    for (const operation of publicOps) {
      const status = settlement?.classify(operation)
      if (status === 'included') includedOpIds.push(operation.opId)
      if (status === 'excluded') excludedOpIds.push(operation.opId)
    }
    return { settlement, raw: { closedThroughMs: chosen?.frontier.statement.throughMs ?? null, includedOpIds, excludedOpIds,
      verifiedEvidenceIndices: verified.map(item => item.index), latestCheckpointIndex: null,
      supersededEvidenceIndices: [...new Set(supersededEvidenceIndices)].sort((a, b) => a - b),
      equivocations: equivocated ? equivocations : [] } }
  }
}
