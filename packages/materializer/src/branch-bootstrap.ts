import { bytesToHex, encodeCanonicalCbor, sha256Sync } from '@chronolog/canonical'
import { assertValidReducersConfig, encodeCanonicalJsonCbor, isControlTopic, isKeyGroupId, normalizeJsonValue, type ExecutionState, type JsonValue, type LogGenesis } from '@chronolog/protocol'

/** Encrypted initial state of one branch partition. The immutable genesis commits this descriptor. */
export interface BranchBootstrapGroup {
  readonly ref: string
  readonly stateHash: string
  readonly keyCommitment: string
}

/** Decrypted ordinary origin state, authenticated by the immutable branch descriptor. */
export interface BranchInitialState {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly executionState: ExecutionState
}

export function branchStateHash(topics: Readonly<Record<string, JsonValue>>, executionRoot?: string): string {
  if (executionRoot !== undefined && !/^cas:sha256-[0-9a-f]{64}$/u.test(executionRoot)) throw new Error('BRANCH_BOOTSTRAP_EXECUTION_INVALID')
  return bytesToHex(sha256Sync(encodeCanonicalCbor(['chronolog/branch-state/v2', encodeCanonicalJsonCbor(topics), executionRoot ?? null])))
}

export function branchBootstrapGroups(genesis: LogGenesis): Readonly<Record<string, BranchBootstrapGroup>> {
  if (genesis.branch === undefined) return {}
  const registry = genesis.initialTopics.$branches
  if (registry === null || registry === undefined || typeof registry !== 'object' || Array.isArray(registry)) return {}
  const raw = (registry as Readonly<Record<string, JsonValue>>).bootstrap
  if (raw === undefined) return {}
  if (!genesis.privateLog || raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('BRANCH_BOOTSTRAP_INVALID')
  const out: Record<string, BranchBootstrapGroup> = {}
  for (const [group, value] of Object.entries(raw)) {
    if (!isKeyGroupId(group) || value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('BRANCH_BOOTSTRAP_INVALID')
    const v = value as Readonly<Record<string, JsonValue>>
    if (typeof v.ref !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(v.ref) ||
        typeof v.stateHash !== 'string' || !/^[0-9a-f]{64}$/u.test(v.stateHash) ||
        typeof v.keyCommitment !== 'string' || !/^[0-9a-f]{64}$/u.test(v.keyCommitment)) throw new Error('BRANCH_BOOTSTRAP_INVALID')
    out[group] = { ref: v.ref, stateHash: v.stateHash, keyCommitment: v.keyCommitment }
  }
  return out
}

/** Validate decrypted origin state before a kernel treats it as genesis state. */
export function verifyBranchInitialState(genesis: LogGenesis, state: BranchInitialState): BranchInitialState {
  const descriptors = branchBootstrapGroups(genesis)
  const config = assertValidReducersConfig(genesis.initialTopics.$reducers)
  const groups: Record<string, Record<string, JsonValue>> = {}
  for (const [topic, value] of Object.entries(state.topics)) {
    if (isControlTopic(topic) || config.topics[topic] === undefined) throw new Error('BRANCH_BOOTSTRAP_TOPIC_INVALID')
    const group = config.topics[topic].group ?? 'default'
    if (descriptors[group] === undefined) throw new Error('BRANCH_BOOTSTRAP_GROUP_INVALID')
    const normalized = normalizeJsonValue(value)
    if (encodeCanonicalJsonCbor(normalized).length > genesis.limits.maxTopicStateBytes) throw new Error('BRANCH_BOOTSTRAP_TOPIC_TOO_LARGE')
    ;(groups[group] ??= {})[topic] = normalized
  }
  const executionState: Record<string, string> = {}
  for (const [group, root] of Object.entries(state.executionState)) {
    if (!isKeyGroupId(group) || descriptors[group] === undefined || typeof root !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(root)) {
      throw new Error('BRANCH_BOOTSTRAP_EXECUTION_INVALID')
    }
    executionState[group] = root
    groups[group] ??= {}
  }
  for (const [group, values] of Object.entries(groups)) {
    if (branchStateHash(values, executionState[group]) !== descriptors[group]!.stateHash) throw new Error('BRANCH_BOOTSTRAP_STATE_MISMATCH')
  }
  return { topics: Object.assign({}, ...Object.values(groups)) as Readonly<Record<string, JsonValue>>, executionState }
}
