import { bytesToHex, encodeCanonicalCbor, sha256Sync } from '@chronolog/canonical'
import {
  reconstructCleanForkDb,
  type CleanForkReconstructionResult,
  type CleanForkSqliteDriver,
} from '@chronolog/derivations'
import { assertValidPrivateReducersConfig, assertValidReducersConfig, encodeCanonicalJsonCbor, isControlTopic, isKeyGroupId, normalizeJsonValue, selfIdentifiedGroupOf, type ExecutionState, type JsonValue, type LogGenesis, type TopicBinding, controlFamilyGroupOf, controlFamilyOf, privateControlFamilyBinding } from '@chronolog/protocol'
import { casRef, parseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'

/** Encrypted initial state of one fork partition. The immutable genesis commits this descriptor. */
export interface ForkBootstrapGroup {
  readonly ref: string
  readonly stateHash: string
  readonly keyCommitment: string
}

/** Decrypted ordinary origin state, authenticated by the immutable fork descriptor. */
export interface ForkInitialState {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly executionState: ExecutionState
}

export function forkStateHash(topics: Readonly<Record<string, JsonValue>>, executionRoot?: string): string {
  if (executionRoot !== undefined && !/^cas:sha256-[0-9a-f]{64}$/u.test(executionRoot)) throw new Error('FORK_BOOTSTRAP_EXECUTION_INVALID')
  return bytesToHex(sha256Sync(encodeCanonicalCbor(['chronolog/fork-state/v2', encodeCanonicalJsonCbor(topics), executionRoot ?? null])))
}

export function forkBootstrapGroups(genesis: LogGenesis): Readonly<Record<string, ForkBootstrapGroup>> {
  if (genesis.fork === undefined) return {}
  const registry = genesis.initialTopics.$forks
  if (registry === null || registry === undefined || typeof registry !== 'object' || Array.isArray(registry)) return {}
  const raw = (registry as Readonly<Record<string, JsonValue>>).bootstrap
  if (raw === undefined) return {}
  if (!genesis.privateLog || raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('FORK_BOOTSTRAP_INVALID')
  const out: Record<string, ForkBootstrapGroup> = {}
  for (const [group, value] of Object.entries(raw)) {
    if (!isKeyGroupId(group) || value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('FORK_BOOTSTRAP_INVALID')
    const v = value as Readonly<Record<string, JsonValue>>
    if (typeof v.ref !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(v.ref) ||
        typeof v.stateHash !== 'string' || !/^[0-9a-f]{64}$/u.test(v.stateHash) ||
        typeof v.keyCommitment !== 'string' || !/^[0-9a-f]{64}$/u.test(v.keyCommitment)) throw new Error('FORK_BOOTSTRAP_INVALID')
    out[group] = { ref: v.ref, stateHash: v.stateHash, keyCommitment: v.keyCommitment }
  }
  return out
}

/** Resolve fork bindings with the same public precedence and private namespaces as the kernel. */
export function forkTopicBindings(topics: Readonly<Record<string, JsonValue>>, privateLog: boolean): Readonly<Record<string, TopicBinding>> {
  const pub = assertValidReducersConfig(topics.$reducers)
  const bindings: Record<string, TopicBinding> = { ...pub.topics }
  if (!privateLog) return bindings
  for (const [name, raw] of Object.entries(topics)) {
    const group = controlFamilyGroupOf('reducers', name)
    if (group === null || raw === null) continue
    const config = assertValidPrivateReducersConfig(raw, pub.imports, group)
    for (const [topic, binding] of Object.entries(config.topics)) if (!Object.hasOwn(bindings, topic)) bindings[topic] = binding
  }
  for (const topic of Object.keys(topics)) {
    if (Object.hasOwn(bindings, topic)) continue
    const family = controlFamilyOf(topic)
    if (family === null || family.group === null) continue
    const binding = privateControlFamilyBinding(family.family, family.group, pub.imports)
    if (binding !== null) bindings[topic] = binding
  }
  return bindings
}

/** Validate decrypted origin state before a kernel treats it as genesis state. */
export function verifyForkInitialState(genesis: LogGenesis, state: ForkInitialState, expectedGroup?: string): ForkInitialState {
  const descriptors = forkBootstrapGroups(genesis)
  if (Object.keys(state.topics).some(isControlTopic)) throw new Error('FORK_BOOTSTRAP_TOPIC_INVALID')
  const bindings = forkTopicBindings({ ...genesis.initialTopics, ...state.topics }, genesis.privateLog)
  const groups: Record<string, Record<string, JsonValue>> = {}
  for (const [topic, value] of Object.entries(state.topics)) {
    if (isControlTopic(topic) || bindings[topic] === undefined) throw new Error('FORK_BOOTSTRAP_TOPIC_INVALID')
    const group = bindings[topic].group ?? selfIdentifiedGroupOf(topic) ?? 'default'
    if (expectedGroup !== undefined && group !== expectedGroup) throw new Error('FORK_BOOTSTRAP_GROUP_MISMATCH')
    if (descriptors[group] === undefined) throw new Error('FORK_BOOTSTRAP_GROUP_INVALID')
    const normalized = normalizeJsonValue(value)
    if (encodeCanonicalJsonCbor(normalized).length > genesis.limits.maxTopicStateBytes) throw new Error('FORK_BOOTSTRAP_TOPIC_TOO_LARGE')
    ;(groups[group] ??= {})[topic] = normalized
  }
  const executionState: Record<string, string> = {}
  for (const [group, root] of Object.entries(state.executionState)) {
    if (expectedGroup !== undefined && group !== expectedGroup) throw new Error('FORK_BOOTSTRAP_GROUP_MISMATCH')
    if (!isKeyGroupId(group) || descriptors[group] === undefined || typeof root !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(root)) {
      throw new Error('FORK_BOOTSTRAP_EXECUTION_INVALID')
    }
    executionState[group] = root
    groups[group] ??= {}
  }
  for (const [group, values] of Object.entries(groups)) {
    if (forkStateHash(values, executionState[group]) !== descriptors[group]!.stateHash) throw new Error('FORK_BOOTSTRAP_STATE_MISMATCH')
  }
  return { topics: Object.assign({}, ...Object.values(groups)) as Readonly<Record<string, JsonValue>>, executionState }
}

export { reconstructCleanForkDb, type CleanForkReconstructionResult }

/**
 * Disclosure-scoped clean-fork SQLite-CAS reconstruction for topic values containing
 * SQLite database CAS roots (`dbRoot` / `{ dbRoot: 'cas:sha256-...' }`). Rebuilds ONLY
 * permitted live tables, rows, indexes, triggers, views, and FTS5 tables into a fresh
 * empty SQLite-CAS database so deleted rows and FTS shadow traces never leak into a clean fork.
 */
export function reconstructCleanForkSqlTopics(options: {
  readonly driver: CleanForkSqliteDriver
  readonly cas: ContentAddressedStore
  readonly targetCas?: ContentAddressedStore
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly sourcePartition?: CasPartition
  readonly targetPartition?: CasPartition
  readonly permittedTablesByTopic?: Readonly<Record<string, ReadonlySet<string>>>
}): {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly reconstructions: Readonly<Record<string, CleanForkReconstructionResult>>
} {
  const outTopics: Record<string, JsonValue> = {}
  const reconstructions: Record<string, CleanForkReconstructionResult> = {}
  for (const [topic, value] of Object.entries(options.topics)) {
    if (
      value !== null &&
      typeof value === 'object' &&
      !Array.isArray(value) &&
      typeof (value as Readonly<Record<string, JsonValue>>).dbRoot === 'string' &&
      /^cas:sha256-[0-9a-f]{64}$/u.test((value as Readonly<Record<string, JsonValue>>).dbRoot as string)
    ) {
      const rec = value as Readonly<Record<string, JsonValue>>
      const res = reconstructCleanForkDb({
        driver: options.driver,
        cas: options.cas,
        ...(options.targetCas !== undefined ? { targetCas: options.targetCas } : {}),
        sourceDbRoot: parseCasRef(rec.dbRoot as string),
        ...(options.sourcePartition !== undefined ? { sourcePartition: options.sourcePartition } : {}),
        ...(options.targetPartition !== undefined ? { targetPartition: options.targetPartition } : {}),
        ...(options.permittedTablesByTopic?.[topic] !== undefined ? { permittedTables: options.permittedTablesByTopic[topic] } : {}),
      })
      reconstructions[topic] = res
      outTopics[topic] = { ...rec, dbRoot: casRef(res.cleanDbRoot) }
    } else {
      outTopics[topic] = value
    }
  }
  return { topics: outTopics, reconstructions }
}
