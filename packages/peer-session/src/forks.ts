import { bytesToHex, decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, utf8 } from '@chronolog/canonical'
import { decryptEpochPayload, encryptEpochPayload, epochKeyCommitment } from '@chronolog/crypto'
import { check, type SigningIdentity } from '@chronolog/authority'
import {
  assertValidReducersConfig, canonicalJson, decodeLogGenesis, effectiveGenesisHash, encodeLogGenesis,
  genesisLineage, genesisLogId, isControlTopic, isKeyGroupId, normalizeJsonValue, selfIdentifiedGroupOf, signForkOrigin, verifyForkOrigin,
  type ComputationResult, type ExecutionState, type GenesisLimits, type JsonValue, type LogGenesis,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
import { forkBootstrapGroups, forkStateHash, forkTopicBindings, verifyForkInitialState, type ForkBootstrapGroup, type ForkInitialState } from '@chronolog/materializer/fork-bootstrap'
import type { CreatedLogGenesis } from './genesis.js'
import type { SessionCasNode } from './session-model.js'

export interface LogTargetSource {
  readonly logId: string
  readonly topics?: readonly string[]
  readonly fromTimestampMs?: number
  readonly throughTimestampMs?: number
  readonly opIds?: readonly string[]
  readonly importsOnly?: boolean
}
export interface LogTargetPolicy {
  readonly sources?: readonly LogTargetSource[]
  readonly registryTopic?: '$forks'
}

export interface ForkCheckpoint {
  readonly historyRef: string
  readonly derivation: ComputationResult
}

export interface ForkInfo {
  readonly logId: string
  readonly rootLogId: string
  readonly parentLogId?: string
  readonly originHash?: string
  readonly depth: number
  readonly privateLog: boolean
  readonly mode?: 'closed' | 'open'
  readonly label?: string
  readonly sourceCheckpoint?: ForkCheckpoint
}

export interface CreatedLogFork extends CreatedLogGenesis {
  readonly parentLogId: string
  readonly rootLogId: string
  readonly originHash: string
  readonly mode: 'closed' | 'open'
  /** Fresh epoch-zero keys, separately for each encrypted partition. Never publish this field. */
  readonly groupEpochKeys: Readonly<Record<string, Uint8Array>>
}

export interface ForkOptions {
  readonly mode?: 'closed' | 'open'
  readonly label?: string
  /** Destination origin supplies its own controls, reducer bindings, limits and privacy. */
  readonly origin?: LogGenesis | Uint8Array
  /** Source application topics to copy; omitted means those also bound in the destination. */
  readonly topics?: readonly string[]
  /** Explicit new audiences for envelope groups, separate from copying source state. */
  readonly groupRecipients?: Readonly<Record<string, readonly string[]>>
  /** Replace any initial topic, including reducers, admission, keys and seals. */
  readonly rewrite?: Readonly<Record<string, JsonValue>>
  readonly removeTopics?: readonly string[]
  /** Project guard receipts to copied topics (default), or reset guard context while retaining base-effect coverage. */
  readonly execution?: 'project' | 'reset'
  readonly casNodes?: readonly SessionCasNode[]
  /** Explicit CAS refs needed by opaque selected state, such as attachment IDs in SQL cells. */
  readonly resourceRoots?: readonly string[]
  readonly epoch0Key?: Uint8Array
  readonly authorTimestampMs?: bigint
  /** Refuse a fork when a concurrent change invalidated the state the caller reviewed. */
  readonly expectedStateRoot?: string
  /**
   * Disclosure-scoped clean fork: rebuild permitted live SQLite-CAS tables, rows, and FTS5
   * indexes into a fresh empty SQLite-CAS database so deleted rows and FTS shadow traces never
   * leak into the child fork's CAS closure.
   */
  readonly clean?: boolean
  /** Optional per-topic table allowlist used when `clean: true` reconstructs SQLite-CAS topics. */
  readonly permittedTablesByTopic?: Readonly<Record<string, ReadonlySet<string>>>
}

export interface CreateForkGenesisOptions {
  readonly parent: LogGenesis | Uint8Array
  readonly identity: SigningIdentity
  readonly initialTopics: Readonly<Record<string, JsonValue>>
  readonly privateLog?: boolean
  readonly limits?: GenesisLimits
  readonly casNodes?: readonly SessionCasNode[]
  /** Explicit execution-state roots, independent of the source audit history. */
  readonly executionState?: ExecutionState
  readonly mode?: 'closed' | 'open'
  readonly label?: string
  readonly epoch0Key?: Uint8Array
  readonly authorTimestampMs?: bigint
  readonly salt?: Uint8Array
  readonly sourceStateRoot?: string
  readonly sourceHistoryDigest?: string
  readonly sourceCheckpoint: ForkCheckpoint
  readonly removeTopics?: readonly string[]
  readonly sealedKeyScopes?: JsonValue
  readonly contentScopes?: Readonly<Record<string, string>>
}

function record(value: JsonValue | undefined): Readonly<Record<string, JsonValue>> {
  return value !== null && value !== undefined && typeof value === 'object' && !Array.isArray(value)
    ? value as Readonly<Record<string, JsonValue>> : {}
}

/** Inspect verified Merkle ancestry without opening a session or loading an execution engine. */
export function inspectFork(genesis: LogGenesis | Uint8Array): ForkInfo {
  const g = genesis instanceof Uint8Array ? decodeLogGenesis(genesis) : genesis
  const lineage = genesisLineage(g)
  const last = g.fork?.origins.at(-1)
  const verified = last === undefined ? undefined : verifyForkOrigin(last)
  const origin = record(record(g.initialTopics.$forks).origin)
  return {
    logId: bytesToHex(genesisLogId(g)), rootLogId: bytesToHex(lineage.rootLogId),
    depth: g.fork?.origins.length ?? 0, privateLog: g.privateLog,
    ...(lineage.parentLogId === undefined ? {} : { parentLogId: bytesToHex(lineage.parentLogId) }),
    ...(verified === undefined ? {} : { originHash: bytesToHex(verified.originId) }),
    ...(origin.mode === 'open' || origin.mode === 'closed' ? { mode: origin.mode } : {}),
    ...(typeof origin.label === 'string' ? { label: origin.label } : {}),
    ...(verified?.core.sourceHistoryRef === undefined || verified.core.sourceDerivation === undefined ? {} : { sourceCheckpoint: { historyRef: verified.core.sourceHistoryRef, derivation: verified.core.sourceDerivation } }),
  }
}

function bootstrapAad(salt: Uint8Array, group: string, stateHash: string): Uint8Array {
  return encodeCanonicalCbor(['chronolog/fork-bootstrap/v2', salt, group, stateHash])
}

/**
 * Build a signed fork origin from a checkpoint's effective state. Rewrites are unconstrained
 * in the child. Private topic state is encrypted before any bytes enter the public genesis/CAS.
 */
export async function createForkGenesis(options: CreateForkGenesisOptions): Promise<CreatedLogFork> {
  const parent = options.parent instanceof Uint8Array ? decodeLogGenesis(options.parent) : options.parent
  const lineage = genesisLineage(parent)
  const parentLogId = bytesToHex(genesisLogId(parent))
  const mode = options.mode ?? 'closed'
  check(mode === 'closed' || mode === 'open', 'FORK_MODE_INVALID')
  check(options.label === undefined || (typeof options.label === 'string' && options.label.length <= 128), 'FORK_LABEL_INVALID')
  const topics = structuredClone(options.initialTopics) as Record<string, JsonValue>
  const privateLog = options.privateLog ?? parent.privateLog
  const bindings = forkTopicBindings(topics, privateLog)
  const publicNames = new Set([...Object.keys(assertValidReducersConfig(parent.initialTopics.$reducers).topics), ...Object.keys(assertValidReducersConfig(topics.$reducers).topics)])
  // Origin annotations are public; hidden removed names remain committed only by the
  // encrypted effective state and source checkpoint, never by a plaintext change list.
  const annotatedRemovals = options.removeTopics?.filter(topic => (!parent.privateLog && !privateLog) || isControlTopic(topic) || publicNames.has(topic))
  const registry: Record<string, JsonValue> = {
    ...record(topics.$forks),
    ...(options.sealedKeyScopes === undefined ? {} : { sealedKeyScopes: options.sealedKeyScopes }),
    ...(options.contentScopes === undefined ? {} : { contentScopes: { ...options.contentScopes } }),
    origin: { parentLogId, mode, ...(annotatedRemovals === undefined ? {} : { removeTopics: annotatedRemovals }), ...(options.label === undefined ? {} : { label: options.label }),
      sourceCheckpoint: { historyRef: options.sourceCheckpoint.historyRef, derivation: { ...options.sourceCheckpoint.derivation } } },
  }
  topics.$forks = registry
  const salt = options.salt?.slice() ?? crypto.getRandomValues(new Uint8Array(16))
  const extraCas: SessionCasNode[] = []
  const groupEpochKeys: Record<string, Uint8Array> = {}
  const executionState: Record<string, string> = { ...options.executionState }
  check(Object.entries(executionState).every(([group, root]) => (group === 'public' || (privateLog && isKeyGroupId(group))) && /^cas:sha256-[0-9a-f]{64}$/u.test(root)), 'FORK_EXECUTION_STATE_INVALID')
  if (privateLog) {
    const byGroup: Record<string, Record<string, JsonValue>> = {}
    for (const [topic, value] of Object.entries(topics)) {
      if (isControlTopic(topic)) continue
      check(bindings[topic] !== undefined, `FORK_UNBOUND_TOPIC:${topic}`)
      const group = bindings[topic].group ?? selfIdentifiedGroupOf(topic) ?? 'default'
      ;(byGroup[group] ??= {})[topic] = value
      delete topics[topic]
    }
    for (const group of Object.keys(executionState)) if (group !== 'public') byGroup[group] ??= {}
    const bootstrap: Record<string, JsonValue> = {}
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    groupEpochKeys.default = options.epoch0Key?.slice() ?? crypto.getRandomValues(new Uint8Array(32))
    const encryptGroups = async (valuesByGroup: Readonly<Record<string, Readonly<Record<string, JsonValue>>>>): Promise<Record<string, JsonValue>> => {
      const descriptors: Record<string, JsonValue> = {}
      for (const [group, values] of Object.entries(valuesByGroup)) {
        const key = groupEpochKeys[group] ??= crypto.getRandomValues(new Uint8Array(32))
        const executionRoot = executionState[group]
        const stateHash = forkStateHash(values, executionRoot)
        const state: JsonValue = { topics: values, executionRoot: executionRoot ?? null }
        const encrypted = await encryptEpochPayload(key, 0n, utf8(canonicalJson(state, { maxBytes: 256 * 1024 * 1024, maxNodes: 1_000_000, maxDepth: 64 })), bootstrapAad(salt, group, stateHash))
        const blob = await putBlobDag(cas, encodeCanonicalCbor([2n, encrypted.nonce, encrypted.ciphertext]), 'public')
        descriptors[group] = { ref: `cas:sha256-${blob.hash}`, stateHash, keyCommitment: epochKeyCommitment(key) }
      }
      return descriptors
    }
    Object.assign(bootstrap, await encryptGroups(byGroup))
    for (const hash of cas.listKnownHashes('public')) {
      extraCas.push({ hash, bytes: (await cas.getRaw(hash, 'public'))!, partition: 'public' })
    }
    registry.bootstrap = bootstrap
    // Epoch keys belong to a log. A fork starts fresh key epochs, even when it inherits roles.
    const keys = record(topics.$keys), priorGroups = record(keys.groups)
    const groups: Record<string, JsonValue> = {}
    for (const group of new Set(['default', ...Object.keys(priorGroups), ...Object.keys(byGroup), ...Object.keys(groupEpochKeys)])) {
      const prior = record(priorGroups[group])
      groupEpochKeys[group] ??= crypto.getRandomValues(new Uint8Array(32))
      groups[group] = { ...prior, currentEpoch: -1, epochs: {} }
    }
    topics.$keys = { ...keys, groups }
  }
  const sourceHistoryRef = options.sourceCheckpoint.historyRef
  check(typeof sourceHistoryRef === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(sourceHistoryRef), 'FORK_SOURCE_HISTORY_REQUIRED')
  const base: LogGenesis = { version: 1, privateLog, initialTopics: topics, limits: options.limits ?? parent.limits, salt,
    ...(executionState.public === undefined ? {} : { executionState: { public: executionState.public } }),
  }
  const origin = await signForkOrigin({
    version: 1, sourceHistoryRef, sourceDerivation: options.sourceCheckpoint.derivation, parentLogId: hexToBytes(parentLogId), author: hexToBytes(options.identity.publicKey),
    authorTimestampMs: options.authorTimestampMs ?? BigInt(Date.now()), nonce: crypto.getRandomValues(new Uint8Array(16)),
    genesisHash: effectiveGenesisHash(base),
    ...(options.sourceStateRoot === undefined ? {} : { sourceStateRoot: hexToBytes(options.sourceStateRoot) }),
    ...(options.sourceHistoryDigest === undefined ? {} : { sourceHistoryDigest: hexToBytes(options.sourceHistoryDigest) }),
  }, options.identity.privateKey)
  const genesis: LogGenesis = { ...base, fork: { rootLogId: lineage.rootLogId, origins: [...(parent.fork?.origins ?? []), origin] } }
  const genesisBytes = encodeLogGenesis(genesis)
  const nodes = new Map<string, SessionCasNode>()
  for (const n of [...(options.casNodes ?? []), ...extraCas]) nodes.set(`${n.partition}:${n.hash}`, { ...n, bytes: n.bytes.slice() })
  return {
    logId: bytesToHex(genesisLogId(genesis)), genesis, genesisBytes, casNodes: [...nodes.values()],
    parentLogId, rootLogId: bytesToHex(lineage.rootLogId), originHash: bytesToHex(verifyForkOrigin(origin).originId), mode,
    groupEpochKeys, ...(groupEpochKeys.default === undefined ? {} : { epoch0Key: groupEpochKeys.default }),
  }
}

/** Open encrypted origin partitions. Missing keys or CAS leave the corresponding state pending. */
export async function openForkInitialState(options: {
  readonly genesis: LogGenesis
  readonly cas: ContentAddressedStore
  readonly keys: (group: string, epoch: number) => readonly Uint8Array[]
  readonly known?: ForkInitialState
  readonly onMissing?: (hash: string) => void
}): Promise<ForkInitialState> {
  const opened: Record<string, JsonValue> = { ...options.known?.topics }
  const executionState: Record<string, string> = { ...options.known?.executionState }
  const bindings = forkTopicBindings({ ...options.genesis.initialTopics, ...opened }, options.genesis.privateLog)
  for (const [group, descriptor] of Object.entries(forkBootstrapGroups(options.genesis))) {
    if (executionState[group] !== undefined || Object.keys(opened).some(topic => (bindings[topic]?.group ?? selfIdentifiedGroupOf(topic) ?? 'default') === group)) continue
    const key = options.keys(group, 0).find(k => epochKeyCommitment(k) === descriptor.keyCommitment)
    if (key === undefined) continue
    let raw: Uint8Array | null
    try { raw = await readBlobDag(options.cas, descriptor.ref.slice(11), 'public', { maxBytes: 256 * 1024 * 1024 }) } catch (error) {
      const missing = error instanceof Error ? /^CAS_BLOB_MISSING_NODE:([0-9a-f]{64})$/u.exec(error.message) : null
      if (missing === null) throw error
      options.onMissing?.(missing[1]!)
      continue
    }
    if (raw === null) { options.onMissing?.(descriptor.ref.slice(11)); continue }
    const value = decodeCanonicalCbor(raw, DEFAULT_DECODE_LIMITS)
    check(Array.isArray(value) && value.length === 3 && value[0] === 2n && value[1] instanceof Uint8Array && value[2] instanceof Uint8Array, 'FORK_BOOTSTRAP_INVALID')
    const plaintext = await decryptEpochPayload(key, { epoch: 0n, nonce: value[1], ciphertext: value[2] }, bootstrapAad(options.genesis.salt, group, descriptor.stateHash))
    const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plaintext))
    check(parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) && Object.keys(parsed).length === 2, 'FORK_BOOTSTRAP_INVALID')
    const payload = parsed as { topics?: unknown; executionRoot?: unknown }
    check(payload.topics !== null && typeof payload.topics === 'object' && !Array.isArray(payload.topics) &&
      (payload.executionRoot === null || typeof payload.executionRoot === 'string'), 'FORK_BOOTSTRAP_INVALID')
    const clean: Record<string, JsonValue> = {}
    for (const [topic, state] of Object.entries(payload.topics)) clean[topic] = normalizeJsonValue(state)
    const root = payload.executionRoot
    check(forkStateHash(clean, root ?? undefined) === descriptor.stateHash, 'FORK_BOOTSTRAP_STATE_MISMATCH')
    const verified = verifyForkInitialState(options.genesis, { topics: clean, executionState: root === null ? {} : { [group]: root } }, group)
    Object.assign(opened, verified.topics)
    Object.assign(executionState, verified.executionState)
  }
  return { topics: opened, executionState }
}

export type { ForkBootstrapGroup }
