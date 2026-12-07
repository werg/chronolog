import type { ConsensusContract } from '@chronolog/authority/settlement'
import { isControlTopic, type JsonValue, type OperationVisibility } from '@chronolog/protocol'
import type { CasPartition } from '@chronolog/records'

export interface TopicVisibilityFilter {
  readonly visible: (topic: string) => boolean
  readonly filter: (topics: Readonly<Record<string, JsonValue>>) => Readonly<Record<string, JsonValue>>
  /** True when the caller is restricted strictly to `$*` control topics on a private log. */
  readonly publicOnly: boolean
}

export interface PartitionWriteCheckInput {
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly visibility: OperationVisibility
  readonly group: string | null
  readonly updates: readonly { readonly topic: string }[]
  readonly hasAttestation?: boolean
}

export type PartitionWriteCheckResult =
  | { readonly ok: true; readonly visibility: TopicVisibilityFilter }
  | { readonly ok: false; readonly code: string; readonly detail?: string }

export interface QueryPartitionView {
  readonly publicOnly: boolean
  readonly casPartition: CasPartition
  readonly queryGroup: string | null
  readonly contextPartition: string
  readonly visibleTopics: Readonly<Record<string, JsonValue>>
}

export interface TopicPartition {
  readonly key: string
  readonly topics: ReadonlySet<string>
}

export interface PartitionPolicyConfig {
  readonly privateLog: boolean
  readonly initialAdmission: JsonValue | undefined
  readonly groupOfTopic: (topics: Readonly<Record<string, JsonValue>>, topic: string) => string
  readonly activeConsensusContracts: (topics: Readonly<Record<string, JsonValue>>) => ReadonlyMap<string, ConsensusContract>
}

const EMPTY_TOPIC_SCOPES: ReadonlyMap<string, TopicPartition> = new Map()

const OPEN_VISIBILITY: TopicVisibilityFilter = Object.freeze<TopicVisibilityFilter>({
  visible: () => true,
  filter: topics => topics,
  publicOnly: false,
})

const PUBLIC_ONLY_VISIBILITY: TopicVisibilityFilter = Object.freeze<TopicVisibilityFilter>({
  visible: isControlTopic,
  filter: filterPublicTopics,
  publicOnly: true,
})

const publicTopicsMemo = new WeakMap<object, Record<string, JsonValue>>()

export function filterPublicTopics(topics: Readonly<Record<string, JsonValue>>): Record<string, JsonValue> {
  const hit = publicTopicsMemo.get(topics)
  if (hit !== undefined) return hit
  const out: Record<string, JsonValue> = {}
  for (const [k, v] of Object.entries(topics)) {
    if (isControlTopic(k)) out[k] = v
  }
  if (Object.isFrozen(topics)) publicTopicsMemo.set(topics, Object.freeze(out))
  return out
}

function filterTopicsBy(
  topics: Readonly<Record<string, JsonValue>>,
  predicate: (topic: string) => boolean,
): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {}
  for (const [k, v] of Object.entries(topics)) {
    if (predicate(k)) out[k] = v
  }
  return out
}

/**
 * Unified partition visibility and write-isolation policy for `TopicKernel`.
 *
 * Unifies both isolation mechanisms that partition topics inside one log:
 * - Private logs: `$*` control partition (`public`) vs encrypted key-group partitions (`group`).
 * - Public logs: open topics (`public`) vs disjoint settled topic-scope partitions (`topics:...`).
 *
 * Cryptographic storage partitions (`ExecutionState[group]`, `partitionRoots()[group]`, AEAD keys)
 * remain distinct in `TopicKernel`; this policy owns logical partition membership, write-isolation
 * checks, and read visibility for operations and queries.
 */
export class PartitionPolicy {
  readonly #privateLog: boolean
  readonly #initialAdmission: JsonValue | undefined
  readonly #groupOfTopic: PartitionPolicyConfig['groupOfTopic']
  readonly #activeConsensusContracts: PartitionPolicyConfig['activeConsensusContracts']
  readonly #topicScopeMemo = new WeakMap<object, ReadonlyMap<string, TopicPartition>>()

  constructor(config: PartitionPolicyConfig) {
    this.#privateLog = config.privateLog
    this.#initialAdmission = config.initialAdmission
    this.#groupOfTopic = config.groupOfTopic
    this.#activeConsensusContracts = config.activeConsensusContracts
  }

  /** Logical partition identifier owning `topic` under `topics`. */
  partitionOf(topics: Readonly<Record<string, JsonValue>>, topic: string): string {
    if (isControlTopic(topic)) return 'public'
    if (this.#privateLog) return this.#groupOfTopic(topics, topic)
    return this.topicPartitions(topics).get(topic)?.key ?? 'public'
  }

  /** Map from topic name -> active settled topic-scope descriptor on public logs. */
  topicPartitions(topics: Readonly<Record<string, JsonValue>>): ReadonlyMap<string, TopicPartition> {
    if (this.#privateLog) return EMPTY_TOPIC_SCOPES
    const admission = topics.$admission
    if (admission === undefined && this.#initialAdmission === undefined) return EMPTY_TOPIC_SCOPES
    const cacheObj = (admission !== null && typeof admission === 'object')
      ? admission
      : (this.#initialAdmission !== null && typeof this.#initialAdmission === 'object' ? this.#initialAdmission : null)
    if (cacheObj !== null) {
      const hit = this.#topicScopeMemo.get(cacheObj)
      if (hit !== undefined) return hit
    }
    const contracts = this.#activeConsensusContracts(topics)
    let map: Map<string, TopicPartition> | null = null
    for (const [key, contract] of contracts.entries()) {
      if (typeof contract.partition === 'object' && contract.partition.kind === 'topics') {
        map ??= new Map()
        const entry: TopicPartition = { key, topics: new Set(contract.partition.topics) }
        for (const t of contract.partition.topics) map.set(t, entry)
      }
    }
    const result: ReadonlyMap<string, TopicPartition> = map ?? EMPTY_TOPIC_SCOPES
    if (cacheObj !== null) this.#topicScopeMemo.set(cacheObj, result)
    return result
  }

  /**
   * Validate an operation's write targets against partition boundaries and return the exact
   * topic visibility filter the operation runs with when allowed.
   */
  checkWrite(input: PartitionWriteCheckInput): PartitionWriteCheckResult {
    const { topics, visibility, group, updates, hasAttestation = false } = input
    if (this.#privateLog) {
      // Host passes are inert on private logs: a (blind) host must never be able to mint itself a
      // capability, so no op carrying an attestation reaches a reducer here.
      if (hasAttestation) return { ok: false, code: 'attestation_private_log' }
      if (visibility === 'public') {
        if (updates.some(u => !isControlTopic(u.topic))) {
          return { ok: false, code: 'partition:public_op_private_topic' }
        }
        return { ok: true, visibility: PUBLIC_ONLY_VISIBILITY }
      }
      if (updates.some(u => isControlTopic(u.topic))) {
        return { ok: false, code: 'partition:encrypted_op_control_topic' }
      }
      // Kernel-enforced key-group isolation (fail closed): every topic an encrypted op writes must be
      // bound (`$reducers.topics[t].group`, default 'default') to the exact group of its envelope.
      for (const u of updates) {
        const bound = this.#groupOfTopic(topics, u.topic)
        if (bound !== group) {
          return { ok: false, code: 'group:mismatch', detail: `Topic ${u.topic} belongs to another key group` }
        }
      }
      if (group === null) return { ok: true, visibility: PUBLIC_ONLY_VISIBILITY }
      const visible = (topic: string): boolean => isControlTopic(topic) || this.#groupOfTopic(topics, topic) === group
      const allVisible = Object.keys(topics).every(visible)
      return {
        ok: true,
        visibility: {
          visible,
          filter: allVisible ? t => t : t => filterTopicsBy(t, visible),
          publicOnly: false,
        },
      }
    }

    const topicScopes = this.topicPartitions(topics)
    if (topicScopes.size === 0) return { ok: true, visibility: OPEN_VISIBILITY }
    let settledScope: TopicPartition | null = null
    for (const u of updates) {
      const scope = topicScopes.get(u.topic) ?? null
      if (scope !== null) {
        if (settledScope !== null && settledScope !== scope) {
          return { ok: false, code: 'settlement:cross_partition_write', detail: 'Operation mixes disjoint settled topic scopes' }
        }
        settledScope = scope
      }
    }
    if (settledScope !== null && updates.length > 1 && updates.some(u => !settledScope.topics.has(u.topic))) {
      return { ok: false, code: 'settlement:cross_partition_write', detail: 'Operation targeting a settled topic scope cannot write outside that scope' }
    }
    if (settledScope === null) return { ok: true, visibility: OPEN_VISIBILITY }
    const allowed = settledScope.topics
    const visible = (topic: string): boolean => isControlTopic(topic) || allowed.has(topic)
    return {
      ok: true,
      visibility: {
        visible,
        filter: t => filterTopicsBy(t, visible),
        publicOnly: false,
      },
    }
  }

  /**
   * Resolve read-only query visibility, CAS partition, and interpretation-context partition
   * for querying `topic` against `sourceTopics`.
   */
  resolveQueryView(sourceTopics: Readonly<Record<string, JsonValue>>, topic: string): QueryPartitionView {
    if (this.#privateLog) {
      if (isControlTopic(topic)) {
        return {
          publicOnly: true,
          casPartition: 'public',
          queryGroup: null,
          contextPartition: 'public',
          visibleTopics: filterPublicTopics(sourceTopics),
        }
      }
      const queryGroup = this.#groupOfTopic(sourceTopics, topic)
      return {
        publicOnly: false,
        casPartition: 'private',
        queryGroup,
        contextPartition: queryGroup,
        visibleTopics: filterTopicsBy(sourceTopics, t => isControlTopic(t) || this.#groupOfTopic(sourceTopics, t) === queryGroup),
      }
    }
    const scope = isControlTopic(topic) ? null : (this.topicPartitions(sourceTopics).get(topic) ?? null)
    return {
      publicOnly: false,
      casPartition: 'public',
      queryGroup: null,
      contextPartition: 'public',
      visibleTopics: scope === null
        ? sourceTopics
        : filterTopicsBy(sourceTopics, t => isControlTopic(t) || scope.topics.has(t)),
    }
  }
}
