import { assertValidReducersConfig, isControlTopic, type ExecutionState, type JsonValue } from '@chronolog/protocol'
import {
  compareExecutionStamps, executionHandle, parseExecutionReceipt, EXECUTION_MAP_NAMES, putExecutionPartition,
  readExecutionMap, readExecutionPartitionSync, type ExecutionEffect, type ExecutionPartition, type ExecutionStamp,
} from '@chronolog/materializer'
import { parseCasRef, putSharedMap, readSharedMap, type CasPartition, type ContentAddressedStore, type SharedJsonValue, type SharedValueInput } from '@chronolog/records'

interface ProjectionOptions {
  readonly source: ExecutionState
  readonly sourceTopics: Readonly<Record<string, JsonValue>>
  readonly sourcePrivate: boolean
  readonly destinationTopics: Readonly<Record<string, JsonValue>>
  readonly destinationPrivate: boolean
  /** Selected source topics, including intentional origin rewrites. */
  readonly topics: readonly string[]
  /** Only topics copied without rewriting their state retain their guard context. */
  readonly guardTopics: readonly string[]
  readonly guards: 'project' | 'reset'
}

function effectOf(value: unknown): ExecutionEffect {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('EXECUTION_STATE_INVALID')
  const effect = value as Record<string, unknown>
  if ((effect.kind !== 'operation' && effect.kind !== 'history') || !Array.isArray(effect.topics) || effect.topics.some(topic => typeof topic !== 'string')) throw new Error('EXECUTION_STATE_INVALID')
  return { kind: effect.kind, topics: effect.topics as string[] }
}

/**
 * Project explicit execution state, never audit history. Complete private partitions share their
 * maps; selecting a subset enumerates compact receipts, without fetching signed operations or
 * application payloads. Atomic receipts survive only when all their touched topics were copied.
 * Opaque coverage is independent of guard context, so omitted/rejected source facts stay in the
 * source prefix instead of being unexpectedly re-executed under a following branch's new rules.
 */
export async function projectBranchExecutionState(cas: ContentAddressedStore, options: ProjectionOptions): Promise<ExecutionState> {
  const sourceBindings = assertValidReducersConfig(options.sourceTopics.$reducers).topics
  const destinationBindings = assertValidReducersConfig(options.destinationTopics.$reducers).topics
  const sourcePartition = (topic: string): string => !options.sourcePrivate || isControlTopic(topic) ? 'public' : sourceBindings[topic]?.group ?? 'default'
  const destinationPartition = (topic: string): string => !options.destinationPrivate || isControlTopic(topic) ? 'public' : destinationBindings[topic]?.group ?? 'default'
  const selected = new Set(options.topics)
  const guarded = new Set(options.guardTopics)
  const slices = new Map<string, ExecutionPartition[]>()
  const empty = new Map<CasPartition, string>()
  const emptyMap = async (partition: CasPartition): Promise<string> => {
    const prior = empty.get(partition)
    if (prior !== undefined) return prior
    const root = await putSharedMap(cas, {}, partition)
    empty.set(partition, root)
    return root
  }
  const add = (id: string, maps: ExecutionPartition): void => {
    const list = slices.get(id) ?? []
    list.push(maps)
    slices.set(id, list)
  }
  for (const [sourceId, root] of Object.entries(options.source)) {
    const readPartition = sourceId === 'public' ? 'public' : 'any'
    await cas.get(parseCasRef(root), readPartition)
    const descriptor = readExecutionPartitionSync(cas, root, readPartition)
    const sourceSelection = [...selected].filter(topic => sourcePartition(topic) === sourceId)
    const targetIds = new Set(sourceSelection.map(destinationPartition))
    // Public prefix IDs never carry private metadata, even when all application topics are omitted.
    if (sourceId === 'public') targetIds.add('public')
    if (targetIds.size === 0) continue
    const sourceTopicNames = Object.keys(options.sourceTopics).filter(topic => sourcePartition(topic) === sourceId)
    if (options.guards === 'project' && targetIds.size === 1 && sourceTopicNames.length > 0 &&
        sourceTopicNames.every(topic => guarded.has(topic)) && sourceSelection.every(topic => destinationPartition(topic) === sourceId)) {
      const partition: CasPartition = sourceId === 'public' ? 'public' : 'private'
      add(sourceId, { ...descriptor, epochCounts: await emptyMap(partition) })
      continue
    }
    const [outcomes, topicHeads, effects] = await Promise.all([
      options.guards === 'project' ? readExecutionMap(cas, root, 'outcomes', readPartition) : Promise.resolve({}),
      options.guards === 'project' ? readExecutionMap(cas, root, 'topicHeads', readPartition) : Promise.resolve({}),
      readExecutionMap(cas, root, 'effects', readPartition),
    ])
    for (const targetId of targetIds) {
      const partition: CasPartition = targetId === 'public' ? 'public' : 'private'
      const none = await emptyMap(partition)
      const targetTopics = new Set(sourceSelection.filter(topic => destinationPartition(topic) === targetId))
      const targetGuards = new Set([...targetTopics].filter(topic => guarded.has(topic)))
      const retainedOutcomes: Record<string, SharedValueInput> = {}
      const retainedHandles: Record<string, SharedValueInput> = {}
      const candidateHandles = new Set<string>()
      const retainedTopicHeads: Record<string, SharedValueInput> = {}
      const retainedAuthorHeads: Record<string, ExecutionStamp> = {}
      const retainedEffects: Record<string, SharedValueInput> = {}
      if (options.guards === 'project') {
        for (const opId of Object.keys(outcomes)) {
          const receipt = parseExecutionReceipt(opId, (outcomes as Record<string, SharedJsonValue>)[opId]!)
          if (receipt.topics.length === 0 || !receipt.topics.every(topic => targetGuards.has(topic))) continue
          retainedOutcomes[opId] = receipt as unknown as SharedValueInput
          const handle = executionHandle(receipt.logId, sourceId === 'public' ? 'public' : 'encrypted', receipt.stamp.author, receipt.operationId)
          // Retain only the first operation claiming a logical handle, even if a later duplicate
          // has a recorded rejection. The source handle map is authoritative for that choice.
          candidateHandles.add(handle)
          if (receipt.outcome === 'accepted') {
            const prior = retainedAuthorHeads[receipt.stamp.author]
            if (prior === undefined || compareExecutionStamps(receipt.stamp, prior) > 0) retainedAuthorHeads[receipt.stamp.author] = receipt.stamp
          }
        }
        if (candidateHandles.size > 0) {
          const sourceHandles = await readExecutionMap(cas, root, 'handles', readPartition)
          for (const handle of candidateHandles) {
            const id = sourceHandles[handle]
            if (typeof id === 'string' && Object.hasOwn(retainedOutcomes, id)) retainedHandles[handle] = id
          }
        }
        for (const topic of targetGuards) {
          const head = (topicHeads as Record<string, SharedJsonValue>)[topic]
          if (head !== undefined) retainedTopicHeads[topic] = head
        }
      }
      for (const [key, value] of Object.entries(effects)) {
        const effect = effectOf(value)
        const touched = effect.topics
        const kept = touched.filter(topic => targetTopics.has(topic))
        // A leaf is atomic: importing it again would repeat its retained part. A history
        // container may be revisited to bring in omitted leaves, whose own receipts deduplicate.
        if (kept.length > 0 && (effect.kind === 'operation' || kept.length === touched.length)) retainedEffects[key] = { kind: effect.kind, topics: kept }
      }
      const maps: ExecutionPartition = {
        outcomes: await putSharedMap(cas, retainedOutcomes, partition),
        handles: await putSharedMap(cas, retainedHandles, partition),
        effects: await putSharedMap(cas, retainedEffects, partition),
        topicHeads: await putSharedMap(cas, retainedTopicHeads, partition),
        authorHeads: await putSharedMap(cas, retainedAuthorHeads as unknown as Record<string, SharedValueInput>, partition),
        epochCounts: none,
        coverage: descriptor.coverage,
      }
      add(targetId, maps)
    }
  }
  const projected: Record<string, string> = {}
  for (const [id, partitions] of slices) {
    const partition: CasPartition = id === 'public' ? 'public' : 'private'
    let maps = partitions[0]!
    if (partitions.length > 1) {
      const combined = { ...maps }
      for (const field of EXECUTION_MAP_NAMES) {
        const refs = [...new Set(partitions.map(part => part[field]))]
        if (refs.length === 1) continue
        const values = await Promise.all(refs.map(ref => readSharedMap(cas, ref, 'any')))
        const merged: Record<string, SharedValueInput> = {}
        for (const value of values) {
          for (const [key, entry] of Object.entries(value)) {
            if (field === 'effects' && merged[key] !== undefined) {
              // A prior fork can split an atomic effect across groups. Joining those groups
              // must retain every represented topic so a later selective fork cannot lose
              // its duplicate-import protection. A shared logical handle may also name
              // different operation kinds in independent groups; atomic protection wins.
              const previous = effectOf(merged[key]), next = effectOf(entry)
              merged[key] = {
                kind: previous.kind === 'operation' || next.kind === 'operation' ? 'operation' : 'history',
                topics: [...new Set([...previous.topics, ...next.topics])].sort(),
              }
              continue
            }
            if (field === 'authorHeads' && merged[key] !== undefined) {
              const previous = merged[key] as unknown as ExecutionStamp
              if (compareExecutionStamps(entry as unknown as ExecutionStamp, previous) <= 0) continue
            }
            merged[key] = entry
          }
        }
        combined[field] = await putSharedMap(cas, merged, partition)
      }
      maps = combined
    }
    projected[id] = await putExecutionPartition(cas, maps, partition)
  }
  return projected
}
