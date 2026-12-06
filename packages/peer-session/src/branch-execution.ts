import { hydrateCasRead } from '@chronolog/records'
import { isControlTopic, selfIdentifiedGroupOf, type ExecutionState, type JsonValue } from '@chronolog/protocol'
import {
  compareExecutionStamps,
  putExecutionHandlesMap,
  putExecutionOpsMap,
  putExecutionPartition,
  readAllExecutionHandles,
  readAllExecutionOps,
  readExecutionPartitionSync,
  type ExecutionEffect,
  type ExecutionPartitionDescriptor,
  type ExecutionStamp,
  type HandleExecutionEntry,
  type OpExecutionEntry,
} from '@chronolog/materializer'
import { branchTopicBindings } from '@chronolog/materializer/branch-bootstrap'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'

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

function mergeEffects(previous: ExecutionEffect | undefined, next: ExecutionEffect | undefined): ExecutionEffect | undefined {
  if (previous === undefined) return next
  if (next === undefined) return previous
  return {
    kind: previous.kind === 'operation' || next.kind === 'operation' ? 'operation' : 'history',
    topics: [...new Set([...previous.topics, ...next.topics])].sort(),
  }
}

/** A retained retry binding includes its exact semantic intent, even after a partition move. */
function handleWithEffect(binding: HandleExecutionEntry | undefined, effect: ExecutionEffect | undefined): HandleExecutionEntry | undefined {
  if (binding?.opId !== undefined) {
    return { opId: binding.opId, payload: binding.payload, ...(effect === undefined ? {} : { effect }) }
  }
  return effect === undefined ? undefined : { effect }
}

function filterEffect(effect: ExecutionEffect | undefined, targetTopics: ReadonlySet<string>): ExecutionEffect | undefined {
  if (effect === undefined) return undefined
  const kept = effect.topics.filter(topic => targetTopics.has(topic))
  // A leaf is atomic: importing it again would repeat its retained part. A history
  // container may be revisited to bring in omitted leaves, whose own receipts deduplicate.
  if (kept.length > 0 && (effect.kind === 'operation' || kept.length === effect.topics.length)) {
    return { kind: effect.kind, topics: kept }
  }
  return undefined
}

/**
 * Project explicit execution state, never audit history. Complete private partitions share their
 * bucket roots zero-copy; selecting a subset filters compact bucketed records without fetching
 * signed operations or application payloads. Atomic receipts survive only when all their touched
 * topics were copied unchanged. Opaque coverage survives partial copies so omitted/rejected source
 * facts stay in the represented prefix instead of being re-executed under a following branch.
 */
export async function projectBranchExecutionState(cas: ContentAddressedStore, options: ProjectionOptions): Promise<ExecutionState> {
  const sourceBindings = branchTopicBindings(options.sourceTopics, options.sourcePrivate)
  const destinationBindings = branchTopicBindings(options.destinationTopics, options.destinationPrivate)
  const sourcePartition = (topic: string): string => !options.sourcePrivate || isControlTopic(topic) ? 'public' : sourceBindings[topic]?.group ?? selfIdentifiedGroupOf(topic) ?? 'default'
  const destinationPartition = (topic: string): string => !options.destinationPrivate || isControlTopic(topic) ? 'public' : destinationBindings[topic]?.group ?? selfIdentifiedGroupOf(topic) ?? 'default'
  const selected = new Set(options.topics)
  const guarded = new Set(options.guardTopics)

  interface Slice {
    readonly shared?: ExecutionPartitionDescriptor
    readonly ops?: Map<string, OpExecutionEntry>
    readonly handles?: Map<string, HandleExecutionEntry>
    readonly topicHeads: Record<string, string>
    readonly authorHeads: Record<string, ExecutionStamp>
  }
  const slices = new Map<string, Slice[]>()
  const add = (id: string, slice: Slice): void => {
    const list = slices.get(id) ?? []
    list.push(slice)
    slices.set(id, list)
  }

  for (const [sourceId, root] of Object.entries(options.source)) {
    const readPartition: CasPartition | 'any' = sourceId === 'public' ? 'public' : 'any'
    const descriptor = await hydrateCasRead(cas, () => readExecutionPartitionSync(cas, root, readPartition))
    const sourceSelection = [...selected].filter(topic => sourcePartition(topic) === sourceId)
    const targetIds = new Set(sourceSelection.map(destinationPartition))
    // Public prefix IDs never carry private metadata, even when all application topics are omitted.
    if (sourceId === 'public') targetIds.add('public')
    if (targetIds.size === 0) continue
    const sourceTopicNames = Object.keys(options.sourceTopics).filter(topic => sourcePartition(topic) === sourceId)
    if (options.guards === 'project' && targetIds.size === 1 && sourceTopicNames.length > 0 &&
        sourceTopicNames.every(topic => guarded.has(topic)) && sourceSelection.every(topic => destinationPartition(topic) === sourceId)) {
      add(sourceId, {
        shared: { ...descriptor, epochCounts: {} },
        topicHeads: { ...descriptor.topicHeads },
        authorHeads: { ...descriptor.authorHeads },
      })
      continue
    }
    const [sourceOps, sourceHandles] = await Promise.all([
      readAllExecutionOps(cas, root, readPartition),
      readAllExecutionHandles(cas, root, readPartition),
    ])
    for (const targetId of targetIds) {
      const targetTopics = new Set(sourceSelection.filter(topic => destinationPartition(topic) === targetId))
      const targetGuards = new Set([...targetTopics].filter(topic => guarded.has(topic)))
      const retainedOps = new Map<string, OpExecutionEntry>()
      const retainedHandles = new Map<string, HandleExecutionEntry>()
      const retainedReceiptIds = new Set<string>()
      const candidateHandles = new Set<string>()
      const retainedTopicHeads: Record<string, string> = {}
      const retainedAuthorHeads: Record<string, ExecutionStamp> = {}

      for (const [opId, entry] of sourceOps) {
        const effect = filterEffect(entry.effect, targetTopics)
        let receipt = undefined
        if (options.guards === 'project' && entry.receipt !== undefined &&
            entry.receipt.topics.length > 0 && entry.receipt.topics.every(topic => targetGuards.has(topic))) {
          receipt = entry.receipt
          retainedReceiptIds.add(opId)
          candidateHandles.add(receipt.requestKey)
          if (receipt.outcome === 'accepted') {
            const prior = retainedAuthorHeads[receipt.stamp.author]
            if (prior === undefined || compareExecutionStamps(receipt.stamp, prior) > 0) {
              retainedAuthorHeads[receipt.stamp.author] = receipt.stamp
            }
          }
        }
        // Preserve opId presence (coverage) alongside retained receipt/effect.
        retainedOps.set(opId, {
          ...(receipt === undefined ? {} : { receipt }),
          ...(effect === undefined ? {} : { effect }),
        })
      }

      for (const [handle, entry] of sourceHandles) {
        const opId = options.guards === 'project' && entry.opId !== undefined && candidateHandles.has(handle) && retainedReceiptIds.has(entry.opId)
          ? entry.opId : undefined
        const effect = filterEffect(entry.effect, targetTopics)
        const retained = handleWithEffect(opId === undefined ? undefined : entry, effect)
        if (retained !== undefined) retainedHandles.set(handle, retained)
      }

      if (options.guards === 'project') {
        for (const topic of targetGuards) {
          const head = descriptor.topicHeads[topic]
          if (head !== undefined) retainedTopicHeads[topic] = head
        }
      }

      add(targetId, { ops: retainedOps, handles: retainedHandles, topicHeads: retainedTopicHeads, authorHeads: retainedAuthorHeads })
    }
  }

  const projected: Record<string, string> = {}
  for (const [id, parts] of slices) {
    const partition: CasPartition = id === 'public' ? 'public' : 'private'
    if (parts.length === 1 && parts[0]!.shared !== undefined) {
      projected[id] = await putExecutionPartition(cas, parts[0]!.shared, partition)
      continue
    }
    if (parts.length === 1) {
      const only = parts[0]!
      const opsRoot = await putExecutionOpsMap(cas, only.ops!, partition)
      const handlesRoot = await putExecutionHandlesMap(cas, only.handles!, partition)
      projected[id] = await putExecutionPartition(cas, {
        opsRoot, handlesRoot, topicHeads: only.topicHeads, authorHeads: only.authorHeads, epochCounts: {},
      }, partition)
      continue
    }
    // Multiple source partitions merged into one destination partition.
    const mergedOps = new Map<string, OpExecutionEntry>()
    const mergedHandles = new Map<string, HandleExecutionEntry>()
    const mergedTopicHeads: Record<string, string> = {}
    const mergedAuthorHeads: Record<string, ExecutionStamp> = {}
    for (const part of parts) {
      const ops = part.ops ?? (part.shared?.opsRoot === null || part.shared?.opsRoot === undefined
        ? new Map<string, OpExecutionEntry>()
        : await readAllExecutionOps(cas, await putExecutionPartition(cas, part.shared, partition), 'any'))
      const handles = part.handles ?? (part.shared?.handlesRoot === null || part.shared?.handlesRoot === undefined
        ? new Map<string, HandleExecutionEntry>()
        : await readAllExecutionHandles(cas, await putExecutionPartition(cas, part.shared, partition), 'any'))
      for (const [opId, entry] of ops) {
        const prev = mergedOps.get(opId)
        const receipt = entry.receipt ?? prev?.receipt
        const effect = mergeEffects(prev?.effect, entry.effect)
        mergedOps.set(opId, {
          ...(receipt === undefined ? {} : { receipt }),
          ...(effect === undefined ? {} : { effect }),
        })
      }
      for (const [handle, entry] of handles) {
        const prev = mergedHandles.get(handle)
        if (entry.opId !== undefined && prev?.opId !== undefined &&
            (entry.opId !== prev.opId || entry.payload !== prev.payload)) throw new Error('BRANCH_REQUEST_CONFLICT')
        const effect = mergeEffects(prev?.effect, entry.effect)
        const retained = handleWithEffect(entry.opId === undefined ? prev : entry, effect)
        if (retained !== undefined) mergedHandles.set(handle, retained)
      }
      Object.assign(mergedTopicHeads, part.topicHeads)
      for (const [author, stamp] of Object.entries(part.authorHeads)) {
        const prev = mergedAuthorHeads[author]
        if (prev === undefined || compareExecutionStamps(stamp, prev) > 0) mergedAuthorHeads[author] = stamp
      }
    }
    const opsRoot = await putExecutionOpsMap(cas, mergedOps, partition)
    const handlesRoot = await putExecutionHandlesMap(cas, mergedHandles, partition)
    projected[id] = await putExecutionPartition(cas, {
      opsRoot, handlesRoot, topicHeads: mergedTopicHeads, authorHeads: mergedAuthorHeads, epochCounts: {},
    }, partition)
  }
  return projected
}
