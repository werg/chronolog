/**
 * An independent replay of a sequence-records log (`createSequenceRecordsGenesis`) for the sequence
 * guests' differential and fixtures: the records program run in QuickJS under the profile's rules
 * (docs/SEQUENCE_PROOFS.md), checked against the Rust guests' own reimplementation.
 *
 * - Operations fold in canonical order `(authorTimestampMs, author, opId)`.
 * - The first `(author, operationId)` in that order wins, even when its payload is rejected.
 * - Only the genesis writers contribute; anything else is rejected and stays in coverage.
 * - A result over the genesis state, memory or fuel bounds is rejected, as the source VM rejects it.
 */
import { bytesToHex, compareBytes } from '@chronolog/canonical'
import { verifySignedOperation, type JsonValue, type LogGenesis, type SignedOperation } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { jsonDigest } from '../../materializer/src/json-tree.js'

export type SequenceRecordsState = Record<string, Record<string, JsonValue>>

export async function replaySequenceRecords(input: {
  readonly genesis: LogGenesis
  readonly cas: ContentAddressedStore
  readonly operations: readonly SignedOperation[]
}): Promise<SequenceRecordsState> {
  const { genesis } = input
  const reducers = genesis.initialTopics.$reducers as { readonly imports: Readonly<Record<string, string>>; readonly topics: { readonly records: { readonly module: string; readonly export: string } } }
  const writers = (genesis.initialTopics.$admission as { readonly writers: readonly string[] }).writers
  const limits = genesis.limits as { readonly maxMemoryBytes: number; readonly maxTopicStateBytes: number; readonly maxFuel: number }
  const verified = await Promise.all(input.operations.map(async op => ({ ...await verifySignedOperation(op), signed: op })))
  verified.sort((a, b) => a.core.authorTimestampMs !== b.core.authorTimestampMs
    ? (a.core.authorTimestampMs < b.core.authorTimestampMs ? -1 : 1)
    : compareBytes(a.core.author, b.core.author) || compareBytes(a.opId, b.opId))
  const sandbox = new QuickJsSandbox()
  const handles = new Set<string>()
  let state: SequenceRecordsState = {}
  try {
    for (const { core, opId } of verified) {
      const author = bytesToHex(core.author)
      const handle = `${author}:${core.operationId}`
      if (handles.has(handle)) continue
      handles.add(handle)
      const update = core.updates.length === 1 ? core.updates[0]! : null
      if (!writers.includes(author) || update === null || update.topic !== 'records') continue
      const res = await sandbox.invoke({
        imports: reducers.imports, builtins: {}, moduleSpecifier: reducers.topics.records.module, exportName: reducers.topics.records.export,
        method: 'reduce', logId: bytesToHex(core.logId), state: state, payload: update.input, topics: {},
        tx: { opId: bytesToHex(opId), author, authorTimestampMs: Number(core.authorTimestampMs), operationId: core.operationId },
        authorityGrants: Object.fromEntries(writers.map(w => [w, ['writer']])),
        cas: input.cas, casPartition: 'public', readOnly: false, publicOnly: true, executionState: null,
        maxMemoryBytes: limits.maxMemoryBytes, maxFuel: limits.maxFuel,
      })
      if (!res.ok) continue
      const out = res.value as { readonly ok?: unknown; readonly state?: unknown } | null
      if (out === null || out.ok !== true) continue
      const next = (out.state ?? {}) as SequenceRecordsState
      // Measured as the source kernel measures it: the canonical JSON tree's byte size
      if (jsonDigest(next).bytes > limits.maxTopicStateBytes) continue
      state = next
    }
  } finally {
    sandbox.dispose()
  }
  return state
}
