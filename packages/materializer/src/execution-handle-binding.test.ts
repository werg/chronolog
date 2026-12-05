import { describe, expect, it } from 'vitest'
import { encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  commitExecutionPartition, LiveExecutionPartition, PortableExecutionReader,
  putExecutionHandlesMap, putExecutionPartition, readAllExecutionHandles,
  type ExecutionEffect, type HandleExecutionEntry,
} from './execution-state.js'

const handle = '1'.repeat(64)
const opId = '2'.repeat(64)
const payload = '3'.repeat(64)
const effect: ExecutionEffect = { kind: 'operation', topics: ['notes'] }
const incomplete: readonly { readonly name: string; readonly entry: { readonly opId?: string; readonly payload?: string; readonly effect?: ExecutionEffect } }[] = [
  { name: 'fact without intent', entry: { opId } },
  { name: 'intent without fact', entry: { payload } },
  { name: 'fact and effect without intent', entry: { opId, effect } },
  { name: 'intent and effect without fact', entry: { payload, effect } },
  { name: 'empty record', entry: {} },
]

function store(): ContentAddressedStore {
  return new ContentAddressedStore({ store: new MemoryBytesStore() })
}

describe('complete execution request bindings', () => {
  it('round-trips complete claims and explicitly unclaimed effects', async () => {
    const bytes = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store: bytes })
    const entries: Record<string, HandleExecutionEntry> = {
      [handle]: { opId, payload },
      ['4'.repeat(64)]: { opId, payload, effect },
      ['5'.repeat(64)]: { effect },
    }
    const state = await commitExecutionPartition(cas, {}, 'public', { handles: entries })
    // Cold reads exercise the persisted codec rather than its populated bucket cache.
    const cold = new ContentAddressedStore({ store: bytes })
    expect(await readAllExecutionHandles(cold, state.public!, 'public')).toEqual(new Map(Object.entries(entries)))
  })

  it.each(incomplete)('rejects $name before live or worker exposure and before encoding', async ({ entry }) => {
    const cas = store()
    const malformed = entry as HandleExecutionEntry
    const live = LiveExecutionPartition.empty(cas, 'public')
    expect(() => live.setHandle(handle, malformed)).toThrow('EXECUTION_STATE_INVALID')
    expect(live.handleEntrySync(handle)).toBeUndefined()
    expect(() => new PortableExecutionReader(cas, 'public', {
      root: null, ops: [], handles: [[handle, malformed]], topicHeads: [], authorHeads: [],
    })).toThrow('EXECUTION_STATE_INVALID')
    await expect(putExecutionHandlesMap(cas, new Map([[handle, malformed]]), 'public')).rejects.toThrow('EXECUTION_STATE_INVALID')
  })

  it.each(incomplete)('rejects a persisted $name instead of restoring a partial claim', async ({ entry }) => {
    const cas = store()
    const bucket = await cas.put(encodeCanonicalCbor(['chronolog-exec-handles-bucket/v3', [[
      hexToBytes(handle),
      entry.opId === undefined ? null : hexToBytes(entry.opId),
      entry.effect === undefined ? null : [0n, ['notes']],
      entry.payload === undefined ? null : hexToBytes(entry.payload),
    ]]]), [], 'public')
    const handles = await cas.put(encodeCanonicalCbor(['chronolog-exec-handles/v2', [[0n, hexToBytes(bucket)]]]), [bucket], 'public')
    const root = await putExecutionPartition(cas, {
      opsRoot: null, handlesRoot: casRef(handles), topicHeads: {}, authorHeads: {}, epochCounts: {},
    }, 'public')
    await expect(readAllExecutionHandles(cas, root, 'public')).rejects.toThrow('EXECUTION_STATE_INVALID')
  })
})
