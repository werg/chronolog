import { expect, it } from 'vitest'
import { DEFAULT_RUNTIME_MANIFEST, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { seedStandardModules } from './std-modules.js'

// A process forgets its oldest consumed continuation steps past a bound. The same state kept in
// memory (keys in the order steps were consumed) and read back from storage (keys in another
// order) must forget the same steps, or two replicas' process states split.
const LOG = 'a'.repeat(64)
const AUTHOR = 'b'.repeat(64)
const hex = (n: number) => n.toString(16).padStart(64, '0')
const stepId = (n: number) => hex(n * 7919 % 65_521 + 1)

type ProcState = Record<string, JsonValue> & { consumedSteps: Record<string, JsonValue>; pendingContinuation: Record<string, JsonValue> | null; status: string }

async function proc(context: { onTestFinished(fn: () => void): void }) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const sandbox = new QuickJsSandbox()
  context.onTestFinished(() => sandbox.dispose())
  let time = 0
  return async (state: JsonValue, payload: { action: string } & Record<string, JsonValue>) => {
    time++
    const { action, ...args } = payload
    const out = await sandbox.invoke({
      imports, builtins: DEFAULT_RUNTIME_MANIFEST.builtins, moduleSpecifier: 'chronolog/proc', exportName: 'default',
      method: 'reduce', state, logId: LOG, publicOnly: false, executionState: null, topics: {}, cas, casPartition: 'public', config: {},
      tx: { logId: LOG, author: AUTHOR, authorTimestampMs: time, opId: hex(time), operationId: hex(time) },
      authorityGrants: { [AUTHOR]: ['writer'] }, payload: { command: action, arguments: args },
      maxFuel: 5_000_000, maxMemoryBytes: 16 * 1024 * 1024, readOnly: false,
    })
    if (!out.ok) throw new Error(out.code)
    return out.value as { ok: boolean; code?: string; state: ProcState }
  }
}

it('forgets the same oldest consumed steps whatever order the state lists them in, and still fences a remembered one', async context => {
  const run = await proc(context)
  const spawned = await run(null, { action: 'spawn', programRef: 'cas:sha256-' + 'c'.repeat(64), pid: 'p1' })
  expect(spawned.ok).toBe(true)
  const yielded = await run(spawned.state, { action: 'yield', stepId: stepId(0), checkpointRoot: 'cas:sha256-' + 'd'.repeat(64) })
  expect(yielded.ok).toBe(true)
  const pending = yielded.state
  // 256 remembered steps (the bound), numbered in the order they were consumed
  const consumedInOrder = Object.fromEntries(Array.from({ length: 256 }, (_, i) => [stepId(i + 1), i + 1]))
  const consumedSorted = Object.fromEntries(Object.entries(consumedInOrder).sort(([a], [b]) => (a < b ? -1 : 1)))
  const consumedReversed = Object.fromEntries(Object.entries(consumedInOrder).reverse())
  const fence = { incarnation: pending.incarnation!, branchId: pending.branchId!, expectedCheckpointRoot: pending.checkpointRoot!, consumedStepId: stepId(0) }
  const resumed = []
  for (const consumedSteps of [consumedInOrder, consumedSorted, consumedReversed]) resumed.push(await run({ ...pending, consumedSteps }, { action: 'resume', fence }))
  const forgotten = resumed.map(r => {
    expect(r.ok).toBe(true)
    const kept = r.state.consumedSteps
    expect(Object.keys(kept)).toHaveLength(256)
    return Object.fromEntries(Object.entries(kept).sort(([a], [b]) => (a < b ? -1 : 1)))
  })
  expect(forgotten[1]).toEqual(forgotten[0])
  expect(forgotten[2]).toEqual(forgotten[0])
  // The oldest went, the step just consumed came in after the newest
  expect(forgotten[0]![stepId(1)]).toBeUndefined()
  expect(forgotten[0]![stepId(256)]).toBe(256)
  expect(forgotten[0]![stepId(0)]).toBe(257)

  // Nearest refusal: a step remembered as consumed, by number or as `true` (older states), stays fenced
  for (const mark of [5, true] as const) {
    const refused = await run({ ...pending, consumedSteps: { [stepId(0)]: mark } }, { action: 'resume', fence })
    expect(refused).toMatchObject({ ok: false, code: 'proc:continuation_fenced' })
  }
})
