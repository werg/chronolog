// A reducer worker remembers pure runs for every session it serves. Another session's store gets the
// content of a remembered answer through the worker's reply, as it gets a run's
// (materializer/src/wasi-proc-v3-shared-memo.test.ts has the rest).
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { expect, it, type TestContext } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, readBlobDag } from '@chronolog/records'
import { DerivationTable } from '../../materializer/src/derivation-table.js'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { createNodeReducerHostAt } from '../../peer-session/src/reducer-host-node.js'
import { createSourceReducerHost } from '../../peer-session/src/test-reducer-host.js'

const program = wat(`(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 8) (func (export "_start")
      (memory.fill (i32.const 1024) (i32.const 97) (i32.const 300000))
      (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 300000))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)

/** A host whose worker keeps no node in memory: what it does not write it asks the page for. */
function forgetfulHost() {
  const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href
  const entry = new URL('../../materializer/src/reducer-worker.ts', import.meta.url).href
  return createNodeReducerHostAt({ maxWorkers: 1, eval: true, workerUrl: `import(${JSON.stringify(tsx)}).then(m => m.register())
    .then(() => Promise.all([import(${JSON.stringify(entry)}), import('node:worker_threads')]))
    .then(([{ serveReducerWorker }, { parentPort }]) => serveReducerWorker({
      postMessage: (message, transfer) => parentPort.postMessage(message, transfer ?? []), onMessage: listener => parentPort.on('message', listener) }, { cacheBytes: 0 }))` })
}

/** `count` sessions on one worker, each with its own store; `ask` runs the program for one of them. */
async function sessions(context: TestContext, count: number, host = createSourceReducerHost({ maxWorkers: 1 })) {
  const all = Array.from({ length: count }, () => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), sandbox = host.sandbox({})
    /** The blob of its long stdout, how often the program ran, and how often its answer was remembered. */
    let fn: string | undefined
    const ask = async (arg = 'long') => {
      // Stored once: a store learns what others deleted when it writes, and a job alone must learn it too
      fn ??= await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
        program: 'cas:sha256-' + await cas.put(program, [], 'public'), maxFuel: 50_000_000, maxMemoryBytes: 8 << 20 })
      const table = new DerivationTable({ cas, allowed: new Set([fn]), partition: 'public', policy: { mode: 'execute' }, sandbox })
      const request = { fn, context: {}, inputs: { args: [arg] } }
      resetPerfCounters()
      await table.resolve(request)
      const counted = perfCounters()
      const { stdoutRef } = table.known(request)!.output as unknown as { stdoutRef: string }
      return { blob: parseCasRef(stdoutRef), ran: counted['wasi-proc-v3.run.canonical'] ?? 0, remembered: counted['wasi-proc-v3.memo-hit'] ?? 0 }
    }
    // As on disk
    const read = (blob: string) => readBlobDag(new ContentAddressedStore({ store }), blob, 'public')
    return { store, cas, sandbox, ask, read }
  })
  context.onTestFinished(async () => {
    for (const { sandbox } of all) sandbox.dispose()
    await host.close()
  })
  // A host still starting runs in process, which would prove nothing
  for (let i = 0; i < 3_000 && !host.workersReady && !host.degraded; i++) await new Promise(resolve => { setTimeout(resolve, 10) })
  expect([host.workersReady, host.degraded]).toEqual([true, false])
  return all
}
const long = utf8('a'.repeat(300_000))

it('a second session on a worker has the blob of a run the worker remembers', async context => {
  const [a, b] = await sessions(context, 2)
  const first = await a!.ask()
  expect(first).toMatchObject({ ran: 1, remembered: 0 })
  expect(await a!.read(first.blob)).toEqual(long)
  expect(await b!.ask()).toEqual({ ...first, ran: 0, remembered: 1 })
  expect(await b!.read(first.blob)).toEqual(long)
}, 60_000)

it.for(['itself', 'through a view of the store'])('a session whose store dropped the blob, %s, has it again with the answer', { timeout: 60_000 }, async (by, context) => {
  const [a] = await sessions(context, 1)
  const { blob } = await a!.ask()
  const { links } = (await a!.cas.get(blob, 'public'))!
  expect(links.length).toBeGreaterThan(0)
  const collector = by === 'itself' ? a!.cas : new ContentAddressedStore({ store: a!.store, scope: 'a'.repeat(64) })
  await collector.deleteNodes([blob, ...links], 'public')
  expect(await a!.read(blob)).toBeNull()
  expect((await a!.ask()).blob).toBe(blob)
  expect(await a!.read(blob)).toEqual(long)
})

it.for(['long', 'the same output again'])('content another tab deletes after the fold looked and before the job (%s) comes back with the answer', { timeout: 60_000 }, async (arg, context) => {
  const [a] = await sessions(context, 1)
  const { blob } = await a!.ask()
  const { links } = (await a!.cas.get(blob, 'public'))!
  await a!.cas.observeSweeps()
  await new ContentAddressedStore({ store: a!.store }).deleteNodes([blob, ...links], 'public')
  expect(await a!.read(blob)).toBeNull()
  // The worker answers from memory, or leaves out the nodes it holds; nobody else has them
  expect((await a!.ask(arg)).blob).toBe(blob)
  expect(await a!.read(blob)).toEqual(long)
  // Once more only where content was deleted
  expect(await a!.ask('undisturbed')).toMatchObject({ blob, ran: 1, remembered: 0 })
})

it('a worker that has the content no more either runs the program again', async context => {
  const [a] = await sessions(context, 1, forgetfulHost())
  const { blob } = await a!.ask()
  expect(await a!.ask()).toEqual({ blob, ran: 0, remembered: 1 })
  const { links } = (await a!.cas.get(blob, 'public'))!
  await new ContentAddressedStore({ store: a!.store }).deleteNodes([blob, ...links], 'public')
  expect(await a!.read(blob)).toBeNull()
  const again = await a!.ask()
  expect(again.blob).toBe(blob)
  expect(again.ran).toBeGreaterThan(0)
  expect(await a!.read(blob)).toEqual(long)
}, 60_000)

it('a store that gave up a batch is a new one to the workers, one that kept it is not', async context => {
  const host = createSourceReducerHost({ maxWorkers: 1 })
  context.onTestFinished(() => host.close())
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const id = host.casId(cas)
  const kept = cas.beginBatch()
  cas.putSync(utf8('kept'), [], 'public')
  await cas.flushBatch(kept)
  await cas.put(utf8('stored'), [], 'public')
  expect(host.casId(cas)).toBe(id)
  const given = cas.beginBatch()
  cas.putSync(utf8('given up'), [], 'public')
  cas.rollbackBatch(given)
  const next = host.casId(cas)
  expect(next).not.toBe(id)
  expect(host.casId(cas)).toBe(next)
})
