import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'
import binaryen from 'binaryen'
import { describe, expect, it, type TestContext } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  clearPureWasiProcV3Memo, createWasiRunLane, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE,
} from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import { nodeReducerEndpoint } from '@chronolog/peer-session/native'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'

// A one-shot program this device runs to prepare its own write stops at once when the write is
// aborted, without a build compiled to stop (docs/WASI_PROCESSES.md#stopping-a-runaway-program):
// with a run lane it runs on a worker of its own, and the abort terminates that worker. The write
// rejects, nothing is stored, sent or claimed, and the next run, on a new worker, answers exactly
// what a run on the session's own thread answers.

const SLACK_MS = 2_500

function wasm(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

const SPIN = wasm(`(module (memory (export "memory") 1)
  (func (export "_start") (local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br $l))))`)
const HELLO = wasm(`(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 16) "hi\\n")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 16)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)

const REDUCER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const { key, which } = tx.payload;
    const out = derive({ fn: ctx.config.derive.descriptors[which], inputs: { args: [key] }, context: null });
    return { ok: true, state: { ...(state ?? {}), [key]: out } };
  },
  query(state) { return state ?? null; }
};`

/** The reducer worker module, from source (a test runs TypeScript). */
function workerCode(): string {
  const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href
  const entry = new URL('../../peer-session/src/reducer-worker-serve.ts', import.meta.url).href
  return `
    const { parentPort, workerData } = require('node:worker_threads');
    import(${JSON.stringify(tsx)}).then(m => m.register()).then(() => import(${JSON.stringify(entry)})).then(({ serveReducerWorkerPort }) => {
      serveReducerWorkerPort({
        postMessage: (message, transfer) => parentPort.postMessage(message, transfer ?? []),
        onMessage: listener => parentPort.on('message', listener),
      }, workerData.lane);
    });`
}

async function fixture(context: TestContext, onStart?: () => void) {
  clearPureWasiProcV3Memo()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['tool'] }],
  })
  // Count the runs on the lane, and the workers it starts and terminates.
  let started = 0, ended = 0, spawned = 0, terminated = 0
  const code = workerCode()
  const node = createWasiRunLane(() => {
    spawned++
    const endpoint = nodeReducerEndpoint(new Worker(code, { eval: true, workerData: { lane: 'run' } }))
    return { ...endpoint, terminate: () => { terminated++; return endpoint.terminate() } }
  })
  const counted: typeof node = {
    run: (job, signal) => {
      started++
      const result = node.run(job, signal)
      onStart?.()
      return result.finally(() => { ended++ })
    },
    close: () => { node.close() },
  }
  context.onTestFinished(() => { counted.close() })
  const store = new MemoryBytesStore()
  const app = await LogApplicationSession.open({
    genesis, identity, host, store, syncIntervalMs: 0,
    derive: { policy: { mode: 'execute' }, attest: true, runLane: counted },
  })
  context.onTestFinished(() => app.close())
  await app.sync()
  const descriptor = async (bytes: Uint8Array, maxFuel: number) => putWasiProcV3Descriptor(app.cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: casRef(await app.cas.put(bytes, [], 'public')), maxMemoryBytes: 4 * 1024 * 1024, maxFuel,
  })
  // A runaway, one that ends, and one that runs out of fuel at once. The runaway's budget is the largest
  // there is: optimized code spends 20e9 fuel in under a second, so a smaller one could end before the abort.
  const descriptors = [await descriptor(SPIN, Number.MAX_SAFE_INTEGER), await descriptor(HELLO, 1_000_000), await descriptor(SPIN, 1_000_000)]
  const module = casRef(await app.cas.put(utf8(REDUCER), [], 'public'))
  expect((await app.session.bindTopic({ domain: 'os', topic: 'tool', module, config: { derive: { descriptors } } })).ok).toBe(true)
  await app.sync()
  const run = (key: string, which: number, signal?: AbortSignal) =>
    app.submit({ updates: [{ topic: 'tool', command: 'run', input: { key, which } }], attest: true, ...(signal === undefined ? {} : { signal }) })
  const reopen = async () => {
    const replica = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      derive: { policy: { mode: 'execute' }, attest: false } })
    context.onTestFinished(() => replica.close())
    await replica.sync()
    return replica
  }
  return { app, store, run, reopen, lanes: () => ({ started, ended }), workers: () => ({ spawned, terminated }) }
}

describe('warm run lane lifetime', () => {
  it('reports startup failures and retries with a new worker', async () => {
    let count = 0
    const lane = createWasiRunLane(() => {
      count++
      return {
        onError(listener) { if (count === 1) queueMicrotask(() => listener(new Error('boot failed'))) },
        onMessage(listener) { if (count === 2) listener({ t: 'ready' }) },
        postMessage() {},
        terminate() {},
      }
    })
    await expect(lane.warm?.()).rejects.toThrow('boot failed')
    await lane.warm?.()
    expect(count).toBe(2)
    lane.close()
  })

  it('propagates a storage failure instead of reporting a missing node', async () => {
    const failure = new Error('CAS storage offline')
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    cas.getRawMany = async () => { throw failure }
    const lane = createWasiRunLane(() => {
      let receive!: (message: unknown) => void
      return {
        onMessage(listener) { receive = listener; receive({ t: 'ready' }) },
        onError() {},
        postMessage(message) {
          if ((message as { t: string }).t === 'run') receive({ t: 'get', rid: 1, keys: ['cas/pub/' + 'a'.repeat(64)] })
          else receive({ t: 'done', writes: [], value: { output: null, reads: {} } })
        },
        terminate() {},
      }
    })
    await expect(lane.run({
      cas, partition: 'public', inputs: {}, context: null,
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
        program: casRef('a'.repeat(64)), maxMemoryBytes: 65536, maxFuel: 100 },
    }, new AbortController().signal)).rejects.toBe(failure)
    lane.close()
  })

  it('keeps structured query errors across both worker messages', async () => {
    const lane = createWasiRunLane(() => {
      let receive!: (message: unknown) => void
      return {
        onMessage(listener) { receive = listener; receive({ t: 'ready' }) },
        onError() {},
        postMessage(message) {
          const reply = message as { t: string; error?: unknown }
          if (reply.t === 'run') receive({ t: 'query', topic: 'db', query: null, rid: 1 })
          else receive({ t: 'done', writes: [], error: reply.error })
        },
        terminate() {},
      }
    })
    const fields = { code: 'OFFLINE', phase: 'readback', operationId: 'original' }
    try {
      await expect(lane.run({
        cas: new ContentAddressedStore({ store: new MemoryBytesStore() }),
        partition: 'public', inputs: {}, context: null,
        queryTopic: async () => { throw Object.assign(Error('offline'), fields) },
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
          program: casRef('a'.repeat(64)), maxMemoryBytes: 65536, maxFuel: 100 },
      }, new AbortController().signal)).rejects.toMatchObject(fields)
    } finally { lane.close() }
  })

  it('scopes cache reuse to one store and retires a busy worker after close', async () => {
    const owners: number[] = []
    const epochs: bigint[] = []
    let terminated = 0
    const lane = createWasiRunLane(() => {
      let receive!: (message: unknown) => void
      return {
        onMessage(listener) { receive = listener; receive({ t: 'ready' }) },
        onError() {},
        postMessage(message) {
          owners.push((message as { storeId: number }).storeId)
          epochs.push((message as { sweepEpoch: bigint }).sweepEpoch)
          receive({ t: 'done', writes: [], value: { output: null, reads: {} } })
        },
        terminate() { terminated++ },
      }
    })
    const run = (cas: ContentAddressedStore) => lane.run({
      cas, partition: 'public', inputs: {}, context: null,
      descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
        program: casRef('a'.repeat(64)), maxMemoryBytes: 65536, maxFuel: 100,
      },
    }, new AbortController().signal)
    const first = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const second = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await lane.warm?.()
    await run(first)
    await run(first)
    const batch = first.beginBatch()
    first.putSync(new Uint8Array([1]), [], 'public')
    first.rollbackBatch(batch)
    await run(first)
    const filtered = first.beginBatch()
    first.putSync(new Uint8Array([2]), [], 'public')
    await first.flushBatch(filtered, { keepHashes: new Set<string>() })
    await run(first)
    const collected = await first.put(new Uint8Array([3]), [], 'public')
    expect(await first.deleteNodes([collected], 'public')).toBe(1)
    await run(first)
    const pending = run(second)
    lane.close()
    await pending
    expect(owners[0]).toBe(owners[1])
    expect(owners[2]).not.toBe(owners[1])
    expect(owners[3]).not.toBe(owners[2])
    expect(epochs[4]).toBeGreaterThan(epochs[3]!)
    expect(owners[5]).not.toBe(owners[4])
    expect(owners).toHaveLength(6)
    expect(terminated).toBe(1)
  })

  it('evicts idle workers after idleMs and on trimIdle, then respawns cleanly for the next run', async () => {
    let spawned = 0
    let terminated = 0
    const lane = createWasiRunLane(() => {
      spawned++
      let receive!: (message: unknown) => void
      return {
        onMessage(listener) { receive = listener; receive({ t: 'ready' }) },
        onError() {},
        postMessage() { receive({ t: 'done', writes: [], value: { output: 'ok', reads: {} } }) },
        terminate() { terminated++ },
      }
    }, { idleMs: 30 })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const run = () => lane.run({
      cas, partition: 'public', inputs: {}, context: null,
      descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
        program: casRef('b'.repeat(64)), maxMemoryBytes: 65536, maxFuel: 100,
      },
    }, new AbortController().signal)
    try {
      await run()
      expect(spawned).toBe(1)
      expect(terminated).toBe(0)
      await new Promise(resolve => setTimeout(resolve, 60))
      expect(terminated).toBe(1)
      // Next run respawns transparently
      await run()
      expect(spawned).toBe(2)
      lane.trimIdle?.()
      expect(terminated).toBe(2)
    } finally { lane.close() }
  })
})

describe('aborting a one-shot run on a run lane', () => {
  it('stops a runaway program at once, leaves no fact, claim or content, and the next run answers as on the session thread', async context => {
    // Exercise routing and worker termination with finite fuel first. A lost signal on
    // either path would otherwise strand the test in an uninterruptible spin.
    const stop = new AbortController()
    const probe = await fixture(context, () => stop.abort())
    await expect(probe.run('probe', 2, stop.signal)).rejects.toMatchObject({ name: 'AbortError' })
    expect(probe.workers()).toEqual({ spawned: 1, terminated: 1 })
    await probe.app.simulate({ updates: [{ topic: 'tool', command: 'run', input: { key: 'preview', which: 2 } }], signal: new AbortController().signal })
    expect(probe.lanes()).toEqual({ started: 2, ended: 2 })

    const { app, store, run, reopen, lanes, workers } = await fixture(context)
    const content = () => store.keys('cas/')
    const before = await content()
    expect(before.length).toBeGreaterThan(0)
    /** Abort once the run is on its worker: it rejects with the reason at once, not after the run would have ended. */
    const abortWhileRunning = async (start: (signal: AbortSignal) => Promise<unknown>) => {
      const controller = new AbortController()
      const { started } = lanes()
      const running = start(controller.signal)
      while (lanes().started === started) await new Promise(resolve => setTimeout(resolve, 5))
      await new Promise(resolve => setTimeout(resolve, 1_500))
      const aborted = Date.now()
      controller.abort()
      await expect(running).rejects.toMatchObject({ name: 'AbortError' })
      expect(Date.now() - aborted).toBeLessThan(2_000)
    }
    await abortWhileRunning(signal => run('gone', 0, signal))
    // A preview, the same.
    await abortWhileRunning(signal => app.simulate({ updates: [{ topic: 'tool', command: 'run', input: { key: 'gone', which: 0 } }], signal }))
    // Each aborted run's worker was terminated.
    expect(lanes()).toEqual({ started: 2, ended: 2 })
    expect(workers()).toEqual({ spawned: 2, terminated: 2 })
    await app.sync()
    expect(await app.session.query('os', 'tool', null)).toBeNull()
    expect(app.session.interruptedFolds.size).toBe(0)
    expect(await content()).toEqual(before)

    // The next run goes to a new worker, and later ones to the same; with no signal, a run goes to the
    // session's own thread. Both answer the same.
    const kept = new AbortController()
    expect(await (await run('lane', 1, kept.signal)).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await (await run('thread', 1)).materialized()).toMatchObject({ outcome: 'accepted' })
    // The nearest refusal: a run out of fuel fails the same way on its worker as on the thread.
    expect(await (await run('short-lane', 2, kept.signal)).materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await (await run('short-thread', 2)).materialized()).toMatchObject({ outcome: 'accepted' })
    kept.abort()
    // The next run started a new worker, and the runs after it reused it (warm).
    expect(lanes()).toEqual({ started: 4, ended: 4 })
    expect(workers()).toEqual({ spawned: 3, terminated: 2 })
    await app.sync()
    const state = await app.session.query('os', 'tool', null) as Record<string, JsonValue>
    expect(state.lane).toMatchObject({ exitCode: 0, stdout: 'hi\n' })
    expect(state.lane).toEqual(state.thread)
    expect(state['short-lane']).toEqual(state['short-thread'])
    expect(state['short-lane']).not.toEqual(state.lane)
    // A replica that runs every write itself, on its own thread, folds the same state and never saw the aborted one.
    expect(await (await reopen()).session.query('os', 'tool', null)).toEqual(state)
  })
})
