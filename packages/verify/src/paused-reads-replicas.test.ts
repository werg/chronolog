// A step that lacks content pauses where the engine can keep the stack, and starts again where it
// cannot. Devices of both kinds, executing and trusting, agree on what a step did: its state, its
// output, what it read and its fuel. A device that lost the content, or that goes away while a step
// waits for it, stays before the step and does it whole later. The devices here have the packages in
// their stores and not in memory: what only the host holds, the session fetches between two runs of a step.
import { resetPerfCounters, utf8 } from '@chronolog/canonical'
import { clearPureWasiProcV3Memo } from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy } from '@chronolog/peer-session'
import { computeBlobDagHash, MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, vi, type TestContext } from 'vitest'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { bindReader, known, PRINTED, processOf, READER_LIMITS, readerText, runReader, stops, text } from './paused-reads.fixture.js'

const engine = WebAssembly as { Suspending?: unknown }
const { Suspending } = engine
type Engine = 'pauses' | 'starts again'
/** From here on, a step on this engine. */
const on = (which: Engine) => { if (which === 'pauses') engine.Suspending = Suspending; else delete engine.Suspending }
afterEach(() => { on('pauses') })

const lost = computeBlobDagHash(utf8(text(3)))
/** `store` as a device finds it that lost one content, or whose read of it waits for `release`. */
function faulty(store: BytesStore) {
  const state = { lost: false, waits: false, waiting: false, release: () => {} }
  const get = async (key: string) => {
    if (!key.endsWith(lost)) return store.get(key)
    if (state.waits) {
      state.waiting = true
      await new Promise<void>(resolve => { state.release = resolve })
    }
    return state.lost ? null : store.get(key)
  }
  return Object.assign(state, { store: new Proxy(store, { get(target, key) {
    if (key === 'get') return get
    if (key === 'getMany') return (keys: readonly string[]) => Promise.all(keys.map(get))
    const value = Reflect.get(target, key) as unknown
    return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
  } }) })
}

async function log(context: TestContext, names: string) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), identity = createLogIdentity()
  const genesis = await createLog(host, { finality: notaryPolicy(host.identity.publicKeyHex, { quietMs: 2_500, intervalMs: 0 }),
    creator: identity, creatorAccountId: 'owner', domains: [{ domain: 'os', isDefaultDomain: true, topics: ['procs'] }] })
  const withheld = new Set<string>()
  const from = new Proxy(host, {
    get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key !== 'getContent') return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
      return async (...args: Parameters<LogService['getContent']>) => {
        const full = await target.getContent(...args)
        return { ...full, nodes: full.nodes.filter(node => !withheld.has(node.hash)), absent: [...full.absent, ...args[1].filter(h => withheld.has(h))] }
      }
    },
  })
  const open = async (mode: 'execute' | 'trust', store: BytesStore = new MemoryBytesStore()) => {
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    const app = await LogApplicationSession.open({ genesis, identity, host: from, store, syncIntervalMs: 0, prefetch: false,
      derive: { policy: mode === 'execute' ? { mode } : { mode, trustedSigners: '*', threshold: 1 }, attest: 'all' } })
    context.onTestFinished(() => app.close())
    return app
  }
  const writer = await open('execute')
  await writer.sync()
  const descriptorRef = await bindReader(writer, await compileWasmContinuation(wat(readerText()), { ...READER_LIMITS, allowWasi: true, polls: 'io+fuel' }))
  const run = (app: LogApplicationSession, pid: string) => runReader(app, descriptorRef, pid, `${names} ${pid}`)
  /** The store of a device that ran what the log holds now, and was closed. */
  const used = async () => {
    const store = new MemoryBytesStore(), app = await open('execute', store)
    await app.sync()
    await app.close()
    return store
  }
  return { writer, open, run, used, withheld }
}
const expectStops = (which: Engine) => {
  const { pauses, restarts } = stops()
  expect(which === 'pauses' ? restarts : pauses).toBe(0)
  expect(which === 'pauses' ? pauses : restarts).toBeGreaterThan(1)
}

describe.each(['pauses', 'starts again'] as const)('a device whose step %s for content', which => {
  it('agrees on state, output, reads and fuel with one that has it in memory and one that trusts it, whichever ran the step', async context => {
    const { writer, open, run, used } = await log(context, `${which} agree`)
    await run(writer, 'first')
    const mine = await used(), other = await used()
    // The writer has all of it in memory, and this device executes the step the writer ran
    await run(writer, 'second')
    on(which)
    const executing = await open('execute', other)
    await executing.sync()
    expectStops(which)
    const both = await known(writer)
    expect(both.answers).toHaveLength(4)
    expect(both.processes.find(p => p.pid === 'second')).toMatchObject({ status: 'exited', exitCode: 0, stdout: PRINTED })
    expect((await known(executing)).state).toBe(both.state)
    expect((await known(executing)).processes).toEqual(both.processes)
    const ran = (await known(executing)).answers
    expect(ran.length).toBeGreaterThanOrEqual(2)
    expect(both.answers).toEqual(expect.arrayContaining(ran))
    // It trusts what was done, and runs a step itself: the writer executes that, and a new device trusts it
    const trusting = await open('trust', mine)
    await trusting.sync()
    expect(stops()).toEqual({ pauses: 0, restarts: 0 })
    await run(trusting, 'third')
    expectStops(which)
    on('pauses')
    await writer.sync()
    const all = await known(writer), fresh = await open('trust')
    expect(all.answers).toHaveLength(6)
    await fresh.sync()
    expect(await known(fresh)).toEqual(all)
    const own = await known(trusting)
    expect([own.state, own.processes]).toEqual([all.state, all.processes])
    expect(all.answers).toEqual(expect.arrayContaining(own.answers))
    const fuel = all.processes.map(p => p.fuelUsed)
    expect(new Set(fuel).size).toBe(1)
  }, 120_000)

  it('stays before the step while nobody gives the content, and does it once somebody does', async context => {
    const { writer, open, run, used, withheld } = await log(context, `${which} lost`)
    await run(writer, 'first')
    const device = faulty(await used())
    await run(writer, 'second')
    const expected = await known(writer)
    on(which)
    device.lost = true
    withheld.add(lost)
    const app = await open('execute', device.store)
    await app.sync().catch(() => {})
    await vi.waitFor(() => { expect(app.session.interruptedFolds.get('os')).toMatchObject({ reason: 'missing-content', missing: [lost] }) }, { timeout: 20_000, interval: 20 })
    expectStops(which)
    // It was started, and has not taken the input it reads after
    expect(await processOf(app, 'second')).toMatchObject({ status: 'waiting', step: 1, stdout: '' })
    withheld.clear()
    device.lost = false
    await vi.waitFor(async () => { await app.sync(); expect(app.session.interruptedFolds.size).toBe(0) }, { timeout: 30_000, interval: 100 })
    const now = await known(app)
    expect([now.state, now.processes]).toEqual([expected.state, expected.processes])
  }, 120_000)

  it('keeps nothing of the step when it goes away while that waits, and does it whole when it is opened again', async context => {
    const { writer, open, run, used } = await log(context, `${which} closed`)
    await run(writer, 'first')
    const kept = await used(), device = faulty(kept)
    await run(writer, 'second')
    const expected = await known(writer)
    on(which)
    device.waits = true
    const app = await open('execute', device.store), syncing = app.sync().catch(() => {})
    await vi.waitFor(() => { expect(device.waiting).toBe(true) }, { timeout: 20_000, interval: 5 })
    expectStops(which)
    // The tab is gone at this moment: what its store holds now is all there is
    const left = new MemoryBytesStore()
    await left.putMany(await kept.entries())
    // Or it is closed in good order: that waits for the step
    const closing = app.close()
    device.waits = false
    device.release()
    await Promise.all([closing, syncing])
    for (const store of [left, kept]) {
      const again = await open('execute', store)
      await again.sync()
      if (store === left) expect(again.costs().executedSteps).toBeGreaterThan(0)
      const now = await known(again)
      expect([now.state, now.processes]).toEqual([expected.state, expected.processes])
    }
  }, 120_000)
})
