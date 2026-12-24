// A step that lacks content pauses where the engine can keep the stack, and starts again where it
// cannot. Devices of both kinds, executing and trusting, agree on what a step did: its state, its
// output, what it read and its fuel. A device that lost the content, or that goes away while a step
// waits for it, stays before the step and does it whole later. The devices here have the packages in
// their stores and not in memory: what only the host holds, the session fetches between two runs of a step.
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { clearPureWasiProcV3Memo, putWasiProcV3Descriptor, putWasmContinuationProgram, seedStandardModules, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { createLog, createLogIdentity, LogApplicationSession, LogService, notaryPolicy, stateRootOf } from '@chronolog/peer-session'
import type { JsonValue } from '@chronolog/protocol'
import { computeBlobDagHash, MemoryBytesStore, putPackageDag, putTreeDag, type BytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, vi, type TestContext } from 'vitest'
import { compileWasmContinuation } from '../../materializer/src/wasm-continuation-compiler.js'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'

const PACKAGES = 12
const text = (i: number) => `library ${i} `.padEnd(1_500, `${i} `)
const path = (i: number) => `/pkg/p${i}/lib/a.dist-info/METADATA`

/** Takes its name into its memory, and once it has input prints the start of each package's METADATA. */
const reader = (): Uint8Array => {
  const all = Array.from({ length: PACKAGES }, (_, i) => i)
  return wat(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 8) "\\00\\10\\00\\00\\0c\\00\\00\\00")
    ${all.map(i => `(data (i32.const ${1024 + i * 64}) "${path(i)}")`).join(' ')}
    (func $ok (param $errno i32) (if (local.get $errno) (then (call $exit (local.get $errno)))))
    (func $show (param $path i32) (param $length i32)
      (call $ok (call $open (i32.const 3) (i32.const 0) (local.get $path) (local.get $length) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 24))))
    (func (export "_start")
      (call $ok (call $args (i32.const 64) (i32.const 128)))
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
      ${all.map(i => `(call $show (i32.const ${1024 + i * 64}) (i32.const ${path(i).length}))`).join('\n')}))`)
}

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
      derive: { policy: mode === 'execute' ? { mode } : { mode, trustedSigners: '*', threshold: 1 }, attest: true } })
    context.onTestFinished(() => app.close())
    return app
  }
  const writer = await open('execute')
  await writer.sync()
  const imports = await seedStandardModules(writer.cas), packages: Record<string, string> = {}
  for (let i = 0; i < PACKAGES; i++) {
    const { ref: libRoot } = await putTreeDag(writer.cas, { 'a.dist-info/METADATA': text(i) }, 'public')
    packages[`p${i}`] = (await putPackageDag(writer.cas, { name: `p${i}`, version: '1', runtime: 'wasi-proc-v3', files: { 'manifest.json': '{}' }, tool: { libRoot } }, 'public')).ref
  }
  const limits = { maxMemoryBytes: 1 << 20, stackMemoryBytes: 65_536 }
  const program = await putWasmContinuationProgram(writer.cas, await compileWasmContinuation(reader(), { ...limits, allowWasi: true, polls: 'io+fuel' }), 'public')
  const descriptorRef = await putWasiProcV3Descriptor(writer.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages, program, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 5_000_000 }, 'public')
  expect((await writer.session.bindTopic({ domain: 'os', topic: 'procs', module: imports['chronolog/proc-tree']!, imports, config: { derive: { descriptors: [descriptorRef] } } })).ok).toBe(true)
  await writer.sync()
  const send = async (app: LogApplicationSession, command: string, args: Record<string, JsonValue>) => {
    const op = await app.submit({ updates: [{ topic: 'procs', input: { command, arguments: args } }], attest: true })
    await app.sync()
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  }
  /**
   * A process of its own, by `app`. A step that runs again loads first what it stopped for, also on another device of
   * this test: the name, in the process's memory, makes its steps others.
   */
  const run = async (app: LogApplicationSession, pid: string) => {
    await send(app, 'spawn', { pid, descriptorRef, wasi: true, entry: '_start', argv: [`${names} ${pid}`] })
    await send(app, 'deliver', { pid, kind: 'message', data: 'go', step: true })
  }
  /** The store of a device that ran what the log holds now, and was closed. */
  const used = async () => {
    const store = new MemoryBytesStore(), app = await open('execute', store)
    await app.sync()
    await app.close()
    return store
  }
  const pids = async (app: LogApplicationSession) => (await app.query<{ pid: string }[]>('procs', { query: 'tree', arguments: {} })).map(p => p.pid)
  const process = (app: LogApplicationSession, pid: string) => app.query<Record<string, JsonValue>>('procs', { query: 'get', arguments: { pid } })
  /** What `app` holds the log to have done: its state, each process, and each step's output and reads. */
  const known = async (app: LogApplicationSession, steps?: number) => {
    const answers = app.session.derivationAnswers().map(({ keys, outputRoot, readsRoot }) => [keys.drvHash, outputRoot, readsRoot]).sort()
    if (steps !== undefined) expect(answers).toHaveLength(steps)
    return { state: stateRootOf(app.session.getEngine('os')), processes: await Promise.all((await pids(app)).map(pid => process(app, pid))), answers }
  }
  return { writer, open, run, used, process, known, withheld }
}
const stops = () => ({ pauses: perfCounters()['wasi-proc-v3.fault-pause'] ?? 0, restarts: perfCounters()['wasi-proc-v3.fault-restart'] ?? 0 })
const expectStops = (which: Engine) => {
  const { pauses, restarts } = stops()
  expect(which === 'pauses' ? restarts : pauses).toBe(0)
  expect(which === 'pauses' ? pauses : restarts).toBeGreaterThan(1)
}

describe.each(['pauses', 'starts again'] as const)('a device whose step %s for content', which => {
  it('agrees on state, output, reads and fuel with one that has it in memory and one that trusts it, whichever ran the step', async context => {
    const { writer, open, run, used, known } = await log(context, `${which} agree`)
    await run(writer, 'first')
    const mine = await used(), other = await used()
    // The writer has all of it in memory, and this device executes the step the writer ran
    await run(writer, 'second')
    on(which)
    const executing = await open('execute', other)
    await executing.sync()
    expectStops(which)
    const both = await known(writer, 4)
    expect(both.processes.find(p => p.pid === 'second')).toMatchObject({ status: 'exited', exitCode: 0, stdout: Array.from({ length: PACKAGES }, (_, i) => text(i).slice(0, 12)).join('') })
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
    const all = await known(writer, 6), fresh = await open('trust')
    await fresh.sync()
    expect(await known(fresh)).toEqual(all)
    const own = await known(trusting)
    expect([own.state, own.processes]).toEqual([all.state, all.processes])
    expect(all.answers).toEqual(expect.arrayContaining(own.answers))
    const fuel = all.processes.map(p => p.fuelUsed)
    expect(new Set(fuel).size).toBe(1)
  }, 120_000)

  it('stays before the step while nobody gives the content, and does it once somebody does', async context => {
    const { writer, open, run, used, process, known, withheld } = await log(context, `${which} lost`)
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
    expect(await process(app, 'second')).toMatchObject({ status: 'waiting', step: 1, stdout: '' })
    withheld.clear()
    device.lost = false
    await vi.waitFor(async () => { await app.sync(); expect(app.session.interruptedFolds.size).toBe(0) }, { timeout: 30_000, interval: 100 })
    const now = await known(app)
    expect([now.state, now.processes]).toEqual([expected.state, expected.processes])
  }, 120_000)

  it('keeps nothing of the step when it goes away while that waits, and does it whole when it is opened again', async context => {
    const { writer, open, run, used, known } = await log(context, `${which} closed`)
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
