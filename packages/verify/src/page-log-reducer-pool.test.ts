/**
 * The page-log reducer pool keeps a session responsive (docs/KERNEL_WORKER.md, docs/PERFORMANCE.md).
 *
 * While a long derivation (a `chronolog:derive` run whose machine host spins) folds in one domain on
 * a reducer worker (and while a long `wasi-proc-v3` derivation runs as a derivation job), the session still ingests a peer's fact, answers a local query and makes an
 * ordinary write visible in another domain: none of them waits for the long call. The nearest
 * interrupted case: the same host without workers (its in-process endpoint) finishes all three only
 * after the long call. Regression counters (never wall times) pin how many workers ran and which
 * calls waited; the measured latencies are printed for docs/PERFORMANCE.md.
 */
import { give, held } from '../../peer-session/src/entries.fixture.js'
import { readFileSync } from 'node:fs'
import { afterAll, describe, expect, it } from 'vitest'
import {
  MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, putMachineDescriptor, QuickJsSandbox, type ReducerSandbox,
} from '@chronolog/materializer'
import { createWorkerReducerHost, type WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import { DEFAULT_COST_SCHEDULE, SovereignFuelMeter } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag, type ChronologBuiltinName } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { bindingProgramHash, type BindRegister } from '../../peer-session/src/datalog-authority.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from '../../peer-session/src/program-registry.js'
import { LogApplicationSession } from '../../peer-session/src/log-application.js'
import { ModulePrograms, type ModuleProgram } from '../../peer-session/src/log-programs.js'
import { LogService, LogSession, createLog, createLogIdentity } from '../../peer-session/src/log-session.js'
import { createSourceReducerHost } from '../../peer-session/src/test-reducer-host.js'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../materializer/src/wasi-proc-v3.js'
import { wasiSpinWasm } from './wasi-spin-fixture.js'

const EMULATOR = new Uint8Array(readFileSync(new URL('../../materializer/assets/machine/riscv-reactor.wasm', import.meta.url)))
const COUNTER = `export default {
  reduce(state, tx) { return { ok: true, state: { n: ((state && state.n) || 0) + Number(tx.payload.by) } }; },
  query(state, input) { return input && input.kind === 'n' ? ((state && state.n) || 0) : state; },
};`
const DERIVER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { a: tx.payload.a, spin: tx.payload.spin }, context: null });
    return { ok: true, state: { out } };
  },
  query(state) { return state; },
};`
const WASI_DERIVER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[tx.payload.which], inputs: { args: ['spin'], timeMs: 1, intentId: tx.payload.intentId }, context: null });
    return { ok: true, state: { out } };
  },
  query(state) { return state; },
};`
/** Loops of the WASI derivations: a warm-up, the in-process contrast, the long run. */
const WASI_LOOPS = [1_000, 40_000_000, 2_000_000_000] as const
const HOST = `export default {
  derive({ inputs }) {
    let x = 0;
    for (let i = 0; i < inputs.spin; i++) x = (x * 31 + i) % 1000003;
    return { output: { sum: inputs.a, x }, reads: {} };
  },
  query() { return true; },
};`

const hosts: WorkerReducerHost[] = []
afterAll(async () => { for (const h of hosts.splice(0)) await h.close() })

const ms = (t0: number): number => Math.round((performance.now() - t0) * 10) / 10

async function waitFor(check: () => boolean, what: string, timeoutMs = 60_000, detail: () => unknown = () => ''): Promise<void> {
  const until = Date.now() + timeoutMs
  while (!check()) {
    if (Date.now() > until) expect.fail(`timed out waiting for ${what} ${JSON.stringify(detail())}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}

async function logSetup() {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(service, { creator: owner, creatorAccountId: 'owner', domains: [
    { domain: 'fast', isDefaultDomain: true, topics: ['counter'] },
    { domain: 'slow', topics: ['calc', 'wasi'] },
  ] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const pkg = async (name: string, source: string, builtins: readonly ChronologBuiltinName[]) =>
    (await putPackageDag(cas, { name, version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': source }, exports: { '.': 'index.mjs' }, builtins }, 'public')).ref
  const emulator = await cas.put(EMULATOR, [], 'public')
  const descriptor = await putMachineDescriptor(cas, {
    format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator: `cas:sha256-${emulator}`, builtin: MACHINE_BUILTIN_ID,
    host: { module: await pkg('test/spin-host', HOST, ['chronolog:machine']), imports: {} }, maxRamBytes: 1 << 20, maxFuel: 4_000_000_000,
  })
  const setupSandbox = new QuickJsSandbox()
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: setupSandbox } })
  await setup.bootFromHost()
  expect((await setup.bindTopic({ domain: 'fast', topic: 'counter', module: await pkg('test/counter', COUNTER, []), imports: {}, initialState: { n: 0 } })).ok).toBe(true)
  expect((await setup.bindTopic({ domain: 'slow', topic: 'calc', module: await pkg('test/deriver', DERIVER, ['chronolog:derive']), imports: {},
    config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  const wasi: string[] = []
  for (const loops of WASI_LOOPS) {
    wasi.push(await putWasiProcV3Descriptor(cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: `cas:sha256-${await cas.put(wasiSpinWasm(`spun ${loops}`, loops), [], 'public')}`,
      maxMemoryBytes: 2 * 1024 * 1024, maxFuel: 1_000_000_000_000,
    }))
  }
  expect((await setup.bindTopic({ domain: 'slow', topic: 'wasi', module: await pkg('test/wasi', WASI_DERIVER, ['chronolog:derive']), imports: {},
    config: { derive: { descriptors: wasi } } })).ok).toBe(true)
  await setup.syncWithHost()
  // A peer device of the owner, offline: what it writes reaches the session only by `ingestPeerFacts`
  const peer = new LogSession({ logId: genesis.logId, identity: owner, host: service, genesis, domains: genesis.domains, modules: { cas, sandbox: setupSandbox } })
  await peer.bootFromHost()
  await peer.syncWithHost()
  peer.setOnline(false)
  const { factId: peers } = await peer.authorCommand({ domain: 'fast', topic: 'counter', command: 'add', input: { by: 100 } }), peerFact = held(peer, 'fast', peers)!
  return { service, owner, genesis, cas, peerFact, close: () => { setupSandbox.dispose() } }
}

type Fixture = Awaited<ReturnType<typeof logSetup>>

/** The long call: a topic of `slow`, a short warm-up command, the long command, and the state it leaves. */
interface LongCall {
  readonly topic: string
  readonly warm: JsonValue
  readonly long: JsonValue
  readonly expected: Record<string, unknown>
}

const machineCall = (spin: number): LongCall => ({ topic: 'calc', warm: { a: 0, spin: 10 }, long: { a: 7, spin }, expected: { out: { sum: 7 } } })
const wasiCall = (which: 1 | 2): LongCall => ({
  // The in-process control must exercise the synchronous spin after async Wasm compilation.
  // Warm that binary with a separate intent so the measured call executes it again.
  topic: 'wasi', warm: { which: which === 1 ? 1 : 0, intentId: '0'.repeat(64) }, long: { which, intentId: String(which).repeat(64) },
  expected: { out: { exitCode: 0, stdout: `spun ${WASI_LOOPS[which]}` } },
})

/**
 * A `waitFor` check: the pool has `workers` workers and one listens. A pool that never grows for the long call
 * fails at once, not at the wait's timeout: nothing may run in process on it, and the long call
 * must not end first (it ran somewhere else, such as the session thread).
 */
const poolGrew = (pool: WorkerReducerHost, workers: number, longDone: () => boolean) => (): boolean => {
  expect(pool.poolStats().inProcessCalls, 'calls a started pool ran in process').toBe(0)
  const grown = pool.poolStats().workers >= workers && pool.workersReady
  if (!grown) expect(longDone(), 'the long call ended before the pool grew for it').toBe(false)
  return grown
}

/** A long derivation in `slow`; meanwhile a peer fact, a query and a write in `fast`. Returns when each finished, against the long call. */
async function duringLongCall(fixture: Fixture, reducerHost: WorkerReducerHost, call: LongCall, ready: (longDone: () => boolean) => Promise<void>) {
  const app = await LogApplicationSession.open({
    genesis: fixture.genesis, identity: fixture.owner, host: fixture.service, store: new MemoryBytesStore(), cas: fixture.cas,
    syncIntervalMs: 0, prefetch: false, reducerHost, derive: { policy: { mode: 'execute' }, attest: false },
  })
  try {
    await app.sync()
    const write = async (by: number) => {
      const t0 = performance.now()
      const res = await app.session.authorCommand({ domain: 'fast', topic: 'counter', command: 'add', input: { by } })
      expect(res.provisionalOutcome?.status).toBe('accepted')
      return ms(t0)
    }
    // Warm: the programs loaded where they run, and a short derivation done
    await write(1)
    await app.session.authorCommand({ domain: 'slow', topic: call.topic, command: 'run', input: call.warm })
    // On the host the session was given, not some other
    const warmed = reducerHost.poolStats()
    expect(warmed.workerCalls + warmed.inProcessCalls, 'calls the session ran on its reducer host').toBeGreaterThan(0)
    const idle: number[] = []
    for (let i = 0; i < 5; i++) idle.push(await write(1))

    let slowDone = -1
    const t0 = performance.now()
    const slow = app.session.authorCommand({ domain: 'slow', topic: call.topic, command: 'run', input: call.long })
      .then(res => { slowDone = ms(t0); return res })
    await ready(() => slowDone >= 0)
    const startedAt = ms(t0)
    const ingested = await give(app.session, 'fast', [fixture.peerFact])
    const ingestAt = ms(t0)
    expect(ingested.added).toHaveLength(1)
    const n = await app.session.query('fast', 'counter', { kind: 'n' })
    const queryAt = ms(t0)
    const during: number[] = []
    for (let i = 0; i < 5; i++) during.push(await write(1))
    const writeAt = ms(t0)
    const res = await slow
    expect(res.provisionalOutcome?.status).toBe('accepted')
    expect(await app.session.query('slow', call.topic, null)).toMatchObject(call.expected)
    return { startedAt, ingestAt, queryAt, writeAt, slowDone, n, idle, during, finalN: await app.session.query('fast', 'counter', { kind: 'n' }) }
  } finally {
    await app.close()
  }
}

describe('a long reducer call never stalls the page-log session', () => {
  it('on the worker pool, a peer fact, a query and writes complete while a long derivation runs; in process they wait for it', async () => {
    const fixture = await logSetup()
    try {
      const pool = createSourceReducerHost({ maxWorkers: 4, spareAfterMs: 100, startupTimeoutMs: 60_000 })
      hosts.push(pool)
      // A started pool: until its first worker listens, calls run in process (that path is the contrast below)
      const warmup = pool.sandbox({})
      await waitFor(() => pool.workersReady, 'the first worker', 60_000, () => pool.poolStats())
      warmup.dispose()
      const onPool = await duringLongCall(fixture, pool, machineCall(60_000_000), async longDone => {
        // The derivation runs on a worker of its own once the pool grew; its spare is ready for the next call
        await waitFor(poolGrew(pool, 3, longDone), 'the derivation worker and a spare', 60_000, () => pool.poolStats())
        await new Promise(resolve => setTimeout(resolve, 50))
        expect(pool.poolStats().workers).toBeGreaterThanOrEqual(3)
      })
      console.log('[reducer-pool] worker pool', JSON.stringify({ ...onPool, stats: pool.poolStats() }))
      // Everything in `fast` finished before the long call did
      expect(onPool.slowDone, JSON.stringify(onPool)).toBeGreaterThan(onPool.writeAt)
      expect(onPool.n).toBe(106)
      expect(onPool.finalN).toBe(111)
      const stats = pool.poolStats()
      expect(stats.inProcessCalls).toBe(0)
      // The first worker, the derivation's and one spare: never one per call
      expect(stats.spawned).toBeLessThanOrEqual(4)
      expect(stats.spawned).toBeGreaterThanOrEqual(3)

      // The nearest interrupted case: the same host without workers runs the long call on the session thread
      const inProcess = createWorkerReducerHost()
      hosts.push(inProcess)
      const onThread = await duringLongCall(fixture, inProcess, machineCall(6_000_000), async () => {
        await new Promise(resolve => setTimeout(resolve, 20))
      })
      console.log('[reducer-pool] in process', JSON.stringify({ ...onThread, stats: inProcess.poolStats() }))
      expect(onThread.ingestAt).toBeGreaterThanOrEqual(onThread.slowDone)
      expect(onThread.n).toBe(106)
      expect(inProcess.poolStats()).toMatchObject({ spawned: 0, workerCalls: 0 })
    } finally {
      fixture.close()
    }
  }, 300_000)

  it('a long wasi-proc-v3 derivation runs as a job on the pool: a peer fact, a query and writes complete meanwhile; in process they wait for it', async () => {
    const fixture = await logSetup()
    try {
      const pool = createSourceReducerHost({ maxWorkers: 4, spareAfterMs: 100, startupTimeoutMs: 60_000 })
      hosts.push(pool)
      const warmup = pool.sandbox({})
      await waitFor(() => pool.workersReady, 'the first worker', 60_000, () => pool.poolStats())
      warmup.dispose()
      const onPool = await duringLongCall(fixture, pool, wasiCall(2), async longDone => {
        // The reduce waits on its derivation, the job runs on another worker, and a spare is up
        await waitFor(poolGrew(pool, 3, longDone), 'the job worker and a spare', 60_000, () => pool.poolStats())
        // The spare listening (it loads its module graph, about 1.5 s from source), so what follows measures calls, not a
        // worker start; never a fixed wait, which may outlast the job
        await waitFor(() => pool.idle > 0, 'the spare to listen', 60_000, () => pool.poolStats())
      })
      console.log('[reducer-pool] wasi job on the pool', JSON.stringify({ ...onPool, stats: pool.poolStats() }))
      expect(onPool.slowDone, JSON.stringify(onPool)).toBeGreaterThan(onPool.writeAt)
      expect(onPool.n).toBe(106)
      expect(onPool.finalN).toBe(111)
      const stats = pool.poolStats()
      expect(stats.inProcessCalls).toBe(0)
      expect(stats.spawned).toBeGreaterThanOrEqual(3)
      expect(stats.spawned).toBeLessThanOrEqual(4)

      // The nearest interrupted case: without workers the job runs on the session thread, and everything waits for it
      const inProcess = createWorkerReducerHost()
      hosts.push(inProcess)
      const onThread = await duringLongCall(fixture, inProcess, wasiCall(1), async () => {
        await new Promise(resolve => setTimeout(resolve, 20))
      })
      console.log('[reducer-pool] wasi job in process', JSON.stringify({ ...onThread, stats: inProcess.poolStats() }))
      expect(onThread.ingestAt).toBeGreaterThanOrEqual(onThread.slowDone)
      expect(onThread.n).toBe(106)
      expect(inProcess.poolStats()).toMatchObject({ spawned: 0, workerCalls: 0 })
    } finally {
      fixture.close()
    }
  }, 300_000)
})

describe('reducer pool overhead and workers on demand', () => {
  it('an ordinary reduce on a worker costs one round trip more than in process, and sequential calls never start a second worker', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const module = (await putPackageDag(cas, { name: 'test/counter', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': COUNTER }, exports: { '.': 'index.mjs' }, builtins: [] }, 'public')).ref
    const b = { topics: ['counter'], domain: 'app', module, exportName: 'default', imports: {}, builtins: {}, initialState: null, interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF }
    const binding: BindRegister = { ...b, programHash: bindingProgramHash(b), revision: 0, boundMs: [0], sinceMs: 0 }
    type FoldContext = Parameters<ModuleProgram['reduce']>[3]
    const fold = async (sandbox: ReducerSandbox, n: number) => {
      const program = new ModulePrograms({ logId: 'ab'.repeat(32), cas, sandbox }).forBinding(binding)
      let state: unknown = { n: 0 }
      const t0 = performance.now()
      let fuel = 0
      for (let i = 0; i < n; i++) {
        const meter = new SovereignFuelMeter({ budget: 10_000_000, schedule: DEFAULT_COST_SCHEDULE })
        const ctx = {
          label: 'public', domain: 'app', topic: 'counter', settled: true, meter,
          expects: [], beforeWork: () => undefined, resultOf: () => undefined, readableTopics: () => ({ other: { big: 'x'.repeat(256) } }), topicPrograms: () => new Map<string, string>(),
          authorityGrants: () => undefined, declaredCapabilities: () => undefined, foldHeads: () => undefined,
          intentId: 'aa'.repeat(32), factId: 'bb'.repeat(32), authorHex: 'cc'.repeat(32), commandId: `op${i}`,
          effectiveTimeMs: 1_000 + i, updates: [{ topic: 'counter', command: 'add', input: { by: 1 } }], updateIndex: 0, content: [],
        } as unknown as FoldContext
        state = (await program.reduce(state, 'add', { by: 1 }, ctx)).state
        fuel += meter.totalFuel
      }
      return { perCallMs: (performance.now() - t0) / n, state, fuel }
    }
    const N = 300
    const inProcess = new QuickJsSandbox()
    const rssBefore = process.memoryUsage().rss
    const pool = createSourceReducerHost({ maxWorkers: 2 })
    hosts.push(pool)
    const onWorker = pool.sandbox({})
    const loopbackHost = createWorkerReducerHost()
    hosts.push(loopbackHost)
    const onLoopback = loopbackHost.sandbox({})
    try {
      await waitFor(() => pool.workersReady, 'the first worker')
      // Warm each path, then measure
      await fold(inProcess, 20); await fold(onWorker, 20); await fold(onLoopback, 20)
      // A cold program load may outlast `spareAfterMs` and start a spare; warm calls must not
      const warm = pool.poolStats()
      const a = await fold(inProcess, N)
      const w = await fold(onWorker, N)
      const l = await fold(onLoopback, N)
      const rssDelta = process.memoryUsage().rss - rssBefore
      console.log('[reducer-pool] overhead', JSON.stringify({
        inProcessMs: a.perCallMs.toFixed(3), workerMs: w.perCallMs.toFixed(3), loopbackMs: l.perCallMs.toFixed(3),
        addedMs: (w.perCallMs - a.perCallMs).toFixed(3), rssDeltaMiB: (rssDelta / 1048576).toFixed(1), stats: pool.poolStats(),
      }))
      // Same states and fuel on every path
      expect(w.state).toEqual(a.state)
      expect(l.state).toEqual(a.state)
      expect(w.fuel).toBe(a.fuel)
      expect(l.fuel).toBe(a.fuel)
      // Counters: sequential warm calls start no worker, each runs on one, none waited; no thread for the in-process host
      // (a spare that came up meanwhile starts the program that ran, one call more)
      const { workerCalls, ...counted } = pool.poolStats(), { workerCalls: _, ...before } = warm, spares = warm.spawned - 1
      expect(counted).toEqual({ ...before, byPriority: { ...before.byPriority, ingest: 20 + N } })
      expect(workerCalls - 20 - N).toBeLessThanOrEqual(spares)
      expect(workerCalls).toBeGreaterThanOrEqual(20 + N)
      expect(warm).toMatchObject({ inProcessCalls: 0, waited: 0, byPriority: { ingest: 20 } })
      expect(warm.spawned).toBeLessThanOrEqual(2)
      expect(loopbackHost.poolStats()).toEqual({
        workers: 0, spawned: 0, workerCalls: 0, inProcessCalls: N + 20, waited: 0, computeTasks: 0, nestedInProcess: 0, longInProcess: 0, strandedInProcess: 0,
        byPriority: { own: 0, ingest: N + 20, verify: 0, long: 0 },
      })
    } finally {
      inProcess.dispose(); onWorker.dispose(); onLoopback.dispose()
    }
  }, 120_000)

  it('a spare worker beyond the first stops once idle while another is free', async () => {
    const pool = createSourceReducerHost({ maxWorkers: 2, idleMs: 200, spareAfterMs: 50 })
    hosts.push(pool)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = (await putPackageDag(cas, { name: 'test/spin', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': `export default { query(state, n) { let x = 0; for (let i = 0; i < n; i++) x = (x * 31 + i) % 1000003; return x; } };` }, exports: { '.': 'index.mjs' }, builtins: [] }, 'public')).ref
    const sandbox = pool.sandbox({})
    const query = (n: number) => sandbox.invoke({
      imports: { 'app/spin': ref }, builtins: {}, moduleSpecifier: 'app/spin', exportName: 'default', method: 'query', logId: 'aa'.repeat(32),
      state: null, payload: n, topics: {}, cas, casPartition: 'public', readOnly: true,
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 2_000_000_000,
    })
    try {
      await waitFor(() => pool.workersReady, 'the first worker')
      const long = query(20_000_000)
      await waitFor(() => pool.poolStats().spawned >= 2 && pool.poolStats().workers >= 2, 'a spare while the first worker is busy')
      const [x, y] = await Promise.all([long, query(10)])
      expect(x).toMatchObject({ ok: true })
      expect(y).toMatchObject({ ok: true })
      // Both idle now: the spare stops, the first stays
      await waitFor(() => pool.poolStats().workers === 1, 'the idle spare to stop', 30_000, () => pool.poolStats())
      expect(pool.poolStats()).toMatchObject({ workers: 1, inProcessCalls: 0 })
    } finally {
      sandbox.dispose()
    }
  }, 120_000)
})
