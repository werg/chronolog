import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { afterAll, afterEach, describe, expect, it } from 'vitest'
import { qualifiesUninstrumentedTiming } from '../../../test/coverage-profile.js'
import { createSigningIdentity, type SigningIdentity } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { createWorkerReducerHost, serveReducerWorker, type ReducerWorkerEndpoint, type WorkerReducerHost } from '@chronolog/materializer'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { createFramedPeerConnectionPair } from './network-wire.js'
import { createNodeReducerHost } from './native.js'
import type { ApplicationSession } from './session.js'

// Reads execution state (live views cross the worker boundary as portable partitions) and other
// topics (sent as reference deltas).
const NOTES = `
export default {
  reduce(state, tx, ctx) {
    const next = Object.assign({}, state || {});
    next[tx.payload.key] = {
      value: tx.payload.value,
      prevTopicOp: ctx.topicLastOpId('notes'),
      prevAuthorOp: ctx.authorLastOpId(tx.author),
      firstOutcome: tx.payload.first ? ctx.opOutcome(tx.payload.first) : null,
      counter: ctx.topic('counter'),
    };
    return { ok: true, state: next };
  },
  query(state, input) { return input === null ? Object.keys(state || {}).length : (state || {})[input] ?? null; },
};
`
const COUNTER = `
export default {
  reduce(state, tx) {
    if (tx.payload.reject) return { ok: false, code: 'refused' };
    return { ok: true, state: (state || 0) + 1 };
  },
};
`
const LEDGER = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state?.dbRoot ?? null);
    db.exec('CREATE TABLE IF NOT EXISTS entries (k TEXT PRIMARY KEY, n INTEGER NOT NULL, last TEXT)', [], { mode: 'admin' });
    db.exec('INSERT INTO entries (k, n, last) VALUES (?, 1, chronolog_topic_last_op(?)) ON CONFLICT(k) DO UPDATE SET n = n + 1, last = excluded.last', [tx.payload.k, 'ledger'], { mode: 'admin' });
    return { ok: true, state: { dbRoot: db.commit() } };
  },
  query(state) { return openDb(state?.dbRoot ?? null).query('SELECT k, n, last FROM entries ORDER BY k').rows; },
};
`
// Spins `payload.spin` loop iterations: a long single reducer call (unmetered, so fuel never ends it).
const SLOW = `
export default {
  reduce(state, tx) {
    let s = 0; for (let i = 0; i < tx.payload.spin; i++) s = (s + i) % 9973;
    return { ok: true, state: { n: ((state && state.n) || 0) + 1, s } };
  },
  query(state) { return state; },
};
`

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const hosts: WorkerReducerHost[] = []
const newHost = (): WorkerReducerHost => { const created = createNodeReducerHost(); hosts.push(created); return created }
let sharedHost: WorkerReducerHost | undefined
const host = (): WorkerReducerHost => sharedHost ??= newHost()
/** Calls before a worker listens run in process: wait for the workers where a test needs them. */
async function workersReady(target: WorkerReducerHost): Promise<WorkerReducerHost> {
  for (let i = 0; i < 2_000 && !target.workersReady; i++) await new Promise(resolve => setTimeout(resolve, 10))
  expect(target.workersReady).toBe(true)
  return target
}
afterAll(async () => { await Promise.all(hosts.map(h => h.close())) })

async function member(): Promise<{ readonly identity: SigningIdentity; readonly wrap: { readonly publicKey: string; readonly privateKey: Uint8Array } }> {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

async function open(
  who: Awaited<ReturnType<typeof member>>,
  created: Awaited<ReturnType<typeof createLogGenesis>>,
  reducerHost?: WorkerReducerHost,
  fold?: { readonly high: number; readonly keep: number },
): Promise<ApplicationSession> {
  const session = await createApplicationSession({
    device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: who.identity, managedWrapKey: who.wrap }),
    genesis: created.genesisBytes,
    casNodes: created.casNodes,
    ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }),
    ...(reducerHost === undefined ? {} : { reducerHost }),
    ...(fold === undefined ? {} : { fold }),
  })
  closes.push(() => session.close())
  return session
}

describe('reducer worker host', () => {
  it.each([{ privateLog: false, folded: false }, { privateLog: true, folded: false }, { privateLog: true, folded: true }])('replays a large log to exactly the in-process state (private=$privateLog, folded=$folded)', async ({ privateLog, folded }) => {
    const [a, b] = await Promise.all([member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
      privateLog,
      imports: { 'app/notes': NOTES, 'app/counter': COUNTER, 'app/ledger': LEDGER },
      topics: {
        notes: { module: 'app/notes', initialState: {} },
        counter: { module: 'app/counter', initialState: 0 },
        ledger: { module: 'app/ledger', initialState: null },
      },
    })
    const visibility = privateLog ? 'encrypted' : 'public'
    const [sa, sb] = await Promise.all([open(a, created), open(b, created)])
    const ops: Promise<unknown>[] = []
    let first = ''
    // Interleaved authors with colliding timestamps, rejections, and (below) late arrivals that
    // sort before ops already applied: rewinds of live execution partitions.
    for (let i = 0; i < 260; i++) {
      const author = i % 3 === 0 ? sb : sa
      const ts = BigInt(1_000 + (i % 7 === 0 ? i - 5 : i))
      const updates = i % 5 === 0
        ? [{ topic: 'counter', input: { reject: i % 10 === 0 } }]
        : i % 2 === 0
          ? [{ topic: 'ledger', input: { k: `k${i % 11}` } }]
          : [{ topic: 'notes', input: { key: `n${i}`, value: i, ...(first === '' ? {} : { first }) } }, { topic: 'counter', input: {} }]
      const op = await author.submit({ visibility, authorTimestampMs: ts, operationId: `op-${i}`, updates })
      if (first === '') first = op.id
      ops.push(op.materialized())
    }
    await Promise.all(ops)
    const facts = [await sa.exportFacts(), await sb.exportFacts()]

    // Count what the worker host runs, so the comparison is known to cover it.
    const workerHost = await workersReady(newHost())
    let calls = 0
    const sandbox = workerHost.sandbox.bind(workerHost)
    workerHost.sandbox = options => {
      const opened = sandbox(options)
      const invoke = opened.invoke.bind(opened)
      opened.invoke = input => { calls++; return invoke(input) }
      return opened
    }
    const fold = folded ? { high: 48, keep: 12 } : undefined
    const inProcess = await open(a, created, undefined, fold)
    const worker = await open(a, created, workerHost, fold)
    for (const replica of [inProcess, worker]) {
      // Second author's facts first: its earlier-timestamped ops rewind the first merge.
      await replica.mergeFacts({ ...facts[1]!, casNodes: [], retentions: [] })
      await replica.mergeFacts({ ...facts[0]!, casNodes: [], retentions: [] })
    }
    expect(worker.revision().stateRoot).toBe(inProcess.revision().stateRoot)
    expect(worker.revision().digest).toBe(inProcess.revision().digest)
    expect(calls).toBeGreaterThan(260)
    for (const topic of ['notes', 'counter', 'ledger']) {
      expect((await worker.query(topic)).value).toEqual((await inProcess.query(topic)).value)
    }
    expect((await worker.query('notes', 'n9')).value).toEqual((await inProcess.query('notes', 'n9')).value)
    expect(await worker.opOutcome(first)).toBe(await inProcess.opOutcome(first))
  }, 120_000)

  it.each([
    { name: 'fail to start', endpoint: (): ReducerWorkerEndpoint => {
      let fail: ((error: Error) => void) | undefined
      setTimeout(() => fail?.(new Error('no nested workers')), 5)
      return { postMessage: () => undefined, onMessage: () => undefined, onError: listener => { fail = listener }, terminate: () => undefined }
    } },
    { name: 'never start', endpoint: (): ReducerWorkerEndpoint => ({ postMessage: () => undefined, onMessage: () => undefined, onError: () => undefined, terminate: () => undefined }) },
  ])('runs reducers in process when workers $name', async ({ endpoint }) => {
    const a = await member()
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: { 'app/counter': COUNTER },
      topics: { counter: { module: 'app/counter', initialState: 0 } },
    })
    let spawned = 0
    const broken = createWorkerReducerHost({ spawn: () => { spawned++; return endpoint() }, startupTimeoutMs: 200 })
    hosts.push(broken)
    const session = await open(a, created, broken)
    for (let i = 0; i < 3; i++) {
      expect((await (await session.submit({ authorTimestampMs: BigInt(1_000 + i), updates: [{ topic: 'counter', input: {} }] })).materialized()).outcome).toBe('accepted')
    }
    expect((await session.query('counter')).value).toBe(3)
    // Calls never waited for it; the host gives the workers up after the startup timeout.
    for (let i = 0; i < 200 && !broken.degraded; i++) await new Promise(resolve => setTimeout(resolve, 10))
    expect(broken.degraded).toBe(true)
    expect(spawned).toBeGreaterThan(0)
    expect(spawned).toBeLessThanOrEqual(2)
  })

  it('never waits for a worker to start: calls run in process until it listens, then on the worker', async () => {
    // Browser semantics: a dedicated Worker listens only once its module and the reducer code it
    // imports on demand have loaded, and a message delivered before that is lost. Here the worker
    // takes 1.5 s to load (a slow or failing network): the session opens and materializes meanwhile.
    let done = 0
    const late = (): ReducerWorkerEndpoint => {
      let toHost: ((message: unknown) => void) | undefined
      let toWorker: ((message: unknown) => void) | undefined
      setTimeout(() => {
        serveReducerWorker({
          postMessage: message => { if ((message as { t?: string }).t === 'done') done++; setTimeout(() => toHost?.(message), 0) },
          onMessage: listener => { toWorker = listener },
        })
      }, 1_500)
      return {
        postMessage: message => { setTimeout(() => toWorker?.(message), 0) },
        onMessage: listener => { toHost = listener },
        onError: () => undefined,
        terminate: () => undefined,
      }
    }
    const a = await member()
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: { 'app/counter': COUNTER },
      topics: { counter: { module: 'app/counter', initialState: 0 } },
    })
    const slow = createWorkerReducerHost({ spawn: late, startupTimeoutMs: 10_000 })
    hosts.push(slow)
    slow.prestart()
    const t0 = performance.now()
    const session = await open(a, created, slow)
    for (let i = 0; i < 3; i++) {
      expect((await (await session.submit({ authorTimestampMs: BigInt(1_000 + i), updates: [{ topic: 'counter', input: {} }] })).materialized()).outcome).toBe('accepted')
    }
    expect((await session.query('counter')).value).toBe(3)
    expect(performance.now() - t0).toBeLessThan(1_200)
    expect(slow.workersReady).toBe(false)
    expect(done).toBe(0)
    // Once it listens, the worker serves calls (none of the messages posted before were lost).
    await workersReady(slow)
    for (let i = 3; i < 6; i++) {
      expect((await (await session.submit({ authorTimestampMs: BigInt(1_000 + i), updates: [{ topic: 'counter', input: {} }] })).materialized()).outcome).toBe('accepted')
    }
    expect((await session.query('counter')).value).toBe(6)
    expect(slow.degraded).toBe(false)
    expect(done).toBeGreaterThanOrEqual(3)
  }, 20_000)

  it('with deferStart, starts no worker before start(): calls run in process until then', async () => {
    let spawned = 0, done = 0
    const inline = (): ReducerWorkerEndpoint => {
      spawned++
      let toHost: ((message: unknown) => void) | undefined
      let toWorker: ((message: unknown) => void) | undefined
      serveReducerWorker({
        postMessage: message => { if ((message as { t?: string }).t === 'done') done++; setTimeout(() => toHost?.(message), 0) },
        onMessage: listener => { toWorker = listener },
      })
      return {
        postMessage: message => { setTimeout(() => toWorker?.(message), 0) },
        onMessage: listener => { toHost = listener },
        onError: () => undefined,
        terminate: () => undefined,
      }
    }
    const a = await member()
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: { 'app/counter': COUNTER },
      topics: { counter: { module: 'app/counter', initialState: 0 } },
    })
    const deferred = createWorkerReducerHost({ spawn: inline, deferStart: true })
    hosts.push(deferred)
    const session = await open(a, created, deferred)
    for (let i = 0; i < 2; i++) {
      expect((await (await session.submit({ authorTimestampMs: BigInt(1_000 + i), updates: [{ topic: 'counter', input: {} }] })).materialized()).outcome).toBe('accepted')
    }
    expect((await session.query('counter')).value).toBe(2)
    expect(spawned).toBe(0)
    deferred.start()
    expect(spawned).toBe(2)
    await workersReady(deferred)
    for (let i = 2; i < 4; i++) {
      expect((await (await session.submit({ authorTimestampMs: BigInt(1_000 + i), updates: [{ topic: 'counter', input: {} }] })).materialized()).outcome).toBe('accepted')
    }
    expect((await session.query('counter')).value).toBe(4)
    expect(done).toBeGreaterThanOrEqual(2)
  })

  it('createNodeReducerHost forwards deferStart: no worker thread before start()', async () => {
    const host = createNodeReducerHost({ deferStart: true })
    hosts.push(host)
    expect(host.started).toBe(false)
    await new Promise(resolve => setTimeout(resolve, 50))
    expect(host.workersReady).toBe(false)
    host.start()
    expect(host.started).toBe(true)
    await workersReady(host)
    expect(host.workersReady).toBe(true)
  }, 30_000)

  it('keeps the session live while a reducer call runs for seconds', async () => {
    const [a, b] = await Promise.all([member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
      privateLog: false,
      fuel: 'trusted',
      imports: { 'app/slow': SLOW, 'app/counter': COUNTER },
      topics: { slow: { module: 'app/slow', initialState: null }, counter: { module: 'app/counter', initialState: 0 } },
    })
    // Both on reducer workers (their own each): a reducer call in this test process would stall it.
    const live = await open(a, created, await workersReady(host()))
    const peer = await open(b, created, await workersReady(newHost()))
    const [ca, cb] = createFramedPeerConnectionPair()
    const [linkA, linkB] = await Promise.all([live.connectPeer({ connection: ca }), peer.connectPeer({ connection: cb })])
    closes.push(async () => { await Promise.all([linkA.close(), linkB.close()]) })
    await Promise.all([linkA.synchronize(), linkB.synchronize()])
    const warm = await peer.submit({ authorTimestampMs: 1_000n, operationId: 'warm', updates: [{ topic: 'slow', input: { spin: 10 } }] })
    await warm.materialized()
    for (let i = 0; i < 200 && (await live.query('slow')).value === null; i++) await new Promise(resolve => setTimeout(resolve, 10))
    expect((await live.query('slow')).value).toMatchObject({ n: 1 })

    // Calibrate a ~3.5 s reducer call on this machine (the difference of two calls cancels overheads).
    // Not longer: two workers spin it at once, beside other test files' timing checks.
    const timed = async (spin: number, ts: bigint): Promise<number> => {
      const t0 = performance.now()
      await (await peer.submit({ authorTimestampMs: ts, operationId: `calibrate-${ts}`, updates: [{ topic: 'slow', input: { spin } }] })).materialized()
      return performance.now() - t0
    }
    const base = await timed(10, 1_400n)
    const per = Math.max(1e-6, (await timed(10_000_000, 1_500n) - base) / 10_000_000)
    const spin = Math.min(150_000_000, Math.max(30_000_000, Math.round(3_500 / per)))
    for (let i = 0; i < 400 && ((await live.query('slow')).value as { n?: number } | null)?.n !== 3; i++) await new Promise(resolve => setTimeout(resolve, 10))
    expect((await live.query('slow')).value).toMatchObject({ n: 3 })
    let maxGap = 0, last = performance.now()
    const ticker = setInterval(() => { const now = performance.now(); maxGap = Math.max(maxGap, now - last); last = now }, 10)
    try {
      const long = await peer.submit({ authorTimestampMs: 2_000n, operationId: 'long', updates: [{ topic: 'slow', input: { spin } }] })
      for (let i = 0; i < 500 && !live.factIds('public').has(long.id); i++) await new Promise(resolve => setTimeout(resolve, 5))
      expect(live.factIds('public').has(long.id)).toBe(true)
      const received = performance.now()
      // Let the live session's replay reach the long call (its worker reports it running).
      for (let i = 0; i < 400 && (host().callRunningFor() ?? 0) < 300; i++) await new Promise(resolve => setTimeout(resolve, 10))
      expect(host().callRunningFor()).toBeGreaterThanOrEqual(300)
      const busySince = performance.now()

      // Queries answer from the last committed state meanwhile.
      const q0 = performance.now()
      expect((await live.query('slow')).value).toMatchObject({ n: 3 })
      expect(performance.now() - q0).toBeLessThan(250)
      // A local write is signed and stored at once.
      const w0 = performance.now()
      const own = await live.submit({ authorTimestampMs: 3_000n, operationId: 'own', updates: [{ topic: 'counter', input: {} }] })
      expect(performance.now() - w0).toBeLessThan(250)
      expect(live.factIds('public').has(own.id)).toBe(true)
      // The link keeps working both ways: the peer's next op is stored here, ours reaches the peer.
      const next = await peer.submit({ authorTimestampMs: 4_000n, operationId: 'next', updates: [{ topic: 'counter', input: {} }] })
      const r0 = performance.now()
      for (let i = 0; i < 400 && !(live.factIds('public').has(next.id) && peer.factIds('public').has(own.id)); i++) await new Promise(resolve => setTimeout(resolve, 5))
      expect(live.factIds('public').has(next.id)).toBe(true)
      expect(peer.factIds('public').has(own.id)).toBe(true)
      expect(performance.now() - r0).toBeLessThan(1_000)
      // All of that happened while the long call was still running.
      expect((await live.query('slow')).value).toMatchObject({ n: 3 })
      expect(host().callRunningFor()).toBeGreaterThanOrEqual(performance.now() - busySince)
      expect(performance.now() - received).toBeLessThan(3_000)

      // Then it converges.
      await (await live.submit({ authorTimestampMs: 5_000n, operationId: 'after', updates: [{ topic: 'counter', input: {} }], awaitMaterialized: true })).materialized()
      // The peer replays the same long call on its own worker (slower on a loaded machine).
      for (let i = 0; i < 3_000 && live.revision().stateRoot !== peer.revision().stateRoot; i++) await new Promise(resolve => setTimeout(resolve, 10))
      expect((await live.query('slow')).value).toMatchObject({ n: 4 })
      expect((await live.query('counter')).value).toBe(3)
      expect(live.revision().stateRoot).toBe(peer.revision().stateRoot)
      // The link never dropped.
      expect(live.diagnostics().length).toBe(1)
      expect(peer.diagnostics().length).toBe(1)
    } finally {
      clearInterval(ticker)
    }
    // V8 precise coverage disables optimized JS execution. The full scenario above
    // still runs with coverage; this exact responsiveness ceiling is qualified by
    // the mandatory uninstrumented full-suite jobs on Linux and macOS.
    if (qualifiesUninstrumentedTiming()) expect(maxGap).toBeLessThan(200)
  }, 120_000)
  it('a process exits promptly once its session closes with a reducer call running on a worker (host never closed)', async () => {
    const url = (path: string): string => new URL(path, import.meta.url).href
    const code = `
      import { createSigningIdentity } from ${JSON.stringify(url('../../authority/src/index.ts'))};
      import { MemoryBytesStore } from ${JSON.stringify(url('../../records/src/index.ts'))};
      import { createLogGenesis } from ${JSON.stringify(url('./genesis.ts'))};
      import { openApplicationDevice } from ${JSON.stringify(url('./device.ts'))};
      import { createApplicationSession } from ${JSON.stringify(url('./runtime.ts'))};
      import { createWrapKeyPair, importWrapPrivateKey } from ${JSON.stringify(url('./wrap-keys.ts'))};
      import { createNodeReducerHost } from ${JSON.stringify(url('./native.ts'))};
      const identity = await createSigningIdentity(), pair = await createWrapKeyPair();
      const wrap = { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) };
      const created = await createLogGenesis({
        creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, reader: true, writer: true, administrator: true },
        privateLog: false, fuel: 'trusted', imports: { 'app/slow': ${JSON.stringify(SLOW)} },
        topics: { slow: { module: 'app/slow', initialState: null } },
      });
      const host = createNodeReducerHost();
      for (let i = 0; i < 2000 && !host.workersReady; i++) await new Promise(resolve => setTimeout(resolve, 10));
      if (!host.workersReady) throw Error('workers never ready');
      const session = await createApplicationSession({
        device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: identity, managedWrapKey: wrap }),
        genesis: created.genesisBytes, casNodes: created.casNodes, reducerHost: host,
      });
      // Minutes of work on the consensus worker.
      const long = await session.submit({ authorTimestampMs: 1000n, operationId: 'long', updates: [{ topic: 'slow', input: { spin: 50_000_000_000 } }] });
      long.materialized().catch(() => {});
      for (let i = 0; i < 1000 && (host.callRunningFor() ?? 0) < 200; i++) await new Promise(resolve => setTimeout(resolve, 10));
      if ((host.callRunningFor() ?? 0) < 200) throw Error('the long call never ran on the worker');
      process.send('running');
      await session.close();
      process.disconnect();
    `
    const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', code], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'] })
    let stderr = ''
    child.stderr?.on('data', (bytes: Buffer) => { stderr += bytes.toString() })
    const exited = once(child, 'exit') as Promise<[number | null, NodeJS.Signals | null]>
    try {
      const running = await Promise.race([once(child, 'message').then(() => true), exited.then(() => false)])
      expect(running, stderr).toBe(true)
      // Closing neither waits for the call (minutes of work) nor leaves the busy worker holding the process.
      const t0 = performance.now()
      const [exitCode] = await Promise.race([exited, new Promise<never>((_, reject) => setTimeout(() => { reject(Error(`still running 10 s after its session started closing: ${stderr}`)) }, 10_000))])
      expect(exitCode, stderr).toBe(0)
      expect(performance.now() - t0).toBeLessThan(10_000)
    } finally {
      if (child.exitCode === null && child.signalCode === null) { child.kill('SIGKILL'); await exited }
    }
  }, 60_000)
})
