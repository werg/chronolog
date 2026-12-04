import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { createRequire } from 'node:module'
import { pathToFileURL } from 'node:url'
import { Worker } from 'node:worker_threads'
import { afterAll, afterEach, describe, expect, it } from 'vitest'
import { createSigningIdentity, type SigningIdentity } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { createWorkerReducerHost, serveReducerWorker, type ReducerWorkerEndpoint, type WorkerReducerHost } from '@chronolog/materializer'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { createFramedPeerConnectionPair } from './network-wire.js'
import { createNodeReducerHost } from './native.js'
import { nodeReducerEndpoint } from './reducer-host-node.js'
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

  it('keeps reads, durable writes and peer delivery live while real consensus workers are blocked', async () => {
    const [a, b] = await Promise.all([member(), member()])
    const created = await createLogGenesis({
      creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
      privateLog: false,
      fuel: 'trusted',
      imports: { 'app/slow': SLOW, 'app/counter': COUNTER },
      topics: { slow: { module: 'app/slow', initialState: null }, counter: { module: 'app/counter', initialState: 0 } },
    })
    // Block the real consensus threads at the named reducer's dispatch boundary. CPU speed
    // and concurrent suite load cannot determine whether a call is still running during reads.
    const gate = new Int32Array(new SharedArrayBuffer(Int32Array.BYTES_PER_ELEMENT))
    let entered = 0, bothEntered!: () => void
    const blocked = new Promise<void>(resolve => { bothEntered = resolve })
    const tsx = pathToFileURL(createRequire(import.meta.url).resolve('tsx/esm/api')).href
    const entry = new URL('./reducer-worker-serve.ts', import.meta.url).href
    const code = `
      const { parentPort, workerData } = require('node:worker_threads');
      const gate = new Int32Array(workerData.gate);
      import(${JSON.stringify(tsx)}).then(m => m.register()).then(() => import(${JSON.stringify(entry)})).then(({serveReducerWorkerPort}) => {
        serveReducerWorkerPort({
          postMessage: (message, transfer) => parentPort.postMessage(message, transfer ?? []),
          onMessage: listener => parentPort.on('message', message => {
            if (workerData.lane === 'consensus' && message.t === 'invoke' &&
                message.input.rest.method === 'reduce' && message.input.rest.tx?.operationId === 'long' && Atomics.load(gate, 0) === 0) {
              parentPort.postMessage({t: 'test-held'});
              while (Atomics.load(gate, 0) === 0) Atomics.wait(gate, 0, 0);
            }
            listener(message);
          }),
        });
      });
    `
    const gatedHost = (): WorkerReducerHost => {
      const target = createWorkerReducerHost({ spawn: lane => {
        const endpoint = nodeReducerEndpoint(new Worker(code, { eval: true, workerData: { gate: gate.buffer, lane } }))
        return { ...endpoint, onMessage: listener => endpoint.onMessage(message => {
          if ((message as { t?: string }).t === 'test-held') { if (++entered === 2) bothEntered(); return }
          listener(message)
        }) }
      } })
      hosts.push(target)
      return target
    }
    const waitForFact = (session: ApplicationSession, id: string): Promise<void> => {
      if (session.factIds('public').has(id)) return Promise.resolve()
      return new Promise(resolve => {
        const stop = session.onFacts(() => { if (session.factIds('public').has(id)) { stop(); resolve() } })
        closes.push(async () => { stop() })
      })
    }
    const liveHost = gatedHost(), peerHost = gatedHost()
    const live = await open(a, created, await workersReady(liveHost))
    const peer = await open(b, created, await workersReady(peerHost))
    const [ca, cb] = createFramedPeerConnectionPair()
    const [linkA, linkB] = await Promise.all([live.connectPeer({ connection: ca }), peer.connectPeer({ connection: cb })])
    closes.push(async () => { await Promise.all([linkA.close(), linkB.close()]) })
    const release = (): void => { Atomics.store(gate, 0, 1); Atomics.notify(gate, 0) }
    try {
      await Promise.all([linkA.synchronize(), linkB.synchronize()])
      const warm = await peer.submit({ authorTimestampMs: 1_000n, operationId: 'warm', updates: [{ topic: 'slow', input: { spin: 10 } }] })
      await warm.materialized()
      await waitForFact(live, warm.id)
      await (await live.operations.get(warm.id))!.materialized()
      expect((await live.query('slow')).value).toMatchObject({ n: 1 })
      const long = await peer.submit({ authorTimestampMs: 2_000n, operationId: 'long', updates: [{ topic: 'slow', input: { spin: 10_000 } }] })
      await blocked
      expect(entered).toBe(2)
      expect(live.factIds('public').has(long.id)).toBe(true)
      expect(liveHost.callRunningFor()).not.toBeNull()
      expect(peerHost.callRunningFor()).not.toBeNull()

      // The local query lane, event loop and durable authoring all complete before either
      // consensus worker can answer. No elapsed-time threshold substitutes for that ordering.
      expect((await live.query('slow')).value).toMatchObject({ n: 1 })
      await new Promise<void>(resolve => { setTimeout(resolve, 0) })
      const own = await live.submit({ authorTimestampMs: 3_000n, operationId: 'own', updates: [{ topic: 'counter', input: {} }] })
      expect((await live.inspectOperation(own.id)).stored).toBe(true)
      const next = await peer.submit({ authorTimestampMs: 4_000n, operationId: 'next', updates: [{ topic: 'counter', input: {} }] })
      await Promise.all([waitForFact(live, next.id), waitForFact(peer, own.id)])
      expect(live.factIds('public').has(next.id)).toBe(true)
      expect(peer.factIds('public').has(own.id)).toBe(true)
      expect((await live.query('slow')).value).toMatchObject({ n: 1 })
      expect(Atomics.load(gate, 0)).toBe(0)
      expect(liveHost.callRunningFor()).not.toBeNull()
      expect(peerHost.callRunningFor()).not.toBeNull()

      release()
      const after = await live.submit({ authorTimestampMs: 5_000n, operationId: 'after', updates: [{ topic: 'counter', input: {} }] })
      await after.materialized()
      await waitForFact(peer, after.id)
      await (await peer.operations.get(after.id))!.materialized()
      expect((await live.query('slow')).value).toMatchObject({ n: 2 })
      expect((await live.query('counter')).value).toBe(3)
      expect(live.revision().stateRoot).toBe(peer.revision().stateRoot)
      expect(live.diagnostics().length).toBe(1)
      expect(peer.diagnostics().length).toBe(1)
    } finally { release() }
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
