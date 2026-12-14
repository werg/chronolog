/**
 * One worker pool for reducer calls and compute tasks (docs/KERNEL_WORKER.md "Scheduling" and
 * "Compute tasks"). Where a call runs never changes its answer; these tests pin where it runs.
 *
 * 1. Scheduling, with scripted worker endpoints (no QuickJS): priority order (own > ingest > verify
 *    > long), the cap of active workers, compute chains, input-order batches, the "every worker is
 *    long" fallback for own and ingest work (its nearest refusal: verify work waits), and the nested
 *    ceiling: a chain of calls each waiting on a nested run reaches the ceiling on workers, and one
 *    level past it runs in process with the same answer.
 * 2. Compute tasks on real worker threads: signature receipts equal in process, on one worker and
 *    on two; a worker that ran only tasks never loads QuickJS or SQLite; and a session's peer ingest
 *    comes out identical without a pool, in process, on one worker and on two, with only the
 *    forgeries checked on the session thread when workers run.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import '@chronolog/materializer'
import { createWorkerReducerHost, type ReducerSandbox, type ReducerWorkerEndpoint, type ToWorker, type WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import {
  computePoolCap, kernelComputeTasks, runComputeTask, sameComputeValue, SIGNATURE_RECEIPTS_TASK,
  type ComputePriority, type DomainProgram, type SignatureCheck, type SignedFact,
} from '@chronolog/kernel'
import { clearMLDSA65Memo } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { AnchorStatement, SettlementPolicy } from '../../peer-session/src/log-anchors.js'
import { buildLogGenesis, createLogIdentity, LogSession } from '../../peer-session/src/log-session.js'
import type { DomainLogGenesis, DomainSpec } from '../../peer-session/src/log-session-types.js'
import { createSourceReducerHost } from '../../peer-session/src/test-reducer-host.js'

const TASKS = new Map(kernelComputeTasks.map(task => [task.kind, task]))
const hosts: WorkerReducerHost[] = []
const sandboxes: ReducerSandbox[] = []
afterAll(async () => {
  for (const s of sandboxes.splice(0)) s.dispose()
  for (const h of hosts.splice(0)) await h.close()
})

const tick = (): Promise<void> => new Promise(resolve => { setTimeout(resolve, 0) })
const STUCK = 'stuck: waiting for a worker that never frees up'
/** `promise`'s value, or `STUCK` if it has not settled within `ms` (a call queued where it must not wait). */
const settles = <T>(promise: Promise<T>, ms = 2_000): Promise<T | typeof STUCK> =>
  Promise.race([promise, new Promise<typeof STUCK>(resolve => { setTimeout(() => { resolve(STUCK) }, ms) })])

/**
 * A worker the test drives. Compute tasks it answers as the real worker does (`echo` returns its
 * input); an invocation that offers `derive` asks it (one nested run) and answers with the reply.
 */
class ScriptedWorker {
  readonly started: unknown[] = []
  readonly held: Extract<ToWorker, { t: 'compute' }>[] = []
  readonly invokes: Extract<ToWorker, { t: 'invoke' }>[] = []
  #toHost: ((message: unknown) => void) | null = null
  #rid = 0
  readonly #asks = new Map<number, (value: unknown) => void>()
  constructor(readonly hold: boolean) {}

  readonly endpoint: ReducerWorkerEndpoint = {
    postMessage: raw => {
      const message = raw as ToWorker
      if (message.t === 'compute') {
        this.started.push(message.input)
        if (this.hold) this.held.push(message)
        else queueMicrotask(() => { this.#answer(message) })
      } else if (message.t === 'invoke') {
        this.started.push(message.input.rest.perfLabel)
        this.invokes.push(message)
        void this.#invoke(message)
      } else if (message.t === 'read') {
        const resolve = this.#asks.get(message.rid)
        this.#asks.delete(message.rid)
        resolve?.('value' in message.reply ? message.reply.value : message.reply.error)
      }
    },
    onMessage: listener => { this.#toHost = listener; queueMicrotask(() => { listener({ t: 'ready' }) }) },
    onError: () => undefined,
    terminate: () => undefined,
  }

  #answer(message: Extract<ToWorker, { t: 'compute' }>): void {
    const value = message.kind === 'echo' ? message.input : runComputeTask(TASKS, message.kind, message.input)
    this.#toHost!({ t: 'done', id: message.id, value, puts: [], reads: [], perf: { 'scripted.task': 1 } })
  }

  /** Answer the oldest held task. */
  release(): void { this.#answer(this.held.shift()!) }

  async #invoke(message: Extract<ToWorker, { t: 'invoke' }>): Promise<void> {
    let value: unknown = { ok: true, value: message.input.rest.perfLabel ?? null }
    if (message.input.hostReads.includes('derive')) {
      const rid = ++this.#rid
      const reply = new Promise<unknown>(resolve => { this.#asks.set(rid, resolve) })
      this.#toHost!({ t: 'read', rid, id: message.id, read: { kind: 'derive', payload: { request: { level: message.input.rest.perfLabel } } } })
      value = { ok: true, value: await reply as never }
    }
    this.#toHost!({ t: 'done', id: message.id, value, puts: [], reads: [], perf: {} })
  }
}

function scriptedHost(options: { maxWorkers: number; nestedWorkers?: number; spareAfterMs?: number; hold?: boolean }): { host: WorkerReducerHost; workers: ScriptedWorker[] } {
  const workers: ScriptedWorker[] = []
  const host = createWorkerReducerHost({
    maxWorkers: options.maxWorkers,
    ...(options.nestedWorkers === undefined ? {} : { nestedWorkers: options.nestedWorkers }),
    spareAfterMs: options.spareAfterMs ?? 60_000,
    spawn: () => { const w = new ScriptedWorker(options.hold ?? true); workers.push(w); return w.endpoint },
  })
  hosts.push(host)
  return { host, workers }
}

/** A sandbox (so the host starts its first worker), and that worker listening. */
async function opened(host: WorkerReducerHost): Promise<ReducerSandbox> {
  const sandbox = host.sandbox({})
  sandboxes.push(sandbox)
  for (let i = 0; i < 20 && !host.workersReady; i++) await tick()
  expect(host.workersReady).toBe(true)
  return sandbox
}

describe('one pool: scheduling', () => {
  it('caps active workers at hardwareConcurrency − 1, at least one, one on a phone; no spawn means in process', () => {
    expect(computePoolCap({ hardwareConcurrency: 8 })).toBe(7)
    expect(computePoolCap({ hardwareConcurrency: 1 })).toBe(1)
    expect(computePoolCap({ hardwareConcurrency: 16, mobile: true })).toBe(1)
    expect(createWorkerReducerHost().cap).toBe(0)
    const host = createWorkerReducerHost({ spawn: () => new ScriptedWorker(true).endpoint, maxWorkers: 3, nestedWorkers: 2 })
    expect([host.cap, host.ceiling]).toEqual([3, 5])
  })

  it('hands a free worker to own work first, then ingest, backlog and long runs, first come first served within one', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1 })
    await opened(host)
    const done: unknown[] = []
    const run = (input: string, priority: ComputePriority) => host.runTask('echo', input, { priority }).then(v => { done.push(v) })
    const all = [run('long-1', 'long'), run('long-2', 'long'), run('verify-1', 'verify'), run('ingest-1', 'ingest'), run('own-1', 'own'), run('ingest-2', 'ingest')]
    await tick()
    expect(workers[0]!.started).toEqual(['long-1'])
    // At the cap: no second worker started for the five waiting
    expect(workers).toHaveLength(1)
    for (let i = 0; i < 6; i++) { workers[0]!.release(); await tick() }
    await Promise.all(all)
    expect(done).toEqual(['long-1', 'own-1', 'ingest-1', 'ingest-2', 'verify-1', 'long-2'])
    // At the cap: nothing more started, five calls waited
    expect(host.poolStats()).toMatchObject({ workers: 1, spawned: 1, waited: 5, computeTasks: 6, inProcessCalls: 0, byPriority: { own: 1, ingest: 2, verify: 1, long: 2 } })
    expect(perfCounters()['pool.worker:scripted.task']).toBeGreaterThanOrEqual(6)
  })

  it('keeps one compute chain sequential while other work takes a free worker', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 2 })
    await opened(host)
    const d1 = host.runTask('echo', 'd1', { chain: 'd' })
    const d2 = host.runTask('echo', 'd2', { chain: 'd', priority: 'own' })
    const e1 = host.runTask('echo', 'e1')
    await tick()
    for (let i = 0; i < 20 && workers.length < 2; i++) await tick()
    for (let i = 0; i < 20 && !workers.some(w => w.started.includes('e1')); i++) await tick()
    // d2 waits for d1 though it is more urgent and a worker is free
    expect(workers.flatMap(w => w.started).sort()).toEqual(['d1', 'e1'])
    for (const w of workers) while (w.held.length > 0) w.release()
    await tick(); await tick()
    expect(workers.flatMap(w => w.started).sort()).toEqual(['d1', 'd2', 'e1'])
    for (const w of workers) while (w.held.length > 0) w.release()
    expect(await Promise.all([d1, d2, e1])).toEqual(['d1', 'd2', 'e1'])
  })

  it('returns a batch in input order whichever part finished first', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 2 })
    await opened(host)
    const out = host.runBatch<SignatureCheck, readonly string[]>(SIGNATURE_RECEIPTS_TASK, [[], [], [], []].map(() => ({ mldsa: { publicKey: new Uint8Array(1), message: new Uint8Array(0), signature: new Uint8Array(1) } })), { partSize: 1 })
    for (let i = 0; i < 20 && workers.filter(w => w.held.length > 0).length < 2; i++) await tick()
    for (let round = 0; round < 2; round++) {
      workers[1]!.release(); await tick()
      workers[0]!.release(); await tick()
    }
    expect(await out).toEqual([[], [], [], []])
    expect(host.poolStats().computeTasks).toBe(4)
  })

  it('runs own and ingest work in process when every worker the cap allows runs long; backlog work waits', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1, spareAfterMs: 0 })
    await opened(host)
    const long = host.runTask('echo', 'linux-boot', { priority: 'long' })
    await new Promise(resolve => { setTimeout(resolve, 5) })
    // The in-process endpoint serves the same kernel tasks: the answer is the same
    expect(await settles(host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'own' }))).toEqual([])
    expect(await settles(host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'ingest' }))).toEqual([])
    expect(host.poolStats()).toMatchObject({ longInProcess: 2, inProcessCalls: 2, spawned: 1 })
    const backlog = host.runTask('echo', 'backlog', { priority: 'verify' })
    await tick()
    expect(workers[0]!.started).toEqual(['linux-boot'])
    workers[0]!.release()
    await tick()
    workers[0]!.release()
    expect(await Promise.all([long, backlog])).toEqual(['linux-boot', 'backlog'])
    expect(host.poolStats()).toMatchObject({ longInProcess: 2, waited: 1 })
  })

  /** Calls 0..depth-1 each wait on a nested run (a `derive` host read); the innermost run is a compute task. */
  async function nestedChain(depth: number) {
    const { host, workers } = scriptedHost({ maxWorkers: 1, nestedWorkers: 2, hold: false })
    const sandbox = await opened(host)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const call = (level: number): Promise<unknown> => sandbox.invoke({
      cas, topics: {}, state: null, perfLabel: `level-${level}`,
      derive: {
        resolve: async () => { answers.set(level, level + 1 < depth ? await call(level + 1) : await host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'own' })) },
        answer: () => answers.get(level),
      },
    } as never)
    const answers = new Map<number, unknown>()
    const result = await settles(call(0))
    return { result, stats: host.poolStats(), workers: workers.length }
  }

  it('lets nested runs hold workers up to the ceiling, and runs one level past it in process with the same answer', async () => {
    // Ceiling = cap 1 + 2 nested: two waiting calls and the innermost run fit on three workers
    const atLimit = await nestedChain(2)
    expect(atLimit.stats).toMatchObject({ nestedInProcess: 0, spawned: 3, computeTasks: 1 })
    const past = await nestedChain(3)
    expect(past.stats).toMatchObject({ nestedInProcess: 1, spawned: 3 })
    expect(sameComputeValue(past.result, { ok: true, value: { ok: true, value: { ok: true, value: [] } } })).toBe(true)
    expect(sameComputeValue(atLimit.result, { ok: true, value: { ok: true, value: [] } })).toBe(true)
  })

  it('never posts a call\'s priority: the message a worker gets and the answer are the same under every priority', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1 })
    const sandbox = await opened(host)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const answers: unknown[] = []
    for (const priority of ['own', 'ingest', 'verify', 'long', undefined] as const) {
      answers.push(await sandbox.invoke({ cas, topics: {}, state: null, perfLabel: 'same', ...(priority === undefined ? {} : { priority }) } as never))
    }
    const posted = workers[0]!.invokes.map(m => JSON.stringify(m.input))
    expect(posted).toHaveLength(5)
    // (The first message also carries what the worker's mirror of this sandbox did not hold yet)
    expect(new Set(posted.slice(1)).size).toBe(1)
    for (const message of posted) expect(message).not.toContain('priority')
    expect(new Set(answers.map(a => JSON.stringify(a))).size).toBe(1)
  })
})

// ---------------------------------------------------------------------------
// Compute tasks on real worker threads, and a session's ingest
// ---------------------------------------------------------------------------

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const DOMAIN: DomainSpec = { domain: 'notes', label: 'public', isDefaultDomain: true, topics: ['list'] }
const POLICY = { signers: { roles: ['owner'] }, slackMs: 1_000, intervalMs: 0 } as const satisfies SettlementPolicy
const NOTES = 12

function sessionOptions(genesis: DomainLogGenesis, identity: ReturnType<typeof createLogIdentity>, clock: { t: number }, computePool?: WorkerReducerHost) {
  return {
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST],
    initialBindings: genesis.domains.map(d => ({ domain: d.domain, topic: d.topics[0]!, programHash: LIST.hash, initialState: [] })),
    now: () => clock.t,
    ...(computePool === undefined ? {} : { computePool }),
  }
}

const forged = <T extends { readonly signature: Uint8Array }>(x: T): T => {
  const signature = x.signature.slice()
  signature[7] ^= 1
  return { ...x, signature }
}

describe('one pool: compute tasks on worker threads', () => {
  let genesis: DomainLogGenesis
  let authorityFacts: SignedFact[]
  let notes: SignedFact[]
  let anchors: AnchorStatement[]
  let readAt: number

  beforeAll(async () => {
    const clock = { t: 10_000 }
    const owner = createLogIdentity({ accountId: 'owner' })
    const built = buildLogGenesis({ creator: owner, createdAtMs: clock.t, settlement: POLICY, domains: [DOMAIN] })
    genesis = built.genesis
    authorityFacts = built.facts
    const writer = new LogSession(sessionOptions(genesis, owner, clock))
    await writer.ingestPeerFacts('authority', authorityFacts)
    const ids: string[] = []
    for (let i = 0; i < NOTES; i++) {
      clock.t += 10
      ids.push((await writer.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: `note ${i}` })).factId)
    }
    clock.t += 5_000
    anchors = [...await writer.publishAnchors()].filter(s => s.domain === 'notes')
    notes = (await writer.peerFacts('notes', ids)).facts
    readAt = clock.t
    expect(notes).toHaveLength(NOTES)
    expect(anchors.length).toBeGreaterThan(0)
  })

  /** A Node worker host with `n` workers allowed and its first listening. */
  async function workerHost(n: number): Promise<WorkerReducerHost> {
    const host = createSourceReducerHost({ maxWorkers: n })
    hosts.push(host)
    sandboxes.push(host.sandbox({}))
    for (let i = 0; i < 3_000 && !host.workersReady && !host.degraded; i++) await new Promise(resolve => setTimeout(resolve, 10))
    expect([host.workersReady, host.degraded]).toEqual([true, false])
    return host
  }

  it('gives the same receipts in process, on one worker and on two, none for a forgery, without loading QuickJS or SQLite', async () => {
    const checks: SignatureCheck[] = [...notes.map(fact => ({ fact })), { fact: forged(notes[0]!) }]
    const inProcess = createWorkerReducerHost()
    hosts.push(inProcess)
    resetPerfCounters()
    const answers: (readonly string[])[][] = []
    for (const host of [inProcess, await workerHost(1), await workerHost(2)]) {
      clearMLDSA65Memo()
      answers.push(await host.runBatch<SignatureCheck, readonly string[]>(SIGNATURE_RECEIPTS_TASK, checks, { partSize: 3 }))
    }
    expect(sameComputeValue(answers[1], answers[0])).toBe(true)
    expect(sameComputeValue(answers[2], answers[0])).toBe(true)
    expect(answers[0]!.slice(0, NOTES).every(r => r.length === 1)).toBe(true)
    expect(answers[0]![NOTES]).toEqual([])
    const counters = perfCounters()
    expect(counters['pool.worker:compute.task:signature-receipts']).toBeGreaterThanOrEqual(10)
    // Only tasks ran on those workers: no sandbox opened, no SQLite loaded, on any thread
    for (const name of ['reducer-worker.sandbox.open', 'reducer-worker.sqlite.load']) {
      expect(counters[name]).toBeUndefined()
      expect(counters[`pool.worker:${name}`]).toBeUndefined()
    }
  })

  it('ingests the same facts and anchors without a pool, in process, on one worker and on two', async () => {
    const configs: [string, () => Promise<WorkerReducerHost | undefined>][] = [
      ['none', async () => undefined],
      ['in-process', async () => { const h = createWorkerReducerHost(); hosts.push(h); return h }],
      ['1 worker', () => workerHost(1)],
      ['2 workers', () => workerHost(2)],
    ]
    const outcomes: unknown[] = []
    const verifies: Record<string, number> = {}
    for (const [name, make] of configs) {
      const pool = await make()
      clearMLDSA65Memo()
      resetPerfCounters()
      const reader = new LogSession(sessionOptions(genesis, createLogIdentity({ accountId: 'reader' }), { t: readAt }, pool))
      const authority = await reader.ingestPeerFacts('authority', authorityFacts)
      const facts = await reader.ingestPeerFacts('notes', [...notes, forged(notes[3]!)])
      const anchored = await reader.ingestPeerAnchors('notes', [...anchors, forged(anchors[0]!)])
      outcomes.push({
        authority, facts, anchored,
        state: reader.getEngine('notes').getTopicState('list'),
        final: reader.finalCommands('notes', { limit: 1000 }).map(c => c.parts[0]),
        status: facts.accepted.map(id => reader.factStatus('notes', id)),
      })
      const counters = perfCounters()
      verifies[name] = counters['mldsa65.verify'] ?? 0
      if (pool !== undefined && pool.cap > 0) {
        expect(counters['pool.signatures.receipts']).toBe(authorityFacts.length + NOTES + anchors.length)
        expect(counters['pool.worker:mldsa65.verify']).toBeGreaterThanOrEqual(authorityFacts.length + NOTES + anchors.length)
      }
    }
    for (const outcome of outcomes.slice(1)) expect(outcome).toEqual(outcomes[0])
    expect(outcomes[0]).toMatchObject({ facts: { rejected: 1 }, anchored: { rejected: 1 } })
    expect((outcomes[0] as { state: unknown[] }).state).toHaveLength(NOTES)
    // Without workers every signature is checked once on the session thread; with them, only the two forgeries
    expect(verifies['none']).toBe(authorityFacts.length + NOTES + anchors.length + 2)
    expect(verifies['in-process']).toBe(verifies['none'])
    expect(verifies['1 worker']).toBe(2)
    expect(verifies['2 workers']).toBe(2)
  })
})
