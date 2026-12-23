/**
 * One worker pool for reducer calls and compute tasks (docs/KERNEL_WORKER.md "Scheduling" and
 * "Compute tasks"). Where a call runs never changes its answer; these tests pin where it runs.
 *
 * 1. Scheduling, with scripted worker endpoints (no QuickJS): priority order (own > ingest > verify
 *    > long), the cap of active workers, compute chains, input-order batches, the "every worker is
 *    long" fallback for own and ingest work, arriving or already queued (its nearest refusal: verify
 *    work waits), the nested ceiling (a chain of calls each waiting on a nested run reaches the
 *    ceiling on workers, and one level past it runs in process with the same answer), a nested run
 *    served before queued work, calls left waiting when the last worker failed, a worker still
 *    running an aborted call, compute tasks whose jets workers cannot run, and this device's writes
 *    folded as own work ahead of a peer's.
 * 2. Compute tasks on real worker threads: signature receipts equal in process, on one worker and
 *    on two; a worker that ran only tasks never loads QuickJS or SQLite; and a session's peer ingest
 *    comes out identical without a pool, in process, on one worker and on two, with only the
 *    forgeries checked on the session thread when workers run.
 */
import { give, given, badlySigned } from '../../peer-session/src/entries.fixture.js'
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import '@chronolog/materializer'
import { createWorkerReducerHost, type ReducerSandbox, type ReducerWorkerEndpoint, type ToWorker, type WorkerReducerHost } from '@chronolog/materializer/reducer-host'
import type { DeriveScheduling } from '@chronolog/materializer'
import {
  ComputeSkippedError,
  computePoolCap,
  JetRegistry,
  kernelComputeTasks,
  PREWARM_MIN_CHECKS,
  prewarmSignatures,
  runComputeTask,
  sameComputeValue,
  SIGNATURE_RECEIPTS_TASK,
  type ChronologJet,
  type ComputePriority,
  type DomainFoldContext,
  type DomainProgram,
  type SignatureCheck,
  type WireJetReport,
  type Entry,
  decodeAnyEntry,
  entryId,
  entryRoot,
  sealChecks,
} from '@chronolog/kernel'
import { clearMLDSA65Memo } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import type { AnchorStatement, SettlementPolicy } from '../../peer-session/src/log-anchors.js'
import { buildLogGenesis, createLogIdentity, LogSession } from '../../peer-session/src/log-session.js'
import type { DomainLogGenesis, DomainOptions } from '../../peer-session/src/log-session-types.js'
import { ModulePrograms } from '../../peer-session/src/log-programs.js'
import { bindingProgramHash } from '../../peer-session/src/datalog-authority.js'
import { DEFAULT_INTERPRETER, QUICKJS_INTERPRETER_REF } from '../../peer-session/src/program-registry.js'
import { createSourceReducerHost } from '../../peer-session/src/test-reducer-host.js'
import type { AuthoredEntry } from '@chronolog/peer-session'

const TASKS = new Map(kernelComputeTasks.map(task => [task.kind, task]))
const hosts: WorkerReducerHost[] = []
const sandboxes: ReducerSandbox[] = []
afterAll(async () => {
  for (const s of sandboxes.splice(0)) s.dispose()
  for (const h of hosts.splice(0)) await h.close()
})

/**
 * Work a test starts and awaits later. Should an assertion fail first, that work is still in flight
 * when `afterAll` disposes its sandbox and closes its pool, and rejects (`SANDBOX_DISPOSED`,
 * `REDUCER_HOST_CLOSED`) with nobody awaiting it: marked handled here, so the failure shows as the
 * assertion alone. A test awaiting the work still sees each rejection.
 */
const started = <T>(work: Promise<T>): Promise<T> => { work.catch(() => undefined); return work }
const tick = (): Promise<void> => new Promise(resolve => { setTimeout(resolve, 0) })
const STUCK = 'stuck: waiting for a worker that never frees up'
/** `promise`'s value, or `STUCK` if it has not settled within `ms` (a call queued where it must not wait). */
const settles = <T>(promise: Promise<T>, ms = 2_000): Promise<T | typeof STUCK> =>
  Promise.race([promise, new Promise<typeof STUCK>(resolve => { setTimeout(() => { resolve(STUCK) }, ms) })])

/**
 * A worker the test drives. Compute tasks it answers as the real worker does (`echo` returns its
 * input); an invocation that offers `derive` asks it (one nested run) and answers with the reply;
 * one labelled `hold` waits for `answerHeld`.
 */
class ScriptedWorker {
  readonly modules: string[] = []
  compiled(moduleHash: string, module: WebAssembly.Module): void {
    this.#toHost!({ t: 'wasm-continuation', moduleHash, module })
  }
  readonly started: unknown[] = []
  readonly held: Extract<ToWorker, { t: 'compute' }>[] = []
  readonly invokes: Extract<ToWorker, { t: 'invoke' }>[] = []
  readonly heldInvokes: Extract<ToWorker, { t: 'invoke' }>[] = []
  #toHost: ((message: unknown) => void) | null = null
  #onError: ((error: Error) => void) | null = null
  #rid = 0
  readonly #asks = new Map<number, (value: unknown) => void>()
  constructor(readonly hold: boolean) {}

  /** The thread dies (its calls in flight fail). */
  crash(): void { this.#onError?.(new Error('scripted crash')) }

  /** Answer the oldest held invocation, with what its jets did. */
  answerHeld(jets?: WireJetReport): void {
    const message = this.heldInvokes.shift()
    expect(message, 'a held invocation to answer').toBeDefined()
    if (message === undefined) return
    this.#toHost!({ t: 'done', id: message.id, value: { ok: true, value: 'held' }, puts: [], reads: [], topics: [], perf: {}, ...(jets === undefined ? {} : { jets }) })
  }

  readonly endpoint: ReducerWorkerEndpoint = {
    postMessage: raw => {
      const message = raw as ToWorker
      if (message.t === 'wasm-continuation') this.modules.push(message.moduleHash)
      else if (message.t === 'compute') {
        this.started.push(message.input)
        if (this.hold) this.held.push(message)
        else queueMicrotask(() => { this.#answer(message) })
      } else if (message.t === 'invoke') {
        this.started.push(message.input.rest.perfLabel)
        this.invokes.push(message)
        if (message.input.rest.perfLabel === 'hold') this.heldInvokes.push(message)
        else void this.#invoke(message)
      } else if (message.t === 'job') {
        this.started.push(`job:${message.job.kind}`)
        // A job whose inputs are `hold` runs until the test ends: long work holding its worker
        if ((message.job as { inputs?: unknown }).inputs === 'hold') return
        queueMicrotask(() => { this.#toHost!({ t: 'done', id: message.id, value: { output: 'scripted job' }, puts: [], reads: [], topics: [], perf: {} }) })
      } else if (message.t === 'read') {
        const resolve = this.#asks.get(message.rid)
        this.#asks.delete(message.rid)
        resolve?.('value' in message.reply ? message.reply.value : message.reply.error)
      }
    },
    onMessage: listener => { this.#toHost = listener; queueMicrotask(() => { listener({ t: 'ready' }) }) },
    onError: listener => { this.#onError = listener },
    terminate: () => undefined,
  }

  #answer(message: Extract<ToWorker, { t: 'compute' }>): void {
    const value = message.kind === 'echo' ? message.input : runComputeTask(TASKS, message.kind, message.input)
    this.#toHost!({ t: 'done', id: message.id, value, puts: [], reads: [], topics: [], perf: { 'scripted.task': 1 } })
  }

  /** Answer the oldest held task. */
  release(): void {
    const message = this.held.shift()
    expect(message, 'a held task to answer').toBeDefined()
    if (message !== undefined) this.#answer(message)
  }

  async #invoke(message: Extract<ToWorker, { t: 'invoke' }>): Promise<void> {
    let value: unknown = { ok: true, value: message.input.rest.perfLabel ?? null }
    if (message.input.hostReads.includes('derive')) {
      const rid = ++this.#rid
      const reply = new Promise<unknown>(resolve => { this.#asks.set(rid, resolve) })
      this.#toHost!({ t: 'read', rid, id: message.id, read: { kind: 'derive', payload: { request: { level: message.input.rest.perfLabel } } }, topics: [] })
      value = { ok: true, value: await reply as never }
    }
    this.#toHost!({ t: 'done', id: message.id, value, puts: [], reads: [], topics: [], perf: {} })
  }
}

/** A worker that fails before it listens (a spawn that cannot load). */
const failingEndpoint = (): ReducerWorkerEndpoint => ({
  postMessage: () => undefined,
  onMessage: () => undefined,
  onError: listener => { queueMicrotask(() => { listener(new Error('scripted spawn failure')) }) },
  terminate: () => undefined,
})

function scriptedHost(options: { maxWorkers: number; nestedWorkers?: number; spareAfterMs?: number; agingMs?: number; hold?: boolean; failFrom?: number }): { host: WorkerReducerHost; workers: ScriptedWorker[] } {
  const workers: ScriptedWorker[] = []
  const host = createWorkerReducerHost({
    maxWorkers: options.maxWorkers,
    ...(options.agingMs === undefined ? {} : { agingMs: options.agingMs }),
    ...(options.nestedWorkers === undefined ? {} : { nestedWorkers: options.nestedWorkers }),
    spareAfterMs: options.spareAfterMs ?? 60_000,
    spawn: index => {
      if (options.failFrom !== undefined && index >= options.failFrom) return failingEndpoint()
      const w = new ScriptedWorker(options.hold ?? true)
      workers.push(w)
      return w.endpoint
    },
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
  it('seeds new workers and shares a compiled module again after eviction', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1 })
    const module = new WebAssembly.Module(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]))
    host.useWasmContinuation('0', module)
    await opened(host)
    expect(workers[0]!.modules).toEqual(['0'])
    for (let i = 0; i <= 8; i++) host.useWasmContinuation(String(i), module)
    host.useWasmContinuation('0', module)
    const worker = workers[0]!
    worker.compiled('local', module)
    expect(worker.modules).toEqual(['0', '1', '2', '3', '4', '5', '6', '7', '8', '0'])
    expect(host.wasmContinuations.has('local')).toBe(true)
    const send = vi.spyOn(worker.endpoint, 'postMessage').mockImplementationOnce(() => {
      throw new DOMException('Cannot clone module', 'DataCloneError')
    })
    try { expect(() => host.useWasmContinuation('unshareable', module)).not.toThrow() }
    finally { send.mockRestore() }
  })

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
    const run = (input: string, priority: ComputePriority) => started(host.runTask('echo', input, { priority }).then(v => { done.push(v) }))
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
    const d1 = started(host.runTask('echo', 'd1', { chain: 'd' }))
    const d2 = started(host.runTask('echo', 'd2', { chain: 'd', priority: 'own' }))
    const e1 = started(host.runTask('echo', 'e1'))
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
    const out = started(host.runBatch<SignatureCheck, readonly string[]>(SIGNATURE_RECEIPTS_TASK, [[], [], [], []].map(() => ({ publicKey: new Uint8Array(1), message: new Uint8Array(0), signature: new Uint8Array(1) })), { partSize: 1 }))
    for (let i = 0; i < 20 && workers.filter(w => w.held.length > 0).length < 2; i++) await tick()
    // Two workers, at the cap, each running one part; the other two parts wait
    expect(workers.map(w => w.held.length)).toEqual([1, 1])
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
    const long = started(host.runTask('echo', 'linux-boot', { priority: 'long' }))
    await new Promise(resolve => { setTimeout(resolve, 5) })
    // The in-process endpoint serves the same kernel tasks: the answer is the same
    expect(await settles(host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'own' }))).toEqual([])
    expect(await settles(host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'ingest' }))).toEqual([])
    expect(host.poolStats()).toMatchObject({ longInProcess: 2, inProcessCalls: 2, spawned: 1 })
    const backlog = started(host.runTask('echo', 'backlog', { priority: 'verify' }))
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
    // A nested call takes what the session's derive read gives it (`DeriveScheduling`), as a derivation table's runs do
    const call = (level: number, run?: DeriveScheduling): Promise<unknown> => sandbox.invoke({
      cas, topics: {}, state: null, perfLabel: `level-${level}`, ...run,
      derive: {
        resolve: async (_request: unknown, _view: unknown, _factId: string | undefined, nested?: DeriveScheduling) => { answers.set(level, level + 1 < depth ? await call(level + 1, nested) : await host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'own' })) },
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

  it('serves a run its parent waits on before queued own work: on a worker started for it, never behind the queue', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1, nestedWorkers: 1 })
    const sandbox = await opened(host)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    let parentAsked!: () => void
    const asked = new Promise<void>(resolve => { parentAsked = resolve })
    let childResult: unknown
    let scheduling: DeriveScheduling | undefined
    const parent = started(sandbox.invoke({
      cas, topics: {}, state: null, perfLabel: 'parent',
      derive: {
        resolve: async (_request: unknown, _view: unknown, _factId: string | undefined, run?: DeriveScheduling) => {
          scheduling = run
          parentAsked()
          childResult = await sandbox.invoke({ cas, topics: {}, state: null, perfLabel: 'child', ...run } as never)
        },
        answer: () => childResult,
      },
    } as never))
    // Own work queued while the parent holds the only worker the cap allows
    const own = started(host.runTask('echo', 'own-1', { priority: 'own' }))
    await asked
    // The session's derive read schedules what it runs as the asking call: its priority, waited on
    expect(scheduling).toEqual({ priority: 'ingest', nested: true })
    // The parent is suspended on its child: one more worker starts; the child takes it first
    for (let i = 0; i < 20 && workers.length < 2; i++) await tick()
    expect(await settles(parent)).toEqual({ ok: true, value: { ok: true, value: 'child' } })
    expect(workers[1]!.started).toEqual(['child', 'own-1'])
    workers[1]!.release()
    expect(await own).toBe('own-1')
    expect(host.poolStats()).toMatchObject({ nestedInProcess: 0, spawned: 2 })
  })

  it('runs a derivation job its caller waits on at the caller\'s priority, in process beside long work; one nobody waits on queues as long work', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1 })
    const sandbox = await opened(host)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const long = started(host.runTask('echo', 'linux-boot', { priority: 'long' }))
    await tick()
    // An input the run refuses at once: in process it answers without a descriptor or a program
    const job = { kind: 'wasi-proc-v3', descriptor: {}, inputs: 5, context: null, partition: 'public' } as never
    const waitedOn = await settles(sandbox.runJob!(job, { cas, priority: 'own', nested: true }))
    expect(waitedOn).toMatchObject({ output: { rejected: 'wasi:invalid_input' } })
    expect(host.poolStats()).toMatchObject({ nestedInProcess: 1, inProcessCalls: 1, waited: 0, byPriority: { own: 1 } })
    // Nobody waits on this one: long work, behind the long call
    const background = started(sandbox.runJob!(job, { cas }))
    await tick()
    expect(host.poolStats()).toMatchObject({ waited: 1, byPriority: { own: 1 } })
    workers[0]!.release()
    expect(await long).toBe('linux-boot')
    expect(await background).toEqual({ output: 'scripted job' })
    expect(workers[0]!.started).toEqual(['linux-boot', 'job:wasi-proc-v3'])
    expect(host.poolStats().byPriority).toMatchObject({ long: 2 })
  })

  it('runs queued own and ingest work in process once every worker the cap allows turns long; queued backlog work keeps waiting', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1, spareAfterMs: 50 })
    await opened(host)
    const long = started(host.runTask('echo', 'linux-boot', { priority: 'long' }))
    await tick()
    // The worker has been busy for less than spareAfterMs: these queue
    const own = started(host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'own' }))
    const backlog = started(host.runTask('echo', 'backlog', { priority: 'verify' }))
    await tick()
    expect(host.poolStats()).toMatchObject({ waited: 2, longInProcess: 0 })
    // Once the long call passes spareAfterMs, the own call runs in process; the backlog keeps waiting
    expect(await settles(own)).toEqual([])
    expect(host.poolStats()).toMatchObject({ longInProcess: 1, inProcessCalls: 1, spawned: 1 })
    expect(workers[0]!.started).toEqual(['linux-boot'])
    workers[0]!.release()
    await tick()
    workers[0]!.release()
    expect(await Promise.all([long, backlog])).toEqual(['linux-boot', 'backlog'])
    expect(workers[0]!.started).toEqual(['linux-boot', 'backlog'])
  })

  it('moves queued own work in process when the worker started for it fails and every counted worker runs a job', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 2, failFrom: 1 })
    const sandbox = await opened(host)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // The one worker runs a job; the own call starts a second worker and queues for it
    void sandbox.runJob!({ kind: 'wasi-proc-v3', descriptor: {}, inputs: 'hold', context: null, partition: 'public' } as never, { cas }).catch(() => undefined)
    await tick()
    expect(workers[0]!.started).toEqual(['job:wasi-proc-v3'])
    const own = started(host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'own' }))
    expect(host.poolStats()).toMatchObject({ spawned: 2, waited: 1 })
    // That worker fails before it listens: the own call does not wait for the job to end
    expect(await settles(own)).toEqual([])
    expect(host.poolStats()).toMatchObject({ longInProcess: 1, inProcessCalls: 1, workers: 1 })
  })

  it('lets a queued long call start within the aging bound under a steady stream of own and ingest calls', async () => {
    const agingMs = 200
    const { host, workers } = scriptedHost({ maxWorkers: 1, agingMs })
    await opened(host)
    const calls: Promise<unknown>[] = [started(host.runTask('echo', 'busy', { priority: 'ingest' }))]
    await tick()
    const t0 = performance.now()
    calls.push(started(host.runTask('echo', 'long-1', { priority: 'long' })))
    let startedAt: number | undefined
    // Every 20 ms one more own and one more ingest call arrive, and the worker finishes one call
    for (let n = 0; startedAt === undefined && performance.now() - t0 < 6 * agingMs; n++) {
      calls.push(started(host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'own' })), started(host.runTask('echo', `ingest-${n}`, { priority: 'ingest' })))
      await new Promise(resolve => setTimeout(resolve, 20))
      workers[0]!.release()
      await tick()
      if (workers[0]!.started.includes('long-1')) startedAt = performance.now() - t0
    }
    // Ranked with ingest after agingMs, and before every ingest call newer than it
    expect(startedAt).toBeDefined()
    expect(startedAt!).toBeLessThan(agingMs + 150)
    expect(host.poolStats().longInProcess).toBeGreaterThan(0)
    for (let i = 0; i < 200 && workers[0]!.held.length > 0; i++) { workers[0]!.release(); await tick() }
    await Promise.all(calls)
  })

  it('never lets urgent work take the last worker a queued long call needs when the cap is two or more', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 2, agingMs: 60_000 })
    await opened(host)
    const calls: Promise<unknown>[] = [started(host.runTask('echo', 'busy-0')), started(host.runTask('echo', 'busy-1'))]
    for (let i = 0; i < 20 && !(workers.length === 2 && workers[1]!.held.length === 1); i++) await tick()
    expect(workers.map(w => w.started)).toEqual([['busy-0'], ['busy-1']])
    calls.push(started(host.runTask('echo', 'long-1', { priority: 'long' })))
    for (let n = 0; n < 3; n++) calls.push(started(host.runTask('echo', `own-${n}`, { priority: 'own' })), started(host.runTask('echo', `ingest-${n}`, { priority: 'ingest' })))
    await tick()
    // The first worker to free up goes to the long call though own work waits: no worker ran long work
    workers[0]!.release()
    await tick()
    expect(workers[0]!.started).toEqual(['busy-0', 'long-1'])
    // The other worker serves the urgent work, most urgent first
    workers[1]!.release()
    await tick()
    expect(workers[1]!.started).toEqual(['busy-1', 'own-0'])
    for (let i = 0; i < 50 && workers.some(w => w.held.length > 0); i++) { for (const w of workers) if (w.held.length > 0) w.release(); await tick() }
    await Promise.all(calls)
  })

  it('runs calls left waiting in process when the last worker fails and no other can start', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1, failFrom: 1 })
    await opened(host)
    const first = started(host.runTask('echo', 'first', { priority: 'verify' }))
    const waiting = started(host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'verify' }))
    await tick()
    expect(host.poolStats()).toMatchObject({ waited: 1, strandedInProcess: 0 })
    // The worker dies; its replacement fails before it listens
    workers[0]!.crash()
    await expect(first).rejects.toThrow('REDUCER_WORKER_FAILED')
    expect(await settles(waiting)).toEqual([])
    expect(host.poolStats()).toMatchObject({ spawned: 2, strandedInProcess: 1, inProcessCalls: 1, workers: 0 })
    // Not degraded: workers ran here, so the next call may start one again
    expect(host.degraded).toBe(false)
  })

  it('keeps a worker still running an aborted call busy until its reply; that late reply\'s divergence report applies', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1 })
    const divergences: unknown[] = []
    const registry = new JetRegistry({ onDivergence: d => { divergences.push(d) } })
    const jet = { jetId: 'safe', version: '1', programHash: 'b'.repeat(64), profileId: 'wasm-pure', worker: { module: 'unused', workerSafe: true }, invoke: () => ({ value: null, usage: { fuel: 0 }, maxCallDepth: 0 }) } as unknown as ChronologJet
    registry.register(jet)
    const sandbox = host.sandbox({ jetRegistry: registry })
    sandboxes.push(sandbox)
    for (let i = 0; i < 20 && !host.workersReady; i++) await tick()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const aborted = started(sandbox.invoke({ cas, topics: {}, state: null, perfLabel: 'hold' } as never))
    await tick()
    // A worker host's sandbox aborts (`ReducerSandbox.abort` is optional for in-process sandboxes only)
    if (sandbox.abort === undefined) throw new Error('a worker host sandbox has no abort')
    sandbox.abort()
    await expect(aborted).rejects.toThrow('REDUCER_CALLS_ABORTED')
    // The worker still runs it: the next call waits instead of being posted there
    const next = started(host.runTask('echo', 'next', { priority: 'own' }))
    await tick()
    expect(workers[0]!.started).toEqual(['hold'])
    expect(host.poolStats()).toMatchObject({ waited: 1 })
    workers[0]!.answerHeld({ hits: 1, audits: 1, quarantined: [{ jetId: 'safe', reason: 'audit-mismatch', divergence: { programHash: jet.programHash, profileId: 'wasm-pure' } }], unavailable: [] })
    await tick()
    expect(registry.isQuarantined('safe')).toBe(true)
    expect(divergences).toHaveLength(1)
    expect(workers[0]!.started).toEqual(['hold', 'next'])
    workers[0]!.release()
    expect(await next).toBe('next')
  })

  it('runs a compute task in process when its jets hold a live one workers cannot run; with a worker-safe one, on a worker', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1, hold: false })
    await opened(host)
    const jetOf = (jetId: string, workerSafe: boolean) => ({ jetId, version: '1', programHash: 'c'.repeat(64), worker: { module: 'unused', workerSafe }, invoke: () => ({ value: null, usage: { fuel: 0 }, maxCallDepth: 0 }) }) as unknown as ChronologJet
    const here = new JetRegistry()
    here.register(jetOf('session-only', false))
    expect(await host.runTask(SIGNATURE_RECEIPTS_TASK, [], { jets: here })).toEqual([])
    expect([host.poolStats().inProcessCalls, workers[0]!.started]).toEqual([1, []])
    // Quarantined, or worker-safe: the task goes to the worker
    here.quarantine('session-only', 'test')
    const safe = new JetRegistry()
    safe.register(jetOf('everywhere', true))
    expect(await host.runTask(SIGNATURE_RECEIPTS_TASK, [], { jets: here })).toEqual([])
    expect(await host.runTask(SIGNATURE_RECEIPTS_TASK, [], { jets: safe })).toEqual([])
    expect([host.poolStats().inProcessCalls, workers[0]!.started]).toEqual([1, [[], []]])
  })

  it('folds this device\'s write as own work: it overtakes a peer\'s fact queued before it', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1 })
    const sandbox = await opened(host)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const me = 'd'.repeat(64)
    const peer = 'e'.repeat(64)
    const programs = new ModulePrograms({ logId: 'f'.repeat(64), cas, sandbox, localAuthor: me })
    const spec = { domain: 'app', topics: ['list'], module: `cas:sha256-${'0'.repeat(64)}`, exportName: 'default', imports: {}, builtins: {}, initialState: null, interpreter: DEFAULT_INTERPRETER, interpreterRef: QUICKJS_INTERPRETER_REF }
    const program = programs.forBinding({ ...spec, programHash: bindingProgramHash(spec), revision: 0, boundMs: [0], sinceMs: 0 })
    // `reduce` may answer synchronously (MaybePromise): an async wrapper calls it at once and catches either way
    const fold = (authorHex: string) => (async () => program.reduce(null, 'add', authorHex, {
      label: 'public', meter: { remaining: 1_000 }, beforeWork: () => undefined, resultOf: () => undefined, readableTopics: () => ({}), topicPrograms: () => new Map(), authorityGrants: () => undefined, declaredCapabilities: () => undefined, foldHeads: () => undefined,
      intentId: '2'.repeat(64), factId: '3'.repeat(64), authorHex, commandId: 'c', effectiveTimeMs: 1,
      updates: [{ topic: 'list', command: 'add', input: authorHex }], updateIndex: 0, expects: [], content: [],
    } as unknown as DomainFoldContext))().catch(() => undefined)
    // Long work holds the only worker; the peer's fact queues first, then this device's write
    const long = started(host.runTask('echo', 'linux-boot', { priority: 'long' }))
    await tick()
    const folds = [fold(peer), fold(me)]
    await tick()
    workers[0]!.release()
    await Promise.all(folds)
    expect(await long).toBe('linux-boot')
    expect(workers[0]!.invokes.map(m => (m.input.rest.tx as { author: string }).author)).toEqual([me, peer])
    expect(host.poolStats().byPriority).toMatchObject({ own: 1, ingest: 1, long: 1 })
  })

  it('runs an opportunistic task only on a free worker: busy, it is skipped, never queued; a signature prewarm skips small batches', async () => {
    const { host, workers } = scriptedHost({ maxWorkers: 1, hold: false })
    await opened(host)
    expect(await host.runTask(SIGNATURE_RECEIPTS_TASK, [], { opportunistic: true })).toEqual([])
    const blocker = scriptedHost({ maxWorkers: 1 })
    await opened(blocker.host)
    const long = started(blocker.host.runTask('echo', 'linux-boot', { priority: 'long' }))
    await tick()
    expect(await settles(blocker.host.runTask(SIGNATURE_RECEIPTS_TASK, [], { priority: 'own', opportunistic: true }).catch((error: unknown) => error))).toBeInstanceOf(ComputeSkippedError)
    expect(blocker.host.poolStats()).toMatchObject({ waited: 0, inProcessCalls: 0, longInProcess: 0 })
    blocker.workers[0]!.release()
    expect(await long).toBe('linux-boot')
    // Fewer checks than PREWARM_MIN_CHECKS: not sent at all
    const check = { publicKey: new Uint8Array(1), message: new Uint8Array(0), signature: new Uint8Array(1) }
    const before = workers[0]!.started.length
    expect(await prewarmSignatures(host, Array.from({ length: PREWARM_MIN_CHECKS - 1 }, () => check))).toBe(0)
    expect(workers[0]!.started.length).toBe(before)
    expect(await prewarmSignatures(host, Array.from({ length: PREWARM_MIN_CHECKS }, () => check))).toBe(0)
    expect(workers[0]!.started.length).toBe(before + 1)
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
    for (const message of posted) expect(message).not.toMatch(/priority|nested/u)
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
const DOMAIN: DomainOptions = { domain: 'notes', isDefaultDomain: true, topics: ['list'] }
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

describe('one pool: compute tasks on worker threads', () => {
  let genesis: DomainLogGenesis
  let authorityFacts: readonly AuthoredEntry[]
  let notes: AuthoredEntry[]
  let anchors: AnchorStatement[]
  let readAt: number

  beforeAll(async () => {
    const clock = { t: 10_000 }
    const owner = createLogIdentity()
    const built = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, domains: [DOMAIN] })
    genesis = built.genesis
    authorityFacts = built.entries
    const writer = new LogSession(sessionOptions(genesis, owner, clock))
    await give(writer, 'authority', authorityFacts)
    const ids: string[] = []
    for (let i = 0; i < NOTES; i++) {
      clock.t += 10
      ids.push((await writer.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: `note ${i}` })).factId)
    }
    clock.t += 5_000
    anchors = [...await writer.publishAnchors()].filter(s => s.domain === 'notes')
    notes = await given(writer, 'notes', ids)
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
    const checks: SignatureCheck[] = [...notes, badlySigned(notes[0]!)].flatMap(({ entry, keys }) => { const e = decodeAnyEntry(entry) as Entry, id = entryId(e.head, entryRoot(e.seed, e.parts)); return sealChecks(e.seal, { id, copy: id }, keys[0]![1])! })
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
    // A batch of fewer than PREWARM_MIN_CHECKS checks is not prewarmed: the session checks it itself
    const prewarmed = (valid: number, batch: number): number => batch >= PREWARM_MIN_CHECKS ? valid : 0
    const warmed = prewarmed(authorityFacts.length, authorityFacts.length) + prewarmed(NOTES, NOTES + 1) + prewarmed(anchors.length, anchors.length + 1)
    for (const [name, make] of configs) {
      const pool = await make()
      clearMLDSA65Memo()
      resetPerfCounters()
      const reader = new LogSession(sessionOptions(genesis, createLogIdentity(), { t: readAt }, pool))
      const authority = await give(reader, 'authority', authorityFacts)
      const facts = await give(reader, 'notes', [...notes, badlySigned(notes[3]!)])
      const anchored = await reader.ingestPeerAnchors('notes', [...anchors, { ...anchors[0]!, signature: anchors[0]!.signature.map((b, i) => i === 7 ? b ^ 1 : b) }])
      outcomes.push({
        authority, facts, anchored,
        state: reader.getEngine('notes').getTopicState('list'),
        final: reader.finalCommands('notes', { limit: 1000 }).map(c => c.parts[0]),
        status: facts.accepted.map(id => reader.factStatus('notes', id)),
      })
      const counters = perfCounters()
      verifies[name] = counters['mldsa65.verify'] ?? 0
      if (pool !== undefined && pool.cap > 0) {
        expect(counters['pool.signatures.receipts']).toBe(warmed)
        expect(counters['pool.worker:mldsa65.verify']).toBeGreaterThanOrEqual(warmed)
      }
    }
    for (const outcome of outcomes.slice(1)) expect(outcome).toEqual(outcomes[0])
    expect(outcomes[0]).toMatchObject({ facts: { rejected: 1 }, anchored: { rejected: 1 } })
    expect((outcomes[0] as { state: unknown[] }).state).toHaveLength(NOTES)
    // Without workers every signature is checked once on the session thread; with them, only the two
    // forgeries and the batches too small to prewarm
    const all = authorityFacts.length + NOTES + anchors.length
    expect(warmed).toBeGreaterThanOrEqual(NOTES)
    expect(verifies['none']).toBe(all + 2)
    expect(verifies['in-process']).toBe(verifies['none'])
    expect(verifies['1 worker']).toBe(all - warmed + 2)
    expect(verifies['2 workers']).toBe(all - warmed + 2)
  })
})
