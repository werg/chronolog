import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CAS_TRANSFER_MAX_INFLATED_BYTES, ContentAddressedStore, encodeCasBody, encodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { keptProgramBytes } from '@chronolog/kernel'
import { KEPT_IDLE_HIDDEN_MS, KEPT_IDLE_MS, type FromWorker, type ReducerWorkerEndpoint, type ToWorker, type WireDurablePut, WorkerReducerHost } from './reducer-host.js'
import type { DerivationJob } from './derivation-job.js'
import './reducer-host-local.js'

// Where a program that is kept between its steps goes on, how long its worker keeps it, and what comes back of a step.

/** A worker that answers each job when it is told to, and starts by itself unless it is `late`. */
class FakeWorker implements ReducerWorkerEndpoint {
  readonly got: ToWorker[] = []
  stopped = false
  fail: (error: Error) => void = () => undefined
  constructor(readonly late = false) {}
  #tell: (message: unknown) => void = () => undefined
  onMessage(listener: (message: unknown) => void): void { this.#tell = listener; if (!this.late) queueMicrotask(() => { this.say({ t: 'ready' }) }) }
  onError(listener: (error: Error) => void): void { this.fail = listener }
  terminate(): void { this.stopped = true }
  say(message: FromWorker): void { this.#tell(message) }
  postMessage(message: unknown): void { this.got.push(message as ToWorker) }
  get jobs(): number[] { return this.got.flatMap(m => m.t === 'job' ? [m.id] : []) }
  finish(durable?: readonly WireDurablePut[]): void { this.say({ t: 'done', id: this.jobs.at(-1)!, value: {}, puts: [], reads: [], perf: {}, ...(durable === undefined ? {} : { durable }) }) }
  get kept(): unknown[] { return this.got.flatMap(m => m.t === 'keep' ? [{ idleMs: m.idleMs, bytes: m.bytes }] : []) }
}

const at = (n: number): string => String(n).padStart(64, '0')
const step = (n?: number): DerivationJob => ({
  kind: 'wasi-proc-v3', descriptor: {} as never, context: {}, partition: 'public', inputs: { quantum: n === undefined ? {} : { checkpointRoot: `cas:sha256-${at(n)}` } },
})
const settled = (): Promise<void> => new Promise(resolve => { setImmediate(resolve) })

const open: WorkerReducerHost[] = []
afterEach(async () => { vi.useRealTimers(); vi.unstubAllGlobals(); for (const host of open.splice(0)) await host.close() })

/** A host with two workers, both free. */
async function two(idleMs = 5) {
  const workers: FakeWorker[] = []
  const host = new WorkerReducerHost({ spawn: () => { const w = new FakeWorker(); workers.push(w); return w }, maxWorkers: 2, spareAfterMs: 1, idleMs })
  open.push(host)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = host.sandbox({})
  const run = (job: DerivationJob) => sandbox.runJob(job, { cas })
  await settled()
  const both = [run(step()), run(step())]
  await vi.waitFor(() => { expect(workers.map(w => w.jobs.length)).toEqual([1, 1]) })
  return { host, workers: workers as [FakeWorker, FakeWorker], run, free: async () => { for (const w of workers) w.finish(); await Promise.all(both) } }
}

describe('a program kept between its steps', () => {
  it('goes on where it is kept, and anywhere while that worker is busy', async () => {
    const { workers: [first, second], run, free } = await two(60_000)
    second.say({ t: 'kept', checkpoints: [at(7)], bytes: 1 })
    await free()
    const next = run(step(7))
    await vi.waitFor(() => { expect(second.jobs).toHaveLength(2) })
    // The worker that keeps it is busy: the step does not wait for it
    const other = run(step(7))
    await vi.waitFor(() => { expect(first.jobs).toHaveLength(2) })
    first.finish(); second.finish()
    await Promise.all([next, other])
    const elsewhere = run(step(8))
    await vi.waitFor(() => { expect(first.jobs).toHaveLength(3) })
    first.finish()
    await elsewhere
  })

  it('keeps its worker until it is let go of', async () => {
    const { workers: [, second], free } = await two()
    second.say({ t: 'kept', checkpoints: [at(7)], bytes: 1 })
    await free()
    await new Promise(resolve => { setTimeout(resolve, 60) })
    expect(second.stopped).toBe(false)
    second.say({ t: 'kept', checkpoints: [], bytes: 0 })
    await vi.waitFor(() => { expect(second.stopped).toBe(true) })
  })

  it('leaves the device its memory: what ran longest ago is let go of first', async () => {
    const { workers: [first, second], free } = await two(60_000)
    const most = keptProgramBytes()
    first.say({ t: 'kept', checkpoints: [at(1)], bytes: most - 100 })
    second.say({ t: 'kept', checkpoints: [at(2)], bytes: 100 })
    expect([first.kept, second.kept]).toEqual([[], []])
    second.say({ t: 'kept', checkpoints: [at(2), at(3)], bytes: 150 })
    expect([first.kept, second.kept]).toEqual([[{ bytes: most - 150 }], []])
    await free()
  })

  it('is let go of soon while its page is hidden', async () => {
    const page = Object.assign(new EventTarget(), { visibilityState: 'visible' })
    vi.stubGlobal('document', page)
    const { workers: [first, second], free } = await two(60_000)
    for (const [state, idleMs] of [['hidden', KEPT_IDLE_HIDDEN_MS], ['visible', KEPT_IDLE_MS]] as const) {
      page.visibilityState = state
      page.dispatchEvent(new Event('visibilitychange'))
      expect([first.kept.at(-1), second.kept.at(-1)]).toEqual([{ idleMs }, { idleMs }])
    }
    await free()
  })
})

it('may take a share of the memory the device has', () => {
  const MB = 1 << 20
  expect([1, 4, 8, 32].map(deviceMemory => keptProgramBytes({ deviceMemory }) / MB)).toEqual([160, 256, 512, 1024])
  expect([keptProgramBytes({}) / MB, keptProgramBytes({ deviceMemory: 8, mobile: true }) / MB]).toEqual([512, 160])
})

/** A store whose writes wait, or fail, as long as told to. */
class SlowStore extends MemoryBytesStore {
  gate: Promise<void> = Promise.resolve()
  override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>): Promise<boolean> {
    await this.gate
    return super.conditionalBatch(...args)
  }
}

describe('what a step stored', () => {
  it('can be read at its answer, however much it is, and is stored after it', async () => {
    const worker = new FakeWorker(), host = new WorkerReducerHost({ spawn: () => worker, maxWorkers: 1 })
    open.push(host)
    const store = new SlowStore(), cas = new ContentAddressedStore({ store, maxCacheBytes: 1 }), sandbox = host.sandbox({})
    await settled()
    // As a compiler's converted program does: more than one transfer from another device may inflate to
    const size = 3 * 1024 * 1024, durable = Array.from({ length: Math.ceil(CAS_TRANSFER_MAX_INFLATED_BYTES / size) + 1 }, (_, i): WireDurablePut => {
      const node = encodeCasNode(new Uint8Array(size).fill(i), [])
      return { hash: hashCasNode(node), bytes: encodeCasBody(node), partition: 'public' }
    })
    let write!: () => void
    store.gate = new Promise(resolve => { write = resolve })
    const ran = sandbox.runJob(step(), { cas })
    await vi.waitFor(() => { expect(worker.jobs).toHaveLength(1) })
    resetPerfCounters()
    worker.finish(durable)
    await ran
    for (const { hash } of durable) expect(await cas.getRaw(hash, 'public')).not.toBeNull()
    expect(cas.storing).toBe(true)
    write()
    expect(await cas.stored()).toBe(true)
    expect(cas.storing).toBe(false)
    // The worker hashed and compressed it
    expect([perfCounters()['cas.hash'], perfCounters()['cas.deflate']]).toEqual([undefined, undefined])
    const cold = new ContentAddressedStore({ store })
    for (const { hash } of durable) expect(await cold.getRaw(hash, 'public')).not.toBeNull()
  })

  it('is waited for by whoever names it, and by whoever stores what names it, and by nobody else', async () => {
    const store = new SlowStore(), cas = new ContentAddressedStore({ store })
    let write!: () => void
    store.gate = new Promise(resolve => { write = resolve })
    const leaf = await cas.put(new Uint8Array([1]), [], 'public', { soon: true }), root = await cas.put(new Uint8Array([2]), [leaf], 'public', { soon: true })
    const waits: string[] = [], note = (name: string, work: Promise<unknown>) => work.then(() => { waits.push(name) })
    const all = [note('other', cas.assertStored(['a'.repeat(64)])), note('root', cas.assertStored([root])), note('leaf', cas.assertStored([leaf]))]
    await all[0]
    // One that is stored for good never names what isn't
    all.push(note('above', cas.put(new Uint8Array([3]), [root], 'public')))
    const batch = cas.beginBatch(), later = await cas.put(new Uint8Array([4]), [], 'public', { soon: true })
    cas.putSync(new Uint8Array([5]), [later], 'public')
    all.push(note('batch', cas.flushBatch(batch)))
    await new Promise(resolve => { setTimeout(resolve, 20) })
    expect(waits).toEqual(['other'])
    expect(await store.keys('')).toEqual([])
    write()
    await Promise.all(all)
    expect(waits.sort()).toEqual(['above', 'batch', 'leaf', 'other', 'root'])
  })

  it('can still be read where it could not be stored, which whoever keeps it learns, and the next write brings it', async () => {
    const store = new SlowStore(), cas = new ContentAddressedStore({ store }), node = encodeCasNode(new Uint8Array(5000).fill(3), []), hash = hashCasNode(node)
    const faults: Error[] = []
    vi.stubGlobal('reportError', (error: Error) => { faults.push(error) })
    store.gate = Promise.reject(new Error('QUOTA'))
    store.gate.catch(() => {})
    cas.adopt([{ hash, bytes: node, partition: 'public' }])
    expect(await cas.stored()).toBe(false)
    await expect(cas.assertStored([hash])).rejects.toMatchObject({ message: 'CONTENT_NOT_STORED', cause: { message: 'QUOTA' } })
    // Said once, however often it is tried
    expect(faults).toMatchObject([{ message: 'CONTENT_NOT_STORED', cause: { message: 'QUOTA' } }])
    expect(await cas.getRaw(hash, 'public')).toEqual(node)
    store.gate = Promise.resolve()
    await cas.put(new Uint8Array([1]), [], 'public', { soon: true })
    expect(await cas.stored()).toBe(true)
    expect(await new ContentAddressedStore({ store }).getRaw(hash, 'public')).toEqual(node)
  })
})

it('a job waits for the worker that is starting, and runs here where none can start', async () => {
  for (const starts of [true, false]) {
    const worker = new FakeWorker(true), host = new WorkerReducerHost({ spawn: () => worker, maxWorkers: 1 })
    open.push(host)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), ran = host.sandbox({}).runJob(step(), { cas }).then(() => 'answered', () => 'refused')
    await settled()
    expect([worker.jobs.length, host.poolStats().inProcessCalls]).toEqual([0, 0])
    if (starts) {
      worker.say({ t: 'ready' })
      await vi.waitFor(() => { expect(worker.jobs).toHaveLength(1) })
      worker.finish()
    } else worker.fail(new Error('no nested workers'))
    // `step` names no program, so a real run refuses it
    expect(await ran).toBe(starts ? 'answered' : 'refused')
    expect(host.poolStats().inProcessCalls).toBe(starts ? 0 : 1)
  }
})

describe("a page's workers", () => {
  it('start with the first job, not with the session nor what it asks on loading', async () => {
    const workers: FakeWorker[] = [], host = new WorkerReducerHost({ spawn: () => { const w = new FakeWorker(); workers.push(w); return w }, maxWorkers: 2, deferStart: true })
    open.push(host)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox = host.sandbox({})
    host.start()
    host.sandbox({})
    await host.acquire('own')
    await settled()
    expect(workers).toHaveLength(0)
    const ran = sandbox.runJob(step(), { cas })
    await vi.waitFor(() => { expect(workers.map(w => w.jobs.length)).toEqual([1]) })
    workers[0]!.finish()
    await ran
  })
})
