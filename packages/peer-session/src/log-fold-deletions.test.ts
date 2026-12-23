import { putWasiProcV3Descriptor, QuickJsSandbox, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putPackageDag, readBlobDag } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import type * as WasiProcV3 from '../../materializer/src/wasi-proc-v3.js'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'

/** Called after each run of a program, before its answer is stored. */
const after = vi.hoisted(() => ({ run: async (): Promise<void> => {} }))
vi.mock('../../materializer/src/wasi-proc-v3.js', async original => {
  const module = await original<typeof WasiProcV3>()
  return { ...module, executeWasiProcV3: async (options: Parameters<typeof module.executeWasiProcV3>[0]) => {
    const result = await module.executeWasiProcV3(options)
    await after.run()
    return result
  } }
})

const COUNTER = `
export default {
  reduce(state, tx) { return { ok: true, state: { n: (state?.n ?? 0) + (tx.payload?.delta ?? 1) } } },
  query(state) { return state },
}
`

// Another tab deletes in the same store. A session learns of it once as it starts to fold, not with
// each reducer call: a read waits behind the store's writes.
it('a fold looks once at what was deleted, before its first reducer call', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
  const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = await setupCas.put(new TextEncoder().encode(COUNTER), [], 'public')
  await setup.publishContent([module])
  expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module: `cas:sha256-${module}`, initialState: { n: 0 } })).ok).toBe(true)
  await setup.close()

  const open = async (store: MemoryBytesStore, cas: ContentAddressedStore) => {
    const session = await LogApplicationSession.open({ genesis, identity: owner, host, store, cas, syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 } })
    context.onTestFinished(() => session.close())
    await session.caughtUp()
    return session
  }
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const reader = await open(store, cas)
  const writerStore = new MemoryBytesStore()
  const writer = await open(writerStore, new ContentAddressedStore({ store: writerStore }))
  for (let i = 0; i < 10; i++) expect((await (await writer.write('counter', 'add', { delta: 1 })).materialized()).outcome).toBe('accepted')
  await writer.sync()

  const gone = await cas.put(new TextEncoder().encode('gone'), [], 'public')
  await new ContentAddressedStore({ store }).deleteNodes([gone], 'public')
  const before = cas.readCacheIdentity
  const looks = vi.spyOn(cas, 'observeSweeps')
  const invoke = Reflect.get(QuickJsSandbox.prototype, 'invoke'), knew: boolean[] = []
  vi.spyOn(QuickJsSandbox.prototype, 'invoke').mockImplementation(function (this: QuickJsSandbox, input) {
    if (input.cas === cas && input.method === 'reduce') knew.push(cas.readCacheIdentity !== before)
    return invoke.call(this, input)
  })
  context.onTestFinished(() => { vi.restoreAllMocks() })
  await reader.sync()
  await reader.caughtUp()
  expect(await reader.query('counter', null)).toEqual({ n: 10 })
  expect(knew.length).toBeGreaterThanOrEqual(10)
  expect(knew).not.toContain(false)
  expect(looks.mock.calls.length).toBeLessThan(10)
}, 60_000)

// A device that installs a checkpoint folds nothing yet, just while the checkpoint's content is written
it('a fold of nothing does not wait for the store, and one that runs a reducer does', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
  const open = async (store: MemoryBytesStore, cas: ContentAddressedStore) => {
    const session = await LogApplicationSession.open({ genesis, identity: owner, host, store, cas, syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 } })
    context.onTestFinished(() => session.close())
    await session.caughtUp()
    return session
  }
  const [setupStore, store] = [new MemoryBytesStore(), new MemoryBytesStore()], setup = await open(setupStore, new ContentAddressedStore({ store: setupStore }))
  const module = await setup.cas.put(new TextEncoder().encode(COUNTER), [], 'public')
  await setup.session.publishContent([module])
  expect((await setup.session.bindTopic({ domain: 'app', topic: 'counter', module: `cas:sha256-${module}`, initialState: { n: 0 } })).ok).toBe(true)
  await setup.sync()

  const cas = new ContentAddressedStore({ store })
  let answer!: (seen: object) => void
  const busy = new Promise<object>(resolve => { answer = resolve })
  vi.spyOn(cas, 'observeSweeps').mockReturnValue(busy)
  context.onTestFinished(() => { answer({}); vi.restoreAllMocks() })
  const reader = await open(store, cas)
  expect(await reader.query('counter', null)).toEqual({ n: 0 })

  expect((await (await setup.write('counter', 'add', { delta: 1 })).materialized()).outcome).toBe('accepted')
  await setup.sync()
  let folded = false
  const caughtUp = reader.sync().then(() => reader.caughtUp()).then(() => { folded = true })
  await new Promise(resolve => setTimeout(resolve, 300))
  expect(folded).toBe(false)
  answer({})
  await caughtUp
  expect(await reader.query('counter', null)).toEqual({ n: 1 })
}, 30_000)

const RUNS = `import { derive } from 'chronolog:derive'
const run = (ctx, name) => derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: [name] }, context: { drive: null } }).stdoutRef
export default {
  reduce(state, tx, ctx) { return { ok: true, state: { ...state, [tx.payload.name]: run(ctx, tx.payload.name) } } },
  query(state, input, ctx) { return input?.name === undefined ? state : run(ctx, input.name) },
}`

/** A page with a topic that runs a program for each write (`add`) or query; every run prints the same 300,000 bytes. */
async function runs(close: (done: () => Promise<void>) => void) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['runs'] }] })
  const content = new MemoryBytesStore(), cas = new ContentAddressedStore({ store: content })
  const program = await cas.put(wat(`(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 8) (func (export "_start")
      (memory.fill (i32.const 1024) (i32.const 97) (i32.const 300000))
      (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 300000))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`), [], 'public')
  const descriptor = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: `cas:sha256-${program}`, maxFuel: 50_000_000, maxMemoryBytes: 8 << 20 })
  const { ref: module } = await putPackageDag(cas, { name: 'test/runs', version: '1.0.0', runtime: 'esm-quickjs', exports: { '.': 'index.mjs' },
    files: { 'index.mjs': RUNS }, builtins: ['chronolog:derive'] }, 'public')
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), cas, syncIntervalMs: 100, prefetch: false,
    derive: { policy: { mode: 'execute' } }, checkpoints: { publishEvery: 0 } })
  close(() => app.close())
  await app.caughtUp()
  expect((await app.session.bindTopic({ domain: 'app', topic: 'runs', module, imports: {}, initialState: {}, config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  /** The blob as it is on disk. */
  const read = (ref: string) => readBlobDag(new ContentAddressedStore({ store: content }), parseCasRef(ref), 'public')
  /** Another tab on the same bytes deletes a blob with its parts. */
  const lose = async (ref: string) => {
    const other = new ContentAddressedStore({ store: content }), hash = parseCasRef(ref)
    await other.deleteNodes([hash, ...(await other.get(hash, 'public'))?.links ?? []], 'public')
  }
  return { app, content, read, lose }
}

it('a store that loses content during each run stops the fold there, which goes on by itself once it loses nothing', async context => {
  const { app, content, read } = await runs(done => { context.onTestFinished(done) })
  let losing = true, count = 0
  after.run = async () => {
    count++
    if (!losing) return
    const other = new ContentAddressedStore({ store: content })
    await other.deleteNodes([await other.put(new TextEncoder().encode(`lost ${count}`), [], 'public')], 'public')
  }
  context.onTestFinished(() => { after.run = async () => {} })
  const write = await app.write('runs', 'add', { name: 'a' })
  await expect.poll(() => app.status.interruptedFolds, { timeout: 20_000 }).toMatchObject([{ domain: 'app', reason: 'host-fault', factId: write.id }])
  expect(app.status.interruptedFolds[0]!.message).toContain('DERIVATION_CONTENT_DELETED')
  expect(app.session.getEngine('app').getOutcome(write.id, 0)).toBeUndefined()
  // Four runs each time the fold tries
  expect(count).toBeGreaterThanOrEqual(4)
  losing = false
  expect((await write.materialized()).outcome).toBe('accepted')
  await expect.poll(() => app.status.interruptedFolds, { timeout: 20_000 }).toEqual([])
  const { a } = await app.query<{ a: string }>('runs', {})
  expect((await read(a))?.byteLength).toBe(300_000)
}, 60_000)

it('a query that runs a program has its content, also where another tab deleted it since the last fold', async context => {
  const { app, read, lose } = await runs(done => { context.onTestFinished(done) })
  expect((await (await app.write('runs', 'add', { name: 'a' })).materialized()).outcome).toBe('accepted')
  const { a } = await app.query<{ a: string }>('runs', {})
  // Another page of this process ran the program for `b`, so here its answer is remembered
  const other = await runs(done => { context.onTestFinished(done) })
  expect(await other.app.query('runs', { name: 'b' })).toBe(a)
  await lose(a)
  expect(await read(a)).toBeNull()
  expect(await app.query('runs', { name: 'b' })).toBe(a)
  expect((await read(a))?.byteLength).toBe(300_000)
}, 60_000)
