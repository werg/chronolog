// A step that reads content its device does not hold pauses in the call and goes on where it is, so
// nothing it did is repeated. Whether it paused, started again (an engine that cannot keep the stack)
// or had everything in memory: the output, the fuel and the reads are the same.
import { readFileSync } from 'node:fs'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { CAS_BLOB_CHUNK_BYTES, casRef, ContentAddressedStore, computeBlobDagHash, MemoryBytesStore, parseCasRef, putBlobDag, putPackageDag, putTreeDag, type BytesStore } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { afterEach, expect, it } from 'vitest'
import type { FetchMissing } from './derivation-job.js'
import { HOST_READS } from './reducer-host.js'
import { HostReads, JOB_READ_PROXIES } from './reducer-worker.js'
import { HostFaultError } from './sandbox-errors.js'
import { compileWasmContinuation, compileWasmContinuationSide } from './wasm-continuation-compiler.js'
import { sideBuildKey } from './program-builds.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, type ExecuteWasiProcV3Options, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { clearSideBuilds, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

const LIMITS = { maxMemoryBytes: 32 * 65_536, stackMemoryBytes: 1 << 20 }
const FIRST = 1 << 20

/**
 * For each path: looks at it, lists it, opens it and reads it into two buffers in one call (the first of
 * a megabyte), and writes to its output what each call answered, how much it read, the first byte of each buffer and
 * where the file then stands. All of it lies below `depth` calls. `forks`: a copy of it does the same first.
 */
function walker(paths: readonly string[], depth: number, forks = false): Uint8Array {
  const at = paths.map((_, i) => 1024 + paths.slice(0, i).join('').length)
  const note = (value: string) => `(i32.store (i32.const 512) ${value}) (drop (call $write (i32.const 1) (i32.const 32) (i32.const 1) (i32.const 40)))`
  return wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_readdir" (func $list (param i32 i32 i32 i64 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_tell" (func $tell (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  ${forks ? '(import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))' : ''}
  (memory (export "memory") 24 32)
  (data (i32.const 0) "\\00\\00\\02\\00\\00\\00\\10\\00\\00\\00\\12\\00\\00\\00\\01\\00")
  (data (i32.const 32) "\\00\\02\\00\\00\\04\\00\\00\\00")
  ${paths.map((path, i) => `(data (i32.const ${at[i]!}) "${path}")`).join('\n  ')}
  (func $visit (param $path i32) (param $length i32) (local $fd i32)
    ${note('(call $stat (i32.const 3) (i32.const 0) (local.get $path) (local.get $length) (i32.const 256))')}
    (i32.store (i32.const 48) (i32.const -1))
    ${note('(call $open (i32.const 3) (i32.const 0) (local.get $path) (local.get $length) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 48))')}
    (if (i32.eq (local.tee $fd (i32.load (i32.const 48))) (i32.const -1)) (then (return)))
    (i32.store (i32.const 52) (i32.const 0))
    ${note('(call $list (local.get $fd) (i32.const 65536) (i32.const 4096) (i64.const 0) (i32.const 52))')}
    ${note('(i32.load (i32.const 52))')}
    (i32.store (i32.const 52) (i32.const 0))
    ${note('(call $read (local.get $fd) (i32.const 0) (i32.const 2) (i32.const 52))')}
    ${note('(i32.load (i32.const 52))')}
    ${note('(i32.load8_u (i32.const 131072))')}
    ${note('(i32.load8_u (i32.const 1179648))')}
    (drop (call $tell (local.get $fd) (i32.const 56)))
    ${note('(i32.load (i32.const 56))')}
    (drop (call $close (local.get $fd))))
  (func $below (param $depth i32) (result i32)
    (if (local.get $depth) (then (return (i32.add (call $below (i32.sub (local.get $depth) (i32.const 1))) (i32.const 1)))))
    ${paths.map((path, i) => `(call $visit (i32.const ${at[i]!}) (i32.const ${path.length}))`).join('\n    ')}
    (i32.const 0))
  (func (export "_start") ${forks ? note('(call $fork (i32.const 0) (i32.const 60))') : ''} ${note(`(call $below (i32.const ${depth}))`)}))`)
}

const engine = WebAssembly as { Suspending?: unknown, readonly SuspendError?: new (message: string) => Error }
const { Suspending } = engine
afterEach(() => { engine.Suspending = Suspending })

type Device = Awaited<ReturnType<typeof device>>
/** `oneShot`: not a resident process's step but a run of two processes, a program and its copy. */
async function stepOf(d: Device, paths: readonly string[], context: JsonValue, mounted: Record<string, string> = {}, depth = 0, oneShot = false, queryTopic?: ExecuteWasiProcV3Options['queryTopic']) {
  const program = oneShot ? casRef((await putBlobDag(d.cas, walker(paths, depth, true), 'public')).hash)
    : await putWasmContinuationProgram(d.cas, await compileWasmContinuation(walker(paths, depth), { ...LIMITS, allowWasi: true, polls: 'io+fuel' }), 'public')
  const roots = [program, (context as { drive?: { treeRoot: string } }).drive?.treeRoot, ...Object.values(mounted)].filter(ref => ref !== undefined).map(parseCasRef)
  const all = new MemoryBytesStore()
  await new ContentAddressedStore({ store: all }).putManyVerified(await d.cas.collectSubgraph(roots, { maxNodes: 10_000, maxBytes: 1 << 28 }))
  let runs = 0
  const run = async (cas: ContentAddressedStore, fetchMissing?: FetchMissing) => {
    // A step run again loads what it stopped for before it begins: each run here is another step's, by a package it does not look at
    const packages = { ...mounted, [`run${++runs}`]: program }
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    const result = await executeWasiProcV3({ cas, partition: 'public', context, inputs: oneShot ? {} : { quantum: { entry: '_start' } }, ...(fetchMissing === undefined ? {} : { fetchMissing }), ...(queryTopic === undefined ? {} : { queryTopic }),
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(oneShot ? { processes: WASI_PROC_V3_PROCESSES_V1 } : {}), packages, program, ...(queryTopic === undefined ? {} : { queriesLog: true }), maxMemoryBytes: LIMITS.maxMemoryBytes, maxFuel: 500_000_000 } })
    return { result, pauses: perfCounters()['wasi-proc-v3.fault-pause'] ?? 0, restarts: perfCounters()['wasi-proc-v3.fault-restart'] ?? 0 }
  }
  return {
    all,
    inMemory: async () => (await run(d.cas)).result,
    pausing: (store: BytesStore = all) => run(new ContentAddressedStore({ store })),
    fetching: (store: BytesStore, fetchMissing: FetchMissing) => run(new ContentAddressedStore({ store }), fetchMissing),
    startingAgain: async (store: BytesStore = all) => {
      delete engine.Suspending
      try { return await run(new ContentAddressedStore({ store })) } finally { engine.Suspending = Suspending }
    },
  }
}
const stored = (store: BytesStore, get: (key: string, one: boolean) => Promise<Uint8Array | null>): BytesStore =>
  Object.assign(Object.create(store) as BytesStore, {
    get: (key: string) => get(key, true), getMany: (keys: readonly string[]) => Promise.all(keys.map(key => get(key, false))),
    // What a run makes is written by the store itself: only that has its private fields
    conditionalBatch: (...asked: Parameters<NonNullable<BytesStore['conditionalBatch']>>) => store.conditionalBatch!(...asked),
  })
const text = (i: number) => utf8(`${String.fromCharCode(65 + i % 26)}${i}`.padEnd(1_500, `${i} `))
const paths = (count: number) => Array.from({ length: count }, (_, i) => `/mnt/d${i % 7}/f${i}`)
const files = (count: number) => Object.fromEntries([...Array.from({ length: 7 }, (_, i) => [`/d${i}`, null] as const), ...Array.from({ length: count }, (_, i) => [`/d${i % 7}/f${i}`, text(i)] as const)])

it('a step that looks at, lists and reads drive and package files pauses for each it lacks, and answers as with all of them in memory', async () => {
  const d = await device()
  const lib = (await putTreeDag(d.cas, { 'a.dist-info/METADATA': text(1), 'b.py': text(2) }, 'public')).ref
  const packages = Object.fromEntries(await Promise.all(Array.from({ length: 12 }, async (_, i) =>
    [`p${i}`, (await putPackageDag(d.cas, { name: `p${i}`, version: '1', files: { bin: text(30 + i) }, tool: { libRoot: i === 0 ? lib : (await putTreeDag(d.cas, { 'a.dist-info/METADATA': text(50 + i) }, 'public')).ref } }, 'public')).ref])))
  const step = await stepOf(d, [...paths(40), '/mnt/d1', '/mnt/none', ...Object.keys(packages).flatMap(p => [`/pkg/${p}/lib/a.dist-info/METADATA`, `/pkg/${p}/bin`]), '/pkg/p0/lib'], await d.drive(files(40)), packages)
  const expected = await step.inMemory(), paused = await step.pausing(), again = await step.startingAgain()
  expect((expected.output as { exitCode?: number }).exitCode).toBe(0)
  expect(paused.result).toEqual(expected)
  expect(again.result).toEqual(expected)
  expect(paused.restarts).toBe(0)
  expect(paused.pauses).toBeGreaterThan(3)
  expect(again.restarts).toBeGreaterThan(3)
  expect(again.pauses).toBe(0)
})

it('a step that asks the log waits for the answer in the call and goes on, and answers as one that starts again', async () => {
  const d = await device(), asked: string[] = []
  const step = await stepOf(d, ['/sys/topics', '/sys/topics/wm/state.json', '/sys/topics'], {}, {}, 0, false, async topic => {
    asked.push(topic)
    return Promise.resolve({ value: topic === '$topics' ? ['wm'] : { name: 'Alpha' } })
  })
  const waited = await step.pausing(), { 'wasi-proc-v3.query-pause': pauses = 0, 'wasi-proc-v3.query-restart': restarts = 0 } = perfCounters(), first = asked.splice(0)
  const again = await step.startingAgain()
  expect(waited.result).toMatchObject({ output: { exitCode: 0 }, reads: { log: [{ topic: '$topics' }, { topic: 'wm' }] } })
  expect(waited.result).toEqual(again.result)
  expect(first).toEqual(asked)
  expect(first).toHaveLength(2)
  expect([pauses, restarts]).toEqual([2, 0])
  expect(perfCounters()).toMatchObject({ 'wasi-proc-v3.query-restart': 2 })
})

it('a read into two buffers that lacks what the second takes is made again from where it began', async () => {
  const d = await device()
  const bytes = new Uint8Array(FIRST + 200_000).map((_, i) => (i >> 16) + 1 + i % 3)
  const step = await stepOf(d, ['/mnt/large'], await d.drive({ '/large': bytes }))
  const expected = await step.inMemory()
  // What is loaded with the file leaves out where the second buffer begins: only the read itself asks for that alone
  const { links } = (await d.cas.get(computeBlobDagHash(bytes), 'public'))!
  let alone = 0
  const store = stored(step.all, async (key, one) => key.endsWith(links[FIRST / CAS_BLOB_CHUNK_BYTES]!) ? one ? (alone++, step.all.get(key)) : null : step.all.get(key))
  const paused = await step.pausing(store)
  expect(alone).toBe(1)
  expect(paused.restarts).toBe(0)
  expect(paused.result).toEqual(expected)
  expect((await step.startingAgain(store)).result).toEqual(expected)
})

it('content beside what a step reads that is broken or missing changes nothing; read, it answers as in memory or ends the attempt', async () => {
  const d = await device()
  const good = files(60), drive = { ...good, '/d0/f56': { size: 7, ref: `cas:sha256-${computeBlobDagHash(text(3))}` } }
  const context = await d.drive(drive)
  const beside = await stepOf(d, paths(50), context)
  const lost = computeBlobDagHash(text(59)), without = stored(beside.all, async key => key.endsWith(lost) ? null : beside.all.get(key))
  const expected = await beside.inMemory()
  const paused = await beside.pausing(without)
  expect(paused.pauses).toBeGreaterThan(4)
  expect(paused.restarts).toBe(0)
  expect(paused.result).toEqual(expected)

  // The step reads the broken one itself: its outcome, whichever way the content came
  const broken = await stepOf(d, [...paths(50), '/mnt/d0/f56'], context), outcome = await broken.inMemory()
  expect(outcome).not.toEqual(expected)
  expect((await broken.pausing()).result).toEqual(outcome)
  expect((await broken.startingAgain()).result).toEqual(outcome)

  // It reads the missing one: no outcome, the content is named
  const reads = await stepOf(d, [...paths(50), '/mnt/d3/f59'], context)
  const holed = stored(reads.all, async key => key.endsWith(lost) ? null : reads.all.get(key))
  await expect(reads.pausing(holed)).rejects.toMatchObject({ hash: lost })
  await expect(reads.startingAgain(holed)).rejects.toMatchObject({ hash: lost })
})

it('the processes of a one-shot run pause for what they lack, and nothing they did is done again', async () => {
  const d = await device()
  const bytes = new Uint8Array(FIRST + 200_000).map((_, i) => (i >> 16) + 1 + i % 3)
  const run = await stepOf(d, [...paths(40), '/mnt/d1', '/mnt/none', '/mnt/large'], await d.drive({ ...files(40), '/large': bytes }), {}, 5_000, true)
  const expected = await run.inMemory(), paused = await run.pausing(), again = await run.startingAgain()
  expect((expected.output as { exitCode?: number }).exitCode).toBe(0)
  expect(paused.result).toEqual(expected)
  expect(paused.restarts).toBe(0)
  expect(paused.pauses).toBeGreaterThan(3)
  expect(again.result).toEqual(expected)
  expect(again.restarts).toBeGreaterThan(3)

  // What the store does not have either ends the run, and names it
  const lost = computeBlobDagHash(text(39)), holed = stored(run.all, async key => key.endsWith(lost) ? null : run.all.get(key))
  await expect(run.pausing(holed)).rejects.toMatchObject({ hash: lost })
})

it('a read below more calls than the engine\'s stack holds at once is waited for like any other', async () => {
  const d = await device()
  const step = await stepOf(d, paths(12), await d.drive(files(12)), {}, 5_000)
  const expected = await step.inMemory(), cold = await step.pausing()
  expect((expected.output as { exitCode?: number }).exitCode).toBe(0)
  expect(cold.pauses).toBeGreaterThan(0)
  expect(cold.restarts).toBe(0)
  expect(cold.result).toEqual(expected)
})

it('a store that fails while a step is paused is the device\'s failure, not an outcome of the program', async () => {
  const d = await device()
  const step = await stepOf(d, paths(3), await d.drive(files(3)))
  const unread = computeBlobDagHash(text(2))
  const offline = stored(step.all, async key => { if (key.endsWith(unread)) throw new Error('offline'); return step.all.get(key) })
  await expect(step.pausing(offline)).rejects.toThrow('offline')
  await expect(step.startingAgain(offline)).rejects.toThrow('offline')
})

it('an engine that refuses to pause a step is the device\'s failure, not an outcome of the program', async () => {
  const d = await device()
  // A program no other test runs: an instance kept from one would still pause
  const step = await stepOf(d, paths(5), await d.drive(files(5)))
  engine.Suspending = function () { return () => { throw new engine.SuspendError!('words of some engine') } }
  await expect(step.pausing()).rejects.toBeInstanceOf(HostFaultError)
  engine.Suspending = Suspending
  expect((await step.pausing()).result).toEqual(await step.inMemory())
})

it('an answer from the web whose body is not loaded yet is read once it is, and not asked for again', async () => {
  const d = await device()
  const request = JSON.stringify({ method: 'GET', url: 'https://example.org/' }) + '\n'
  const program = await putWasmContinuationProgram(d.cas, await compileWasmContinuation(wat(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 2 2)
    (data (i32.const 100) "dev/http") (data (i32.const 1024) "${request.replaceAll('"', '\\"').replace('\n', '\\n')}")
    (func $ok (param $errno i32) (if (local.get $errno) (then (unreachable))))
    (func (export "_start")
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 8) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (i32.store (i32.const 8) (i32.const 1024)) (i32.store (i32.const 12) (i32.const ${request.length}))
      (call $ok (call $write (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
      (loop $more
        (i32.store (i32.const 8) (i32.const 4096)) (i32.store (i32.const 12) (i32.const 4096))
        (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
        (i32.store (i32.const 12) (i32.load (i32.const 24)))
        (if (i32.load (i32.const 24)) (then
          (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 28))) (br $more))))))`),
  { ...LIMITS, allowWasi: true, polls: 'io+fuel' }), 'public')
  const step = async (cas: ContentAddressedStore, quantum: Record<string, JsonValue>) => {
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    return (await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', ...quantum } },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: {}, program, maxMemoryBytes: LIMITS.maxMemoryBytes, maxFuel: 50_000_000 } })).output as Record<string, JsonValue>
  }
  const asked = await step(d.cas, {})
  expect(asked).toMatchObject({ status: 'suspended' })
  const id = (asked.exchanges as { id: number }[])[0]!.id
  const body = text(9), ref = (await putTreeDag(d.cas, { body }, 'public')).tree.entries.body!
  const data = JSON.stringify([{ id, n: 0, parts: [
    { head: { status: 200, headers: [], url: 'https://example.org/' } },
    { data: { bodyRef: ref }, size: body.byteLength },
    { end: true },
  ] }])
  const next = { checkpointRoot: asked.checkpointRoot!, deliveries: [{ kind: 'http', data }] }
  const store = new MemoryBytesStore()
  await new ContentAddressedStore({ store }).putManyVerified(await d.cas.collectSubgraph([program, asked.checkpointRoot as string, ref].map(parseCasRef), { maxNodes: 10_000, maxBytes: 1 << 28 }))
  const cold = await step(new ContentAddressedStore({ store }), next)
  expect(perfCounters()['wasi-proc-v3.fault-pause']).toBe(1)
  expect(cold).toMatchObject({ status: 'exited', exitCode: 0 })
  expect(cold.stdout).toContain(new TextDecoder().decode(body))
  expect(cold).toEqual(await step(d.cas, next))
})

it('a step pauses for what the device\'s store lacks while the session asks the log for it, from a worker too, and ends for it only where nobody gives it', async () => {
  const d = await device()
  const step = await stepOf(d, paths(20), await d.drive(files(20)))
  const expected = await step.inMemory()
  const everything = new ContentAddressedStore({ store: step.all })
  // The device holds the program and the drive's index, and none of the files' contents
  const contents = new Set(Array.from({ length: 20 }, (_, i) => computeBlobDagHash(text(i))))
  const lacking = async () => {
    const store = new MemoryBytesStore()
    for (const { key, value } of await step.all.entries()) if (![...contents].some(hash => key.endsWith(hash))) await store.put(key, value)
    return store
  }
  const asked: string[] = []
  const log = (store: MemoryBytesStore, given = (_hash: string) => true): FetchMissing => async missing => {
    for (const hash of 'tree' in missing ? [missing.tree] : missing.nodes) {
      asked.push(hash)
      if (given(hash)) await new ContentAddressedStore({ store }).putManyVerified(await everything.collectSubgraph([hash], { maxNodes: 100, maxBytes: 1 << 24 }))
    }
  }
  const store = await lacking(), onWorker = await lacking()
  const here = await step.fetching(store, log(store))
  expect(here.result).toEqual(expected)
  expect(here.pauses).toBeGreaterThanOrEqual(20)
  expect(here.restarts).toBe(0)
  expect([...asked].sort()).toEqual([...contents].sort())
  const job = { cas: d.cas, fetchMissing: log(onWorker) }
  const reads = new HostReads(async read => ({ value: read.kind === 'missing' ? await HOST_READS.missing.serve({ job }, read.payload) : null }))
  expect(await step.fetching(onWorker, JOB_READ_PROXIES.missing(reads).fetchMissing!)).toEqual(here)
  // One of them nobody gives, or the way there fails: the step ends for it, as where it cannot ask
  const [never] = contents, without = await lacking()
  await expect(step.fetching(without, log(without, hash => hash !== never))).rejects.toMatchObject({ hash: never })
  await expect(step.fetching(await lacking(), () => Promise.reject(new Error('offline')))).rejects.toThrow('MISSING_DEPENDENCY')
})

it('a program that loads libraries pauses in each dlopen for a build it lacks, and answers as with all of them compiled', async () => {
  const fixture = (name: string) => new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), libraries = ['liba.so', 'libb.so']
  const main = await compileWasmContinuation(fixture('main.wasm'), { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 << 10, allowWasi: true })
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: 4 << 20, maxFuel: 20_000_000,
    program: await putWasmContinuationProgram(cas, main, 'public'),
    packages: { lib: (await putTreeDag(cas, Object.fromEntries(libraries.map(name => [name, fixture(name)])), 'public')).ref },
  }
  const kept = new Map(await Promise.all(libraries.map(async name => {
    const side = compileWasmContinuationSide(main, fixture(name))
    return [sideBuildKey(main, side.sourceHash), await putWasmContinuationProgram(cas, side, 'public')] as const
  })))
  const run = async (find: (key: string) => Promise<string | undefined>) => {
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    const result = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, programBuilds: { find, built: async () => {} },
      inputs: { quantum: { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib' }, stdin: 'abXtsq' } } })
    return { result, pauses: perfCounters()['wasi-proc-v3.compile-pause'] ?? 0, restarts: perfCounters()['wasi-proc-v3.compile-restart'] ?? 0 }
  }
  const startingAgain = async (find: (key: string) => Promise<string | undefined>) => {
    delete engine.Suspending
    try { return await run(find) } finally { engine.Suspending = Suspending }
  }
  const built = (key: string) => Promise.resolve(kept.get(key)), none = () => Promise.resolve(undefined)
  for (const find of [built, none]) {
    clearSideBuilds()
    const paused = await run(find)
    expect(paused.result.output).toMatchObject({ stdout: expect.stringMatching(/^start\na: liba count=1007/u) })
    expect(paused).toMatchObject({ pauses: 2, restarts: 0 })
    clearSideBuilds()
    const again = await startingAgain(find)
    expect(again.result).toEqual(paused.result)
    expect(again).toMatchObject({ pauses: 0, restarts: 2 })
  }
})

it('a step that begins with a file of a library open looks up its size alone, and later steps know that before they begin', async () => {
  const d = await device()
  const size = 5 * CAS_BLOB_CHUNK_BYTES, large = new Uint8Array(size).map((_, i) => Math.imul(i, 2_654_435_761) >>> 24), one = text(3)
  const lib = (await putTreeDag(d.cas, { 'data/one': one, 'other/large': large }, 'public')).ref
  const tool = (await putPackageDag(d.cas, { name: 'tool', version: '1', files: { bin: text(4) }, tool: { libRoot: lib } }, 'public')).ref
  // Opens the file, computes for longer than a step, and writes the file's first bytes
  const program = await putWasmContinuationProgram(d.cas, await compileWasmContinuation(wat(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 100) "pkg/tool/lib/data/one")
    (func $ok (param $errno i32) (if (local.get $errno) (then (unreachable))))
    (func (export "_start") (local $i i32)
      (call $ok (call $open (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 21) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 0)))
      (loop $on (br_if $on (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 1000000))))
      (i32.store (i32.const 8) (i32.const 1024)) (i32.store (i32.const 12) (i32.const 16))
      (call $ok (call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 24)))
      (call $ok (call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 28)))))`), { ...LIMITS, allowWasi: true, polls: 'io+fuel' }), 'public')
  const unread = new Set((await d.cas.reachable([computeBlobDagHash(large)])).keys())
  const read: string[] = [], restarts: number[] = []
  let output: Record<string, JsonValue> = {}
  do {
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    // Each step on a device that holds nothing in memory
    const get = (key: string) => { read.push(key.slice(-64)); return d.bytes.get(key) }
    const store: BytesStore = { get, getMany: keys => Promise.all(keys.map(get)), put: (key, value) => d.bytes.put(key, value) }
    output = (await executeWasiProcV3({ cas: new ContentAddressedStore({ store }), partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 1_500_000, ...(output.checkpointRoot === undefined ? {} : { checkpointRoot: output.checkpointRoot }) } },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { tool }, program, maxMemoryBytes: LIMITS.maxMemoryBytes, maxFuel: 500_000_000 } })).output as Record<string, JsonValue>
    restarts.push(perfCounters()['wasi-proc-v3.fault-restart'] ?? 0)
  } while (output.status === 'suspended' && restarts.length < 20)
  expect(output).toMatchObject({ status: 'exited', exitCode: 0, stdout: new TextDecoder().decode(one.subarray(0, 16)) })
  expect(restarts.length).toBeGreaterThan(3)
  expect(restarts.slice(2)).toEqual(restarts.slice(2).map(() => 0))
  expect(read.filter(hash => unread.has(hash))).toEqual([])
})
