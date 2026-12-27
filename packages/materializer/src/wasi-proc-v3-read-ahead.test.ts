// A process's step waits for content its device has not loaded. One that reads file after file, as
// Python does for an import and pip for a wheel's files, would wait for each in turn: after the first
// few stops each stop also loads what the step may read next, so their number grows with the
// logarithm of what it reads (as in a one-shot run: wasi-proc-v3-repeated-work.test.ts). The
// same step run again, as an operation is after its preview, loads what it needs before it begins.
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, parseCasRef, putPackageDag, putTreeDag, type BytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { wat } from './wasi-proc-v3-test-fixture.js'
import { FaultReadAhead } from './wasi-proc-v3-vfs.js'

/**
 * Opens `<before><n><after>` for each `n` of `count` in turn (three digits), adds the first byte of
 * each and exits with the sum modulo 64 (127 when one does not open). It first looks at each
 * `<before><n>/lib` when `libraries`.
 */
function reader(before: string, after: string, count: number, libraries = false): Uint8Array {
  const digits = 80 + before.length
  const loop = (label: string, body: string) => `(local.set $i (i32.const 0)) (loop $${label}
      (call $digit (i32.const ${digits}) (i32.div_u (local.get $i) (i32.const 100)))
      (call $digit (i32.const ${digits + 1}) (i32.div_u (local.get $i) (i32.const 10)))
      (call $digit (i32.const ${digits + 2}) (local.get $i))
      ${body}
      (br_if $${label} (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))`
  return wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 2)
  (data (i32.const 16) "\\40\\00\\00\\00\\01\\00\\00\\00") (data (i32.const 80) "${before}000${after}")
  (func $digit (param $at i32) (param $n i32) (i32.store8 (local.get $at) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10)))))
  (func (export "_start") (local $i i32) (local $sum i32)
    ${libraries ? loop('look', `(if (call $stat (i32.const 3) (i32.const 0) (i32.const 80) (i32.const ${before.length + 3 + '/lib'.length}) (i32.const 256)) (then (call $exit (i32.const 126))))`) : ''}
    ${loop('next', `
      (if (call $open (i32.const 3) (i32.const 0) (i32.const 80) (i32.const ${before.length + 3 + after.length}) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 8))
        (then (call $exit (i32.const 127))))
      (drop (call $read (i32.load (i32.const 8)) (i32.const 16) (i32.const 1) (i32.const 24)))
      (drop (call $close (i32.load (i32.const 8))))
      (local.set $sum (i32.add (local.get $sum) (i32.load8_u (i32.const 64))))`)}
    (call $exit (i32.and (local.get $sum) (i32.const 63)))))`)
}
const LIMITS = { maxMemoryBytes: 2 * 65_536, stackMemoryBytes: 65_536 }
const content = (i: number): Uint8Array => { const bytes = utf8(` ${i}`.padEnd(2_000)); bytes[0] = i % 256; return bytes }
const sumTo = (count: number) => Array.from({ length: count }, (_, i) => i % 256).reduce((a, b) => a + b) % 64
const numbered = <T>(count: number, entry: (name: string, i: number) => T): T[] => Array.from({ length: count }, (_, i) => entry(String(i).padStart(3, '0'), i))

/** Runs the step of `program` on a device that has loaded nothing of `store`: its exit code, and how often it stopped for content. */
async function stepOf(cas: ContentAddressedStore, program: Uint8Array, packages: Record<string, string>) {
  const ref = await putWasmContinuationProgram(cas, await compileWasmContinuation(program, { ...LIMITS, allowWasi: true }), 'public')
  return async (store: BytesStore) => {
    clearPureWasiProcV3Memo()
    resetPerfCounters()
    const { output } = await executeWasiProcV3({
      cas: new ContentAddressedStore({ store }), partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages, program: ref, maxMemoryBytes: LIMITS.maxMemoryBytes, maxFuel: 50_000_000 },
    })
    return { exitCode: (output as { exitCode?: number }).exitCode, stops: (perfCounters()['wasi-proc-v3.fault-pause'] ?? 0) + (perfCounters()['wasi-proc-v3.fault-restart'] ?? 0) }
  }
}

it('a step that reads many files its device has not loaded stops a few times, not once for each, and not at all when it runs again', async () => {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const files = Object.fromEntries(numbered(400, (name, i) => [`${name}/f`, content(i)]))
  const step = await stepOf(cas, reader('/pkg/t/', '/f', 400), { t: (await putTreeDag(cas, files, 'public')).ref })
  const first = await step(store)
  expect(first.exitCode).toBe(sumTo(400))
  expect(first.stops).toBeGreaterThan(0)
  expect(first.stops).toBeLessThan(20)
  expect(await step(store)).toEqual({ exitCode: sumTo(400), stops: 0 })

  // A file nobody holds still stops the step that reads it, however much was read ahead
  const lost = computeBlobDagHash(content(399))
  const holed: BytesStore = Object.assign(Object.create(store) as MemoryBytesStore, {
    get: async (key: string) => key.endsWith(lost) ? null : store.get(key),
    getMany: async (keys: readonly string[]) => Promise.all(keys.map(key => holed.get(key))),
  })
  await expect(step(holed)).rejects.toMatchObject({ hash: lost })
})

it('a step that reads a file of each library on its path stops a few times, not once for each library', async () => {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const packages = Object.fromEntries(await Promise.all(numbered(60, async (name, i) => {
    const libRoot = (await putTreeDag(cas, { f: content(i) }, 'public')).ref
    return [`p${name}`, (await putPackageDag(cas, { name: `p${name}`, version: '1', files: { 'bin': content(0) }, tool: { libRoot } }, 'public')).ref] as const
  })))
  const { exitCode, stops } = await (await stepOf(cas, reader('/pkg/p', '/lib/f', 60, true), packages))(store)
  expect(exitCode).toBe(sumTo(60))
  expect(stops).toBeLessThan(15)
})

it('looks at each package once, however often the run stops', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const trees = await Promise.all(numbered(100, async (_, i) => [`t${i}`, (await putTreeDag(cas, { a: content(2 * i), b: content(2 * i + 1) }, 'public')).ref] as const))
  const ahead: (readonly string[])[] = []
  let looks = 0
  const look = cas.getSyncView.bind(cas)
  Object.assign(cas, {
    getSyncView: (...asked: Parameters<typeof look>) => { looks++; return look(...asked) },
    readAhead: (roots: readonly string[]) => { ahead.push(roots); return Promise.resolve(0) },
  })
  const faults = new FaultReadAhead(cas, 'public', null, Object.fromEntries(trees))
  for (let i = 0; i < 100; i++) await faults.after(new MissingDependencyError(computeBlobDagHash(content(2 * i)), 'cas'))
  // The first four stops read nothing ahead, and each other the file beside its own
  expect(ahead).toHaveLength(96)
  expect(ahead.at(-1)).toContain(computeBlobDagHash(content(199)))
  expect(looks).toBeLessThan(400)
})

it('a run that pauses for each file it lacks reads ahead what it makes use of, and not all that lies beside it', async () => {
  const store = new MemoryBytesStore(), SIZE = 16 * 1024, FILES = 1500
  const body = (i: number): Uint8Array => new Uint8Array(SIZE).fill(i % 251).map((v, at) => at < 4 ? i >>> (8 * at) : v)
  const tree = await putTreeDag(new ContentAddressedStore({ store }), Object.fromEntries(numbered(FILES, (name, i) => [name, body(i)])), 'public')
  /** The files `order` read one after another, each stopped for when it is not held: how many stops, and what was loaded for them. */
  const read = async (order: readonly number[], paused: boolean): Promise<{ readonly stops: number; readonly loaded: number }> => {
    const cas = new ContentAddressedStore({ store }), release = cas.retainReads({ wholeTrees: true }), readAhead = cas.readAhead.bind(cas)
    let loaded = 0
    Object.assign(cas, { readAhead: async (...asked: Parameters<typeof readAhead>) => { const bytes = await readAhead(...asked); loaded += bytes; return bytes } })
    const faults = new FaultReadAhead(cas, 'public', null, { t: tree.ref })
    expect(await cas.ensureLoaded(parseCasRef(tree.ref), 'public', { prefetch: false })).toBe(true)
    let stops = 0
    for (const i of order) {
      const hash = computeBlobDagHash(body(i))
      if (cas.getSyncView(hash, 'public') !== null) continue
      stops++
      await cas.ensureLoaded(hash, 'public', { prefetch: false })
      await faults.after(new MissingDependencyError(hash, 'cas'), paused)
    }
    release()
    return { stops, loaded }
  }
  const all = Array.from({ length: FILES }, (_, i) => i), scattered = Array.from({ length: 60 }, (_, i) => i * 7919 % FILES)
  // One after another: a few stops for all of them
  expect((await read(all, true)).stops).toBeLessThan(20)
  // Here and there: at most the allowance and a few times what was used of it, of the 24 MB beside them
  const some = await read(scattered, true)
  expect(some.stops).toBeGreaterThan(5)
  expect(some.loaded).toBeLessThan(6 * 1024 * 1024)
  // A run that starts again for each has its work to lose, and so loads more for fewer stops
  const again = await read(scattered, false)
  expect(again.stops).toBeLessThan(some.stops)
})
