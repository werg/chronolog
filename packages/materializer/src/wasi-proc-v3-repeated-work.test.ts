import binaryen from 'binaryen'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { describe, expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putTreeDag } from '@chronolog/records'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor } from './wasi-proc-v3.js'
import { seedDrive as seed, type Scenario } from './wasi-process-proof-fixture.js'

// A run starts again for what its host does not have at hand: these are the runs that would do so most.

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

/** `$digits` writes the last `$k` digits of `$n`, the last one at `$at`. */
const DIGITS = `(func $digits (param $n i32) (param $at i32) (param $k i32)
  (loop $next
    (i32.store8 (local.get $at) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (local.set $n (i32.div_u (local.get $n) (i32.const 10)))
    (local.set $at (i32.sub (local.get $at) (i32.const 1)))
    (br_if $next (local.tee $k (i32.sub (local.get $k) (i32.const 1))))))`

/**
 * Reads the file `/mnt/d<nnn>/f<nnnn>` and asks a query, `count` times (the files go round after `files`),
 * after `work` rounds of 8 fuel.
 */
const readAndAsk = (work: number, count: number, files: number, dirs: number): string => `(module
  (import "chronolog_proc" "log_query" (func $ask (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1) (data (i32.const 64) "/mnt/d000/f0000") (data (i32.const 96) "t0000000")
  ${DIGITS}
  (func (export "_start") (local $i i32) (local $file i32)
    (loop $work (br_if $work (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${work}))))
    (local.set $i (i32.const 0))
    (loop $more
      (local.set $file (i32.rem_u (i32.mul (local.get $i) (i32.const 379)) (i32.const ${files})))
      (call $digits (local.get $file) (i32.const 78) (i32.const 4))
      (call $digits (i32.rem_u (local.get $file) (i32.const ${dirs})) (i32.const 72) (i32.const 3))
      (if (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 15) (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 9))))
      (drop (call $close (i32.load (i32.const 200))))
      (call $digits (local.get $i) (i32.const 103) (i32.const 7))
      (drop (call $ask (i32.const 96) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 300) (i32.const 1000)))
      (br_if $more (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))))`

/** Prints each of `count` files `<dir>/d<nnn>/f<nnnn>` in `dirs` directories, in an order far from that of their paths. */
const readAll = (dir: string, count: number, dirs: number): string => {
  const base = `${dir}/d000/f0000`, end = 64 + base.length - 1
  return `(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 1) (data (i32.const 64) "${base}")
    ${DIGITS}
    (func (export "_start") (local $i i32) (local $file i32)
      (loop $more
        (local.set $file (i32.rem_u (i32.mul (local.get $i) (i32.const 379)) (i32.const ${count})))
        (call $digits (local.get $file) (i32.const ${end}) (i32.const 4))
        (call $digits (i32.rem_u (local.get $file) (i32.const ${dirs})) (i32.const ${end - 6}) (i32.const 3))
        (if (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${base.length}) (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 200)) (then (call $exit (i32.const 9))))
        (i32.store (i32.const 0) (i32.const 1000)) (i32.store (i32.const 4) (i32.const 100))
        (drop (call $read (i32.load (i32.const 200)) (i32.const 0) (i32.const 1) (i32.const 8)))
        (i32.store (i32.const 4) (i32.load (i32.const 8)))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        (drop (call $close (i32.load (i32.const 200))))
        (br_if $more (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))))`
}

/** Works for `work` rounds (8 fuel each), then asks `count` different queries. */
const askAll = (work: number, count: number): string => `(module
  (import "chronolog_proc" "log_query" (func $ask (param i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1) (data (i32.const 64) "t0000000")
  ${DIGITS}
  (func (export "_start") (local $i i32)
    (loop $work (br_if $work (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${work}))))
    (local.set $i (i32.const 0))
    (loop $more
      (call $digits (local.get $i) (i32.const 71) (i32.const 7))
      (drop (call $ask (i32.const 64) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 100) (i32.const 1000)))
      (br_if $more (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))))`

/** Counts the times a run stops for something its host's store has not loaded. */
class CountingStore extends ContentAddressedStore {
  stops = 0
  override async ensureLoaded(...args: Parameters<ContentAddressedStore['ensureLoaded']>): Promise<boolean> {
    this.stops++
    return super.ensureLoaded(...args)
  }
  override async ensureLoadedMany(...args: Parameters<ContentAddressedStore['ensureLoadedMany']>): Promise<boolean[]> {
    this.stops++
    return super.ensureLoadedMany(...args)
  }
}

const COUNT = 600
const namesIn = (dirs: number): string[] => Array.from({ length: COUNT }, (_, i) => `d${String(i % dirs).padStart(3, '0')}/f${String(i).padStart(4, '0')}`)
const names = namesIn(20)
const texts = names.map((_, i) => `file ${i}\n`)
const printed = names.map((_, i) => texts[(i * 379) % COUNT]).join('')

/** A drive of `refs`, written to the store itself, where a cold reader finds it. */
async function seedDrive(cas: ContentAddressedStore, refs: Readonly<Record<string, string>>): Promise<JsonValue> {
  const batch = cas.beginBatch(), drive: Scenario['drive'] = { files: {}, refs }
  const treeRoot = await seed(cas, drive)
  await cas.flushBatch(batch)
  return { drive: { format: 'chronolog-vfs/v2', treeRoot } }
}

async function descriptorOf(cas: ContentAddressedStore, wat: string, more: Partial<WasiProcV3Descriptor> = {}): Promise<WasiProcV3Descriptor> {
  const program = casRef((await putBlobDag(cas, wasm(wat), 'public')).hash)
  return { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 1024 * 1024, maxFuel: 100_000_000, ...more }
}

describe('many files a host has not loaded', () => {
  for (const processes of [undefined, WASI_PROC_V3_PROCESSES_V1] as const) {
    it(`reads ${COUNT} drive files one by one with a few stops${processes === undefined ? '' : ' (posix-processes-v1)'}`, async () => {
      const store = new MemoryBytesStore(), warm = new ContentAddressedStore({ store })
      const descriptor = await descriptorOf(warm, readAll('/mnt', COUNT, 20), processes === undefined ? {} : { processes })
      const context = await seedDrive(warm, Object.fromEntries(names.map((name, i) => [`/${name}`, texts[i]!])))
      const run = (cas: ContentAddressedStore) => executeWasiProcV3({
        cas, partition: 'public', descriptor, inputs: { args: ['t'] }, context,
      })
      const held = await run(warm), cold = new CountingStore({ store })
      expect(held.output).toMatchObject({ exitCode: 0, stdout: printed })
      expect(await run(cold)).toEqual(held)
      expect(cold.stops).toBeGreaterThan(0)
      expect(cold.stops).toBeLessThan(16)
    })
  }

  it('goes on without what the store does not hold, and still reports a file it needs', async () => {
    const store = new MemoryBytesStore(), warm = new ContentAddressedStore({ store })
    const refs = Object.fromEntries(names.map((name, i) => [`/${name}`, texts[i]!]))
    const context = await seedDrive(warm, { ...refs, '/d000/unread': 'nobody reads this' })
    const lost = async (text: string): Promise<ContentAddressedStore> => {
      const missing = (await putBlobDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), utf8(text), 'public')).hash
      const partly = new MemoryBytesStore()
      for (const key of await store.keys()) if (!key.includes(missing)) await partly.put(key, (await store.get(key))!)
      return new ContentAddressedStore({ store: partly })
    }
    const descriptor = await descriptorOf(warm, readAll('/mnt', COUNT, 20), { processes: WASI_PROC_V3_PROCESSES_V1 })
    const run = (cas: ContentAddressedStore) => executeWasiProcV3({ cas, partition: 'public', descriptor, inputs: { args: ['t'] }, context })
    expect((await run(await lost('nobody reads this'))).output).toMatchObject({ exitCode: 0, stdout: printed })
    await expect(run(await lost(texts[599]!))).rejects.toThrow('MISSING_DEPENDENCY')
  })

  it('reads the files of a package, each in its own directory, with a few stops', async () => {
    const store = new MemoryBytesStore(), warm = new ContentAddressedStore({ store })
    const src = (await putTreeDag(warm, Object.fromEntries(namesIn(COUNT).map((name, i) => [name, texts[i]!])), 'public')).ref
    const descriptor = await descriptorOf(warm, readAll('/pkg/src', COUNT, COUNT), { processes: WASI_PROC_V3_PROCESSES_V1, packages: { src } })
    const run = (cas: ContentAddressedStore) => executeWasiProcV3({ cas, partition: 'public', descriptor, inputs: { args: ['t'] }, context: {} })
    const held = await run(warm), cold = new CountingStore({ store })
    expect(held.output).toMatchObject({ exitCode: 0, stdout: printed })
    expect(await run(cold)).toEqual(held)
    expect(cold.stops).toBeLessThan(16)
  })
})

describe('many queries', () => {
  const ask = async (work: number, count: number, profiled = true) => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = await descriptorOf(cas, askAll(work, count), { queriesLog: true, ...(profiled ? { processes: WASI_PROC_V3_PROCESSES_V1 } : {}) })
    let asked = 0
    const queryTopic = async (): Promise<{ value: JsonValue }> => { asked++; return { value: null } }
    const result = await executeWasiProcV3({ cas, partition: 'public', descriptor, inputs: { args: ['t'] }, context: {}, queryTopic })
    return { result, asked }
  }

  it('answers hundreds of different ones, and refuses a run that repeats too much work for them', async () => {
    const { result, asked } = await ask(1, 300)
    expect(result.output).toMatchObject({ exitCode: 0 })
    expect(result.reads.log).toHaveLength(300)
    expect(asked).toBe(300)
    const endless = await ask(1, 1_000_000)
    expect(endless.result.output).toEqual({ rejected: 'wasi:too_many_queries' })
    expect(endless.asked).toBeGreaterThan(500)
  }, 60_000)

  it('are counted alike on a host that has everything at hand and on one that has nothing', async () => {
    const store = new MemoryBytesStore(), warm = new ContentAddressedStore({ store })
    const context = await seedDrive(warm, Object.fromEntries(names.map((name, i) => [`/${name}`, texts[i]!])))
    // Nearly all its fuel first, then queries without end: refused after about 4 * 0.1 G + 16 G of repeated work
    const run = async (cas: CountingStore, count: number) => {
      const descriptor = await descriptorOf(warm, readAndAsk(11_000_000, count, COUNT, 20), { queriesLog: true, processes: WASI_PROC_V3_PROCESSES_V1 })
      const asked: string[] = []
      const queryTopic = async (topic: string): Promise<{ value: JsonValue }> => { asked.push(topic); return { value: null } }
      return { result: await executeWasiProcV3({ cas, partition: 'public', descriptor, inputs: { args: ['t'] }, context, queryTopic }), asked, stops: cas.stops }
    }
    const held = new CountingStore({ store })
    await run(held, COUNT) // reads what it can: at hand from now on
    held.stops = 0
    const release = held.retainReads({ wholeTrees: true })
    try {
      await held.hydrateTree(parseCasRef(String((context as { drive: { treeRoot: string } }).drive.treeRoot)), 'public')
      const cold = await run(new CountingStore({ store }), 1_000_000), again = await run(held, 1_000_000)
      expect(cold.result.output).toEqual({ rejected: 'wasi:too_many_queries' })
      expect(again).toMatchObject({ result: cold.result, asked: cold.asked })
      expect(cold.stops).toBeGreaterThan(again.stops)
      // One query fewer than the refused one: both end, with the same output, reads and fuel
      const most = cold.asked.length
      const last = await run(new CountingStore({ store }), most)
      expect(last.result.output).toMatchObject({ exitCode: 0 })
      expect((await run(held, most)).result).toEqual(last.result)
      expect((await run(held, most + 1)).result.output).toEqual({ rejected: 'wasi:too_many_queries' })
    } finally { release() }
  }, 120_000)

  it('stops a run without the profile after 256 attempts, as before', async () => {
    expect((await ask(1, 255, false)).result.output).toMatchObject({ exitCode: 0 })
    await expect(ask(1, 256, false)).rejects.toThrow('WASI_PROC_V3_MAX_ATTEMPTS_EXCEEDED')
  }, 60_000)
})
