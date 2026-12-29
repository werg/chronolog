import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, perfCounters, resetPerfCounters, type CborValue } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { continuationBuildKey, isContinuationBuildOf } from './program-builds.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { DerivationTable, type DerivationAnswer, type DerivationClaim, type DerivationTableOptions, type DerivePolicy } from './derivation-table.js'
import { parseHotPages } from './hot-pages.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { FoldInterruptedError, type UsageVector } from '@chronolog/kernel'
import {
  clearWarmContinuationInstances,
  runWasmContinuationQuantum, WASM_CONTINUATION_SPECULATION_PAGES, WasmContinuationPagesMissingError,
  type ContinuationResidency, type LazyContinuationMemory,
} from './wasm-continuation-prototype.js'
import { jobsOnlySandbox } from './sandbox.fixture.js'

/** A store that remembers which keys a reader loaded from it, and can lose some. */
class CountingStore extends MemoryBytesStore {
  readonly loaded = new Set<string>()
  readonly lost = new Set<string>()
  override async get(key: string): Promise<Uint8Array | null> {
    this.loaded.add(key)
    return this.lost.has(key.slice(key.lastIndexOf('/') + 1)) ? null : super.get(key)
  }
}

const PAGE = 4096
const at = (page: number, offset = 0) => page * PAGE + offset
/** 8 MiB of memory (2,048 pages of 4 KiB), of which a resumed quantum touches a dozen. */
const IMAGE_PAGES = 2048

/**
 * Three phases, each ended by waiting for input. The first writes its own address into the first
 * word of every page and "ok\n" into page 600. The second reads pages it never touched since the
 * resume (5, 77), copies (300 to 400) and fills (500) with bulk operations, stores to a page before
 * loading from it (800), lets the host read stdin into the middle of a page (700) and grows memory.
 * The third checks all of it from the next checkpoint and lets the host write page 600 to stdout.
 * Any wrong word traps.
 */
const WAT = `(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
  (memory (export "memory") ${IMAGE_PAGES / 16} ${IMAGE_PAGES / 8})
  (func $eq (param $a i32) (param $b i32) (if (i32.ne (local.get $a) (local.get $b)) (then (unreachable))))
  (func $pause (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0))))))
  (func (export "_start") (local $p i32)
    (local.set $p (i32.const ${PAGE}))
    (loop $fill
      (i32.store (local.get $p) (local.get $p))
      (local.set $p (i32.add (local.get $p) (i32.const ${PAGE})))
      (br_if $fill (i32.lt_u (local.get $p) (i32.const ${at(IMAGE_PAGES)}))))
    (i32.store8 (i32.const ${at(600, 16)}) (i32.const 111))
    (i32.store8 (i32.const ${at(600, 17)}) (i32.const 107))
    (i32.store8 (i32.const ${at(600, 18)}) (i32.const 10))
    (call $pause)
    (call $eq (i32.load (i32.const ${at(5)})) (i32.const ${at(5)}))
    (call $eq (i32.load (i32.const ${at(77)})) (i32.const ${at(77)}))
    (memory.copy (i32.const ${at(400, 8)}) (i32.const ${at(300)}) (i32.const 4))
    (memory.fill (i32.const ${at(500, 8)}) (i32.const 127) (i32.const 4))
    (i32.store (i32.const ${at(800, 4)}) (i32.const 4660))
    (call $eq (i32.load (i32.const ${at(800)})) (i32.const ${at(800)}))
    (call $eq (i32.load (i32.const ${at(800, 4)})) (i32.const 4660))
    (i32.store (i32.const 32) (i32.const ${at(700, 100)})) (i32.store (i32.const 36) (i32.const 2))
    (call $eq (call $read (i32.const 0) (i32.const 32) (i32.const 1) (i32.const 40)) (i32.const 0))
    (call $eq (i32.load (i32.const 40)) (i32.const 2))
    (call $eq (i32.load (i32.const ${at(700)})) (i32.const ${at(700)}))
    (call $eq (i32.load8_u (i32.const ${at(700, 100)})) (i32.const 120))
    (call $eq (memory.grow (i32.const 1)) (i32.const ${IMAGE_PAGES / 16}))
    (i32.store (i32.const ${at(IMAGE_PAGES, 4)}) (i32.const 99))
    (call $eq (i32.load (i32.const ${at(IMAGE_PAGES, 4)})) (i32.const 99))
    (call $pause)
    (call $eq (i32.load (i32.const ${at(400, 8)})) (i32.const ${at(300)}))
    (call $eq (i32.load (i32.const ${at(500, 8)})) (i32.const 2139062143))
    (call $eq (i32.load (i32.const ${at(500)})) (i32.const ${at(500)}))
    (call $eq (i32.load (i32.const ${at(800, 4)})) (i32.const 4660))
    (call $eq (i32.load8_u (i32.const ${at(700, 101)})) (i32.const 121))
    (call $eq (i32.load (i32.const ${at(IMAGE_PAGES, 4)})) (i32.const 99))
    (i32.store (i32.const 0) (i32.const ${at(600, 16)})) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`

function wasm(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

const MAX_MEMORY = at(IMAGE_PAGES * 2)

async function setup(polls: 'io+fuel' | 'io', residency = true, text = WAT) {
  const store = new CountingStore()
  const cas = new ContentAddressedStore({ store })
  const compiled = await compileWasmContinuation(wasm(text), { allowWasi: true, maxMemoryBytes: MAX_MEMORY, stackMemoryBytes: 64 * 1024, polls, residency })
  const program = await putWasmContinuationProgram(cas, compiled, 'public')
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: MAX_MEMORY, maxFuel: 10_000_000 }
  const run = async (on: ContentAddressedStore, quantum: Record<string, unknown>, memory?: 'lazy' | 'eager') => {
    const res = await executeWasiProcV3({
      cas: on, descriptor, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, ...quantum } },
      ...(memory !== undefined ? { memory } : {}),
    })
    return { output: res.output as Record<string, JsonValue>, workingSet: res.workingSet }
  }
  const first = (await run(cas, {})).output
  expect(first).toMatchObject({ status: 'suspended' })
  return { store, cas, compiled, run, checkpoint: first.checkpointRoot as string }
}

/** Phases two and three from the first checkpoint, on one store; and the keys each loaded from it. */
async function resume(s: Awaited<ReturnType<typeof setup>>, on: ContentAddressedStore, memory?: 'lazy' | 'eager') {
  s.store.loaded.clear()
  const second = await s.run(on, { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, memory)
  const loaded = s.store.loaded.size
  const third = second.output.status === 'suspended'
    ? await s.run(on, { checkpointRoot: second.output.checkpointRoot, deliveries: [{ kind: 'stdin', data: 'z' }] }, memory)
    : null
  return { second, third, loaded }
}

describe('lazy Wasm memory (docs/LAZY_MEMORY.md, B)', () => {
  it('gives a build with the residency check its own identity: neither build is taken as the other', async () => {
    const source = wasm(WAT)
    const plain = await compileWasmContinuation(source, { allowWasi: true, maxMemoryBytes: MAX_MEMORY })
    const resident = await compileWasmContinuation(source, { allowWasi: true, maxMemoryBytes: MAX_MEMORY, residency: true })
    expect(resident.moduleHash).not.toBe(plain.moduleHash)
    // A kept or claimed build is taken by its key: the resident build has its own, and neither is the other's
    const plainOptions = { allowWasi: true, maxMemoryBytes: MAX_MEMORY }, residentOptions = { ...plainOptions, residency: true }
    expect(continuationBuildKey(plain.sourceHash, residentOptions)).not.toBe(continuationBuildKey(plain.sourceHash, plainOptions))
    expect(isContinuationBuildOf(resident, plain.sourceHash, residentOptions)).toBe(true)
    expect(isContinuationBuildOf(plain, plain.sourceHash, residentOptions)).toBe(false)
    expect(isContinuationBuildOf(resident, plain.sourceHash, plainOptions)).toBe(false)
    expect(isContinuationBuildOf(plain, plain.sourceHash, plainOptions)).toBe(true)
  })

  it('a cold lazy resume loads only the pages it touches and reaches the same outputs, roots and fuel as an eager and a warm one', async () => {
    const s = await setup('io')
    const warm = await resume(s, s.cas)
    const eager = await resume(s, new ContentAddressedStore({ store: s.store }), 'eager')
    const lazy = await resume(s, new ContentAddressedStore({ store: s.store }))
    expect(warm.second.output).toMatchObject({ status: 'suspended' })
    expect(warm.third?.output).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'ok\n' })
    // State, outputs, fuel and charges: identical however the memory arrived
    for (const other of [eager, lazy]) {
      expect(other.second.output).toEqual(warm.second.output)
      expect(other.third?.output).toEqual(warm.third?.output)
    }
    // The eager resume read the whole image; the lazy one about one tenth of it
    expect(eager.loaded).toBeGreaterThan(IMAGE_PAGES)
    expect(lazy.loaded).toBeLessThan(IMAGE_PAGES / 8)
    })

  it('the program waits for the pages its device holds and goes on: nothing it did is done again, and the outcome is that of a run that starts again', async () => {
    const s = await setup('io')
    const engine = WebAssembly as { Suspending?: unknown }, { Suspending } = engine
    expect(Suspending).toBeDefined()
    const counted = async () => {
      clearWarmContinuationInstances()
      resetPerfCounters()
      const { second, third } = await resume(s, new ContentAddressedStore({ store: s.store }))
      const { 'wasi-proc-v3.page-pause': pauses = 0, 'wasi-proc-v3.page-restart': restarts = 0 } = perfCounters()
      return { second, third, pauses, restarts }
    }
    const waited = await counted()
    delete engine.Suspending
    let again: typeof waited
    try { again = await counted() } finally { engine.Suspending = Suspending }
    expect(waited.second.output).toMatchObject({ status: 'suspended' })
    expect(waited.third?.output).toMatchObject({ status: 'exited', exitCode: 0 })
    expect([waited.second, waited.third]).toEqual([again.second, again.third])
    expect(waited.restarts).toBe(0)
    expect(waited.pauses).toBeGreaterThan(3)
    expect(again.restarts).toBeGreaterThan(0)
    expect(again.pauses).toBe(0)
  })

  it('pages loaded while it waits go into its memory: a program that goes back and forth in more than the store holds has each loaded once', async () => {
    // The second step reads one page of each 1 MiB block, then the next of each, 64 times over
    const s = await setup('io', true, `(module
      (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32))) (memory (export "memory") ${IMAGE_PAGES / 16})
      (func (export "_start") (local $p i32) (local $round i32) (local $sum i32)
        (loop $l (i32.store (local.get $p) (i32.add (local.get $p) (i32.const 1))) (br_if $l (i32.lt_u (local.tee $p (i32.add (local.get $p) (i32.const ${PAGE}))) (i32.const ${at(IMAGE_PAGES)}))))
        (drop (call $wait (i32.const 0)))
        (loop $rounds
          (local.set $p (i32.mul (local.get $round) (i32.const ${at(1)})))
          (loop $l (local.set $sum (i32.add (local.get $sum) (i32.load (local.get $p)))) (br_if $l (i32.lt_u (local.tee $p (i32.add (local.get $p) (i32.const ${at(256)}))) (i32.const ${at(IMAGE_PAGES)}))))
          (br_if $rounds (i32.lt_u (local.tee $round (i32.add (local.get $round) (i32.const 1))) (i32.const 64))))
        (i32.store (i32.const ${at(900)}) (local.get $sum))
        (drop (call $wait (i32.const 0)))))`)
    const step = async (memory: 'lazy' | 'eager') => {
      clearWarmContinuationInstances()
      resetPerfCounters()
      const { output } = await s.run(new ContentAddressedStore({ store: s.store, maxCacheBytes: 2 * 1024 * 1024 }), { checkpointRoot: s.checkpoint }, memory)
      return { output, pauses: perfCounters()['wasi-proc-v3.page-pause'] ?? 0 }
    }
    const lazy = await step('lazy'), eager = await step('eager')
    expect(lazy.output).toMatchObject({ status: 'suspended' })
    expect(lazy.output).toEqual(eager.output)
    // One for each block, and a few while the blocks were still small
    expect(lazy.pauses).toBeGreaterThan(7)
    expect(lazy.pauses).toBeLessThan(48)
  })

  it('a call that takes input waits for the pages it touches before it begins: it takes the input once', async () => {
    // Each read takes one byte, into a page and with its length to another that are both absent
    const read = (buffer: number, length: number) => `(i32.store (i32.const 32) (i32.const ${at(buffer)})) (i32.store (i32.const 36) (i32.const 1))
      (if (call $read (i32.const 0) (i32.const 32) (i32.const 1) (i32.const ${at(length)})) (then (unreachable)))
      (if (i32.ne (i32.load (i32.const ${at(length)})) (i32.const 1)) (then (unreachable)))`
    const s = await setup('io', true, `(module
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
      (memory (export "memory") ${IMAGE_PAGES / 16})
      (func (export "_start") (local $p i32)
        (loop $fill
          (i32.store (local.get $p) (local.get $p))
          (br_if $fill (i32.lt_u (local.tee $p (i32.add (local.get $p) (i32.const ${PAGE}))) (i32.const ${at(IMAGE_PAGES)}))))
        (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0)))))
        ${read(700, 900)}
        ${read(1300, 1500)}
        (i32.store8 (i32.const ${at(700, 1)}) (i32.load8_u (i32.const ${at(1300)})))
        (i32.store (i32.const 0) (i32.const ${at(700)})) (i32.store (i32.const 4) (i32.const 2))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const ${at(1700)})))))`)
    clearWarmContinuationInstances()
    resetPerfCounters()
    const { output } = await s.run(new ContentAddressedStore({ store: s.store }), { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] })
    expect(output).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'xy' })
    expect(perfCounters()['wasi-proc-v3.page-restart']).toBeUndefined()
    const eager = await s.run(new ContentAddressedStore({ store: s.store }), { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'eager')
    expect(output).toEqual(eager.output)
  })

  // Read whole, the image of 2,048 pages is asked for in groups; read page by page, a dozen blocks of 16
  it.each([['page by page', undefined, 20], ['whole', 'eager', 40]] as const)('a device that holds none of an image it reads %s asks for many pages at a time, through the fetcher of any content', async (_, memory, most) => {
    const s = await setup('io')
    const cold = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const give = async (hash: string) => {
      const node = (await s.cas.get(hash, 'any'))!
      await cold.put(node.bytes, node.links, 'public')
      return node
    }
    const copy = async (hash: string): Promise<void> => {
      if (await cold.get(hash, 'public') === null) for (const link of (await give(hash)).links) await copy(link)
    }
    const program = await putWasmContinuationProgram(s.cas, s.compiled, 'public')
    await copy(program.slice('cas:sha256-'.length))
    const checkpoint = await give(s.checkpoint.slice('cas:sha256-'.length))
    const { memoryRoot, stackRoot } = JSON.parse(new TextDecoder().decode(checkpoint.bytes)) as { memoryRoot: string; stackRoot: string }
    await copy(stackRoot.slice('cas:sha256-'.length))
    await give(memoryRoot.slice('cas:sha256-'.length))

    // No `fetchNodes`: only the fetcher that a step asks for any content it lacks
    const asked: number[] = []
    clearWarmContinuationInstances()
    const { output } = await executeWasiProcV3({
      cas: cold, partition: 'public', context: {}, ...(memory === undefined ? {} : { memory }),
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: MAX_MEMORY, maxFuel: 10_000_000 },
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] } },
      fetchMissing: async missing => {
        const nodes = 'nodes' in missing ? missing.nodes : [missing.tree]
        asked.push(nodes.length)
        for (const hash of nodes) await give(hash)
      },
    })
    clearWarmContinuationInstances()
    expect(output).toEqual((await resume(s, s.cas, 'eager')).second.output)
    expect(Math.max(...asked)).toBeGreaterThan(16)
    expect(asked.length).toBeLessThan(most)
    clearWarmContinuationInstances()
  })

  it('a page no device can supply stops the step as a missing node, never as an outcome', async () => {
    const s = await setup('io+fuel')
    // A cold store that lost page 77's leaf
    const missing = await pageLeaf(s.cas, await checkpointMemoryRoot(s.cas, s.checkpoint), 77)
    s.store.lost.add(missing)
    // Nor does a kept instance hold it
    clearWarmContinuationInstances()
    const failed = await s.run(new ContentAddressedStore({ store: s.store }), { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] })
      .then(res => ({ output: res.output }), (error: unknown) => ({ error: error as Error }))
    expect('error' in failed && failed.error.message).toBe(`MISSING_DEPENDENCY:cas/${missing}`)
  })

  it('an attempt goes on past a miss as if the page held zeros and ends naming every page it missed: one restart brings them all', async () => {
    // Writes the first word of 32 pages, burns fuel (the first quantum stops there), then sums the
    // words and traps unless the sum is right: an attempt that read zeros traps
    const expected = Array.from({ length: 32 }, (_, i) => i * PAGE + 1).reduce((a, b) => a + b)
    const program = await compileWasmContinuation(wasm(`(module (memory (export "memory") 2 2)
      (func (export "run") (result i32) (local $p i32) (local $s i32) (local $i i32)
        (loop $w (i32.store (local.get $p) (i32.add (local.get $p) (i32.const 1)))
          (local.set $p (i32.add (local.get $p) (i32.const ${PAGE})))
          (br_if $w (i32.lt_u (local.get $p) (i32.const 131072))))
        (local.set $i (i32.const 2000))
        (loop $b (local.set $i (i32.sub (local.get $i) (i32.const 1))) (br_if $b (local.get $i)))
        (local.set $p (i32.const 0))
        (loop $r (local.set $s (i32.add (local.get $s) (i32.load (local.get $p))))
          (local.set $p (i32.add (local.get $p) (i32.const ${PAGE})))
          (br_if $r (i32.lt_u (local.get $p) (i32.const 131072))))
        (if (i32.ne (local.get $s) (i32.const ${expected})) (then (unreachable)))
        (local.get $s)))`), { maxMemoryBytes: 131072, residency: true })
    const options = { entry: 'run', fuelPolicy: 'lifetime' as const, maxFuel: 1_000_000, quantumFuel: 2000 }
    const first = await runWasmContinuationQuantum(program, options)
    if (first.status !== 'suspended') throw new Error('expected a checkpoint')
    const eager = await runWasmContinuationQuantum(program, { ...options, quantumFuel: 1_000_000 }, first.checkpoint)
    expect(eager).toMatchObject({ status: 'returned', value: expected })
    // The same checkpoint without its memory, and an image this device holds none of
    const row = assertCanonicalCbor(first.checkpoint, { ...DEFAULT_DECODE_LIMITS, maxBytes: 1 << 20, maxBlobBytes: 1 << 20 }) as CborValue[]
    const bare = encodeCanonicalCbor([...row.slice(0, 9), new Uint8Array(0), ...row.slice(10)])
    const held = new Set<number>()
    const lazyMemory: LazyContinuationMemory = {
      byteLength: first.memory.byteLength,
      read: (index, out) => {
        if (!held.has(index)) return false
        out.set(first.memory.subarray(index * PAGE, (index + 1) * PAGE))
        return true
      },
    }
    // The first attempt traps on the zeros it read: that is never the outcome, the pages are
    const attempt = await runWasmContinuationQuantum(program, { ...options, quantumFuel: 1_000_000, lazyMemory }, bare).then(() => null, (e: unknown) => e)
    expect(attempt).toBeInstanceOf(WasmContinuationPagesMissingError)
    expect((attempt as WasmContinuationPagesMissingError).pages).toEqual(Array.from({ length: 32 }, (_, i) => i))
    for (const page of (attempt as WasmContinuationPagesMissingError).pages) held.add(page)
    const lazy = await runWasmContinuationQuantum(program, { ...options, quantumFuel: 1_000_000, lazyMemory }, bare)
    expect(lazy).toMatchObject({ status: 'returned', value: expected })
    expect(lazy.fuelUsed).toBe(eager.fuelUsed)
    expect(lazy.quantumFuelUsed).toBe(eager.quantumFuelUsed)
    expect(lazy.cumulativeFuelUsed).toBe(eager.cumulativeFuelUsed)
    expect(lazy.globals).toEqual(eager.globals)
    expect(lazy.memory).toEqual(eager.memory)
    expect(lazy.absent).toEqual(new Uint8Array(32))
  })

  it('an access that crosses into an absent page misses, even when its first page is resident', async () => {
    // Writes a word across pages 3 and 4, burns fuel (the first quantum stops there), reads page 2
    // (whose miss also fills page 3), then returns the word
    const at = 4 * PAGE - 2
    const program = await compileWasmContinuation(wasm(`(module (memory (export "memory") 1 1)
      (func (export "run") (result i32) (local $i i32)
        (i32.store (i32.const ${at}) (i32.const 0x11223344))
        (local.set $i (i32.const 2000))
        (loop $b (local.set $i (i32.sub (local.get $i) (i32.const 1))) (br_if $b (local.get $i)))
        (drop (i32.load (i32.const ${2 * PAGE + 8})))
        (i32.load (i32.const ${at}))))`), { maxMemoryBytes: 65536, residency: true })
    const options = { entry: 'run', fuelPolicy: 'lifetime' as const, maxFuel: 1_000_000, quantumFuel: 2000 }
    const first = await runWasmContinuationQuantum(program, options)
    if (first.status !== 'suspended') throw new Error('expected a checkpoint')
    const row = assertCanonicalCbor(first.checkpoint, { ...DEFAULT_DECODE_LIMITS, maxBytes: 1 << 20, maxBlobBytes: 1 << 20 }) as CborValue[]
    const bare = encodeCanonicalCbor([...row.slice(0, 9), new Uint8Array(0), ...row.slice(10)])
    const held = new Set([0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
    const lazyMemory: LazyContinuationMemory = {
      byteLength: first.memory.byteLength,
      read: (index, out) => {
        if (!held.has(index)) return false
        out.set(first.memory.subarray(index * PAGE, (index + 1) * PAGE))
        return true
      },
    }
    const options2 = { ...options, quantumFuel: 1_000_000, lazyMemory }
    const attempt = await runWasmContinuationQuantum(program, options2, bare).then(r => r, (e: unknown) => e)
    expect(attempt).toBeInstanceOf(WasmContinuationPagesMissingError)
    expect((attempt as WasmContinuationPagesMissingError).pages).toEqual([4])
    held.add(4)
    expect(await runWasmContinuationQuantum(program, options2, bare)).toMatchObject({ status: 'returned', value: 0x11223344 })
  })

  it('a speculative attempt ends at the first host call: the host never runs on what it computed', async () => {
    // Reads page 5, burns fuel (the first quantum stops there), then hands the host a buffer on page 0
    const program = await compileWasmContinuation(wasm(`(module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1 1)
      (func (export "run") (result i32) (local $i i32) (local $v i32)
        (i32.store (i32.const ${5 * PAGE}) (i32.const 9))
        (local.set $i (i32.const 2000))
        (loop $b (local.set $i (i32.sub (local.get $i) (i32.const 1))) (br_if $b (local.get $i)))
        (local.set $v (i32.load (i32.const ${5 * PAGE})))
        (drop (call $write (i32.const 1) (i32.const 64) (local.get $v) (i32.const 128)))
        (local.get $v)))`), { maxMemoryBytes: 65536, residency: true, allowWasi: true })
    let residency: ContinuationResidency | undefined
    let calls = 0
    const options = {
      entry: 'run', fuelPolicy: 'lifetime' as const, maxFuel: 1_000_000, quantumFuel: 2000,
      onMemory: (_memory: WebAssembly.Memory, _fuel: WebAssembly.Global, r?: ContinuationResidency) => { residency = r },
      extraImports: { wasi_snapshot_preview1: { fd_write: (_fd: number, iovs: number) => { residency?.touch(iovs, 8); calls++; return 0 } } },
    }
    const first = await runWasmContinuationQuantum(program, options)
    if (first.status !== 'suspended') throw new Error('expected a checkpoint')
    const row = assertCanonicalCbor(first.checkpoint, { ...DEFAULT_DECODE_LIMITS, maxBytes: 1 << 20, maxBlobBytes: 1 << 20 }) as CborValue[]
    const bare = encodeCanonicalCbor([...row.slice(0, 9), new Uint8Array(0), ...row.slice(10)])
    const held = new Set([0, 1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 13, 14, 15])
    const lazyMemory: LazyContinuationMemory = {
      byteLength: first.memory.byteLength,
      read: (index, out) => {
        if (!held.has(index)) return false
        out.set(first.memory.subarray(index * PAGE, (index + 1) * PAGE))
        return true
      },
    }
    const attempt = await runWasmContinuationQuantum(program, { ...options, quantumFuel: 1_000_000, lazyMemory }, bare).then(r => r, (e: unknown) => e)
    expect(attempt).toBeInstanceOf(WasmContinuationPagesMissingError)
    expect((attempt as WasmContinuationPagesMissingError).pages).toEqual([5, 6])
    expect(calls).toBe(0)
    held.add(5); held.add(6)
    expect(await runWasmContinuationQuantum(program, { ...options, quantumFuel: 1_000_000, lazyMemory }, bare)).toMatchObject({ status: 'returned', value: 9 })
    expect(calls).toBe(1)
  })

  it('refuses lazy memory for a program built without the check', async () => {
    const plain = await compileWasmContinuation(wasm('(module (memory 1 1) (func (export "run") (loop $l (br $l))))'), { maxMemoryBytes: 65536 })
    const lazyMemory = { byteLength: 65536, read: () => true, fetch: async () => {} }
    await expect(runWasmContinuationQuantum(plain, { entry: 'run', fuelPolicy: 'lifetime', maxFuel: 1000, quantumFuel: 100, lazyMemory }, new Uint8Array(0)))
      .rejects.toThrow('WASM_CONTINUATION_LAZY_MEMORY_UNSUPPORTED')
  })

  it('a speculative attempt ends once it has gone past the bound of missed pages', async () => {
    // Writes the first word of 4,160 pages (16.25 MiB), burns fuel (the first quantum stops there),
    // then sums the words and traps unless the sum is right
    const pages = 4160
    const program = await compileWasmContinuation(wasm(`(module (memory (export "memory") ${pages / 16} ${pages / 16})
      (func (export "run") (result i32) (local $p i32) (local $i i32) (local $s i32)
        (loop $w (i32.store (local.get $p) (i32.const 1))
          (local.set $p (i32.add (local.get $p) (i32.const ${PAGE})))
          (br_if $w (i32.lt_u (local.get $p) (i32.const ${pages * PAGE}))))
        (local.set $i (i32.const 100000))
        (loop $b (local.set $i (i32.sub (local.get $i) (i32.const 1))) (br_if $b (local.get $i)))
        (local.set $p (i32.const 0))
        (loop $r (local.set $s (i32.add (local.get $s) (i32.load (local.get $p))))
          (local.set $p (i32.add (local.get $p) (i32.const ${PAGE})))
          (br_if $r (i32.lt_u (local.get $p) (i32.const ${pages * PAGE}))))
        (if (i32.ne (local.get $s) (i32.const ${pages})) (then (unreachable)))
        (local.get $s)))`), { maxMemoryBytes: pages * PAGE, residency: true })
    const options = { entry: 'run', fuelPolicy: 'lifetime' as const, maxFuel: 10_000_000, quantumFuel: 100_000 }
    const first = await runWasmContinuationQuantum(program, options)
    if (first.status !== 'suspended') throw new Error('expected a checkpoint')
    const row = assertCanonicalCbor(first.checkpoint, { ...DEFAULT_DECODE_LIMITS, maxBytes: 1 << 26, maxBlobBytes: 1 << 26 }) as CborValue[]
    const bare = encodeCanonicalCbor([...row.slice(0, 9), new Uint8Array(0), ...row.slice(10)])
    const none: LazyContinuationMemory = { byteLength: first.memory.byteLength, read: () => false }
    const attempt = await runWasmContinuationQuantum(program, { ...options, quantumFuel: 10_000_000, lazyMemory: none }, bare).then(() => null, (e: unknown) => e)
    expect(attempt).toBeInstanceOf(WasmContinuationPagesMissingError)
    // Each miss names its page and the next: the attempt stops at the bound, before the trap past it
    const missed = (attempt as WasmContinuationPagesMissingError).pages
    expect(missed.length).toBeGreaterThanOrEqual(WASM_CONTINUATION_SPECULATION_PAGES)
    expect(missed.length).toBeLessThan(WASM_CONTINUATION_SPECULATION_PAGES + 2)
    expect(missed.at(-1)).toBeLessThan(pages - 1)
  })
})

async function checkpointMemoryRoot(cas: ContentAddressedStore, checkpointRoot: string): Promise<string> {
  const node = await cas.get(checkpointRoot.slice('cas:sha256-'.length), 'public')
  return (JSON.parse(new TextDecoder().decode(node!.bytes)) as { memoryRoot: string }).memoryRoot
}

/** The leaf hash of 4 KiB page `page` of the page file `rootRef` (depth two: 2,048 pages). */
async function pageLeaf(cas: ContentAddressedStore, rootRef: string, page: number): Promise<string> {
  const manifest = JSON.parse(new TextDecoder().decode((await cas.get(rootRef.slice('cas:sha256-'.length), 'public'))!.bytes)) as { treeRoot: string; depth: number }
  expect(manifest.depth).toBe(2)
  const hex = (bytes: Uint8Array) => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
  const slot = async (hash: string, index: number) => hex((await cas.get(hash, 'public'))!.bytes.subarray(index * 32, index * 32 + 32))
  return slot(await slot(manifest.treeRoot, Math.floor(page / 64)), page % 64)
}

/**
 * Working-set advice for resident processes (docs/LAZY_MEMORY.md, D): an origin runs three quanta
 * through a derivation table; a cold replica, which fetches every node it lacks from the origin
 * one request at a time (as a log does), resumes them with and without the advice the claims carry.
 */
describe('working sets of resident processes (docs/LAZY_MEMORY.md, D)', () => {
  const ALICE = '1'.repeat(64)
  const hex = (ref: string) => ref.slice('cas:sha256-'.length)

  async function origin() {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const compiled = await compileWasmContinuation(wasm(WAT), { allowWasi: true, maxMemoryBytes: MAX_MEMORY, stackMemoryBytes: 64 * 1024, residency: true })
    const program = await putWasmContinuationProgram(cas, compiled, 'public')
    const fn = await putWasiProcV3Descriptor(cas, {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: MAX_MEMORY, maxFuel: 10_000_000,
    }, 'public')
    const usage: UsageVector[] = []
    const sandbox = jobsOnlySandbox('no reducer sandbox')
    const t = new DerivationTable({
      cas, sandbox, allowed: new Set([fn]), policy: { mode: 'execute' },
      onUsage: u => { usage.push(u) },
    })
    const step = (quantum: Record<string, JsonValue>) => ({ fn, inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, ...quantum } } as never, context: {} as never })
    const answers: DerivationAnswer[] = []
    let checkpoint: JsonValue | undefined
    for (const stdin of [null, 'xy', 'z']) {
      const request = step({ ...(checkpoint !== undefined ? { checkpointRoot: checkpoint } : {}), ...(stdin !== null ? { deliveries: [{ kind: 'stdin', data: stdin }] } : {}) })
      // The process-wide memo of pure runs would answer with another test's store's nodes
      clearPureWasiProcV3Memo()
      await t.resolve(request)
      const answer = t.known(request)!
      answers.push(answer)
      checkpoint = (answer.output as { checkpointRoot?: JsonValue }).checkpointRoot
    }
    return { cas, fn, step, answers, usage }
  }
  type Origin = Awaited<ReturnType<typeof origin>>

  /** A cold replica: it holds nothing and fetches each node it lacks from the origin, counting requests. */
  function replica(o: Origin, policy: DerivePolicy, claims: (drvHash: string) => readonly DerivationClaim[] = () => [], hooks: Pick<DerivationTableOptions, 'onResumeAdvice' | 'onBlindResume'> = {}) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const counts = { requests: 0, nodes: 0 }
    const copy = async (hashes: readonly string[]) => {
      counts.requests++
      for (const h of hashes) {
        const node = await o.cas.get(h, 'public')
        if (node !== null) { counts.nodes++; await cas.put(node.bytes, node.links, 'public') }
      }
    }
    const usage: UsageVector[] = []
    const sandbox = jobsOnlySandbox('no reducer sandbox')
    const t = new DerivationTable({
      cas, sandbox, allowed: new Set([o.fn]), policy, claims,
      onUsage: u => { usage.push(u) }, fetchClaimNodes: copy, fetchMissing: missing => copy('tree' in missing ? [missing.tree] : missing.nodes), ...hooks,
    })
    const resolve = async (request: ReturnType<Origin['step']>): Promise<DerivationAnswer> => {
      for (let i = 0; i < 256; i++) {
        try {
          // The process-wide memo of pure runs must not answer for the replica
          clearPureWasiProcV3Memo()
          await t.resolve(request)
          return t.known(request)!
        } catch (err) {
          if (err instanceof MissingDependencyError) await copy([err.hash])
          else if (err instanceof FoldInterruptedError && err.reason === 'missing-content') await copy(err.missing)
          else if (err instanceof Error && err.message === 'WASI_PROC_V3_MAX_ATTEMPTS_EXCEEDED') {
            expect.fail('a replica with every requested page available must make progress within the quantum attempt limit')
          } else throw err
        }
      }
      expect.fail('a lazy replica must resume in fewer than 256 dependency faults')
    }
    return { cas, t, counts, usage, resolve, copy }
  }

  const claimOf = (a: DerivationAnswer): DerivationClaim => ({
    runtime: WASI_PROC_V3_PROFILE, signerHex: ALICE, outputRoot: a.outputRoot, readsRoot: a.readsRoot, factId: 'f'.repeat(64), ...(a.hotPagesRef !== undefined ? { hotPages: a.hotPagesRef } : {}),
  })

  it('a quantum\'s claim names the pages it touched; a cold replica that has it fetches them before the run, in one request per tree level, and folds the same output with the same fuel', async () => {
    const o = await origin()
    const second = o.answers[1]!
    expect(second.hotPagesRef ?? 'none').toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    const sets = parseHotPages((await o.cas.get(hex(second.hotPagesRef!), 'public'))!.bytes)!
    expect(sets).toHaveLength(1)
    expect(sets[0]!.pages).toEqual(expect.arrayContaining([5, 77, 300, 400, 500, 700, 800]))
    // Advice: nothing a run computes names it
    expect(JSON.stringify([second.output, second.reads])).not.toContain(hex(second.hotPagesRef!))
    const request = o.step({ checkpointRoot: (o.answers[0]!.output as { checkpointRoot: string }).checkpointRoot, deliveries: [{ kind: 'stdin', data: 'xy' }] })

    const blind = replica(o, { mode: 'execute' })
    const b = await blind.resolve(request)
    const advised = replica(o, { mode: 'execute' }, drv => drv === second.keys.drvHash ? [claimOf(second)] : [])
    const a = await advised.resolve(request)
    for (const r of [b, a]) expect(r.outputRoot).toBe(second.outputRoot)
    expect(blind.usage.at(-1)).toEqual(o.usage[1])
    expect(advised.usage.at(-1)).toEqual(o.usage[1])
    // Neither loads the image; the advised replica asks fewer times, since the run stops for no page
    expect(advised.counts.nodes).toBeLessThan(IMAGE_PAGES / 4)
    expect(blind.counts.nodes).toBeLessThan(IMAGE_PAGES / 4)
    expect(advised.counts.requests).toBeLessThan(blind.counts.requests)
    // Exactly the touched pages, where the blind run reads ahead the rest of each 64 KiB block
    expect(advised.counts.nodes).toBeLessThan(blind.counts.nodes)
  })

  it('a claimed answer\'s advice is handed on for idle prefetch: fetched early, the next quantum asks for fewer pages, with the same output and fuel', async () => {
    const o = await origin()
    const [first, second, third] = o.answers as [DerivationAnswer, DerivationAnswer, DerivationAnswer]
    const steps = [0, 1, 2].map(i => o.answers[i]!.request as ReturnType<Origin['step']>)
    const claims = (drv: string) => drv === first.keys.drvHash ? [claimOf(first)] : drv === second.keys.drvHash ? [claimOf(second)] : []
    const asked: number[] = []
    for (const idle of [false, true]) {
      const advice: string[] = []
      const r = replica(o, { mode: 'trust', trustedSigners: '*', threshold: 1 }, claims, { onResumeAdvice: ref => { advice.push(ref) } })
      await r.resolve(steps[0]!)
      await r.resolve(steps[1]!)
      expect(advice).toEqual([first.hotPagesRef, second.hotPagesRef])
      // While idle: the pages the second answer's claimers touched, under the root the next quantum
      // resumes from. A prefetch stopped part way (a demand read preempted it) is not taken as done.
      if (idle) {
        let calls = 0
        const preempted = async (hashes: readonly string[]) => {
          if (++calls === 2) throw new Error('IDLE_PREFETCH_PREEMPTED')
          await r.copy(hashes)
        }
        await expect(r.t.prefetchAdvised(second.hotPagesRef!, preempted)).rejects.toThrow('IDLE_PREFETCH_PREEMPTED')
        await r.t.prefetchAdvised(second.hotPagesRef!, r.copy)
      }
      const before = r.counts.requests
      const n = await r.resolve(steps[2]!)
      expect(n.outputRoot).toBe(third.outputRoot)
      expect(r.usage.at(-1)).toEqual(o.usage[2])
      asked.push(r.counts.requests - before)
    }
    expect(asked[1]).toBeLessThan(asked[0]!)
  })

  it('a lazy resume with no advice is reported, so the rest of its image can come while idle; one with advice is not', async () => {
    const o = await origin()
    const second = o.answers[1]!
    const request = second.request as ReturnType<Origin['step']>
    const memoryRoot = await checkpointMemoryRoot(o.cas, (o.answers[0]!.output as { checkpointRoot: string }).checkpointRoot)
    const reported: Record<string, string[]> = { blind: [], advised: [] }
    const sizes: number[] = []
    const blind = replica(o, { mode: 'execute' }, () => [], { onBlindResume: (root, bytes) => { reported.blind!.push(root); sizes.push(bytes) } })
    await blind.resolve(request)
    const advised = replica(o, { mode: 'execute' }, drv => drv === second.keys.drvHash ? [claimOf(second)] : [], { onBlindResume: root => { reported.advised!.push(root) } })
    await advised.resolve(request)
    expect(reported.blind!.map(root => `cas:sha256-${root}`)).toContain(memoryRoot)
    // With the image's size: the fill's allowance
    const checkpoint = (await o.cas.get((o.answers[0]!.output as { checkpointRoot: string }).checkpointRoot.slice('cas:sha256-'.length), 'public'))!
    expect(sizes).toEqual([(JSON.parse(new TextDecoder().decode(checkpoint.bytes)) as { memoryBytes: number }).memoryBytes])
    expect(sizes[0]).toBeGreaterThanOrEqual(at(IMAGE_PAGES))
    expect(reported.advised).toEqual([])
  })

  it('warm instance reuse produces bit-identical checkpoints, memory roots, working sets, and fuel to cold-lazy and eager resumes, and discards on clear/failure', async () => {
    clearWarmContinuationInstances()
    const beforeHits = perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0
    const s = await setup('io', true)
    const warm2 = await s.run(s.cas, { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'lazy')
    const ckpt2 = warm2.output.checkpointRoot as string
    const warm3 = await s.run(s.cas, { checkpointRoot: ckpt2, deliveries: [{ kind: 'stdin', data: 'z' }] }, 'lazy')
    const afterHits = perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0
    expect(afterHits - beforeHits).toBe(2)

    // Compare against cold-lazy (clearing warm cache before every phase) and eager resumes.
    clearWarmContinuationInstances()
    const cold2 = await s.run(s.cas, { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'lazy')
    clearWarmContinuationInstances()
    const cold3 = await s.run(s.cas, { checkpointRoot: cold2.output.checkpointRoot, deliveries: [{ kind: 'stdin', data: 'z' }] }, 'lazy')

    const eager2 = await s.run(s.cas, { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'eager')
    const eager3 = await s.run(s.cas, { checkpointRoot: eager2.output.checkpointRoot, deliveries: [{ kind: 'stdin', data: 'z' }] }, 'eager')

    expect(warm2.output).toEqual(cold2.output)
    expect(warm3.output).toEqual(cold3.output)
    expect(warm2.output).toEqual(eager2.output)
    expect(warm3.output).toEqual(eager3.output)
    // Cold-start step 1 emits working-set advice matching cold lazy; step 2 promotes zero-copy to
    // unguarded once all pages are resident (Part D.1) and stops emitting advice while keeping identical results.
    expect(warm2.workingSet).toEqual(cold2.workingSet)
    if (warm3.workingSet !== undefined) expect(warm3.workingSet).toEqual(cold3.workingSet)

    // Move semantics: two consecutive runs from the same checkpoint only hit the cache once (no shared aliasing).
    clearWarmContinuationInstances()
    const sMove = await setup('io', true) // parks sMove.checkpoint
    const hitsBeforeMove = perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0
    const missesBeforeMove = perfCounters()['wasm-continuation.warm-instance-miss'] ?? 0
    const m1 = await sMove.run(sMove.cas, { checkpointRoot: sMove.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'lazy')
    const m2 = await sMove.run(sMove.cas, { checkpointRoot: sMove.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'lazy')
    expect((perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0) - hitsBeforeMove).toBe(1)
    expect((perfCounters()['wasm-continuation.warm-instance-miss'] ?? 0) - missesBeforeMove).toBe(1)
    expect(m1.output).toEqual(m2.output)
    clearWarmContinuationInstances()
  })

  it('a step in a kept instance that reads more pages than the store holds in memory writes the checkpoint of a cold one', async () => {
    clearWarmContinuationInstances()
    // The first step fills every page; the second reads them all and changes one
    const s = await setup('io', true, `(module
      (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32))) (memory (export "memory") ${IMAGE_PAGES / 16})
      (func $sum (result i32) (local $p i32) (local $sum i32)
        (loop $l (local.set $sum (i32.add (local.get $sum) (i32.load (local.get $p)))) (br_if $l (i32.lt_u (local.tee $p (i32.add (local.get $p) (i32.const ${PAGE}))) (i32.const ${at(IMAGE_PAGES)})))) (local.get $sum))
      (func (export "_start") (local $p i32)
        (loop $l (i32.store (local.get $p) (i32.add (local.get $p) (i32.const 1))) (br_if $l (i32.lt_u (local.tee $p (i32.add (local.get $p) (i32.const ${PAGE}))) (i32.const ${at(IMAGE_PAGES)}))))
        (drop (call $wait (i32.const 0)))
        (i32.store (i32.const ${at(900)}) (call $sum))
        (drop (call $wait (i32.const 0)))))`)
    const step = async (memory: 'lazy' | 'eager') => (await s.run(new ContentAddressedStore({ store: s.store, maxCacheBytes: 256 * 1024 }), { checkpointRoot: s.checkpoint }, memory)).output
    const hits = perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0
    s.store.loaded.clear()
    const warm = await step('lazy')
    expect((perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0) - hits).toBe(1)
    // The checkpoint and the nodes above the pages, not the pages
    expect(s.store.loaded.size).toBeLessThan(100)
    expect(warm).toMatchObject({ status: 'suspended' })
    clearWarmContinuationInstances()
    expect(warm).toEqual(await step('eager'))
  })

  it('non-resident continuations reuse warm instances with retained snapshots and match cold runs bit-for-bit', async () => {
    clearWarmContinuationInstances()
    const beforeHits = perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0
    const s = await setup('io', false)
    const warm2 = await s.run(s.cas, { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'eager')
    const ckpt2 = warm2.output.checkpointRoot as string
    const warm3 = await s.run(s.cas, { checkpointRoot: ckpt2, deliveries: [{ kind: 'stdin', data: 'z' }] }, 'eager')
    const afterHits = perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0
    expect(afterHits - beforeHits).toBe(2)

    clearWarmContinuationInstances()
    const cold2 = await s.run(s.cas, { checkpointRoot: s.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'eager')
    clearWarmContinuationInstances()
    const cold3 = await s.run(s.cas, { checkpointRoot: cold2.output.checkpointRoot, deliveries: [{ kind: 'stdin', data: 'z' }] }, 'eager')

    expect(warm2.output).toEqual(cold2.output)
    expect(warm3.output).toEqual(cold3.output)

    // Warm reuse also hits across fresh CAS wrappers backed by the same store (as reducer-worker
    // proxies and candidate branch overlays create per job), while never bypassing missing nodes on
    // a cold CAS that lacks the checkpoint's memoryRoot.
    const proxyHitsBefore = perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0
    const s2 = await setup('io', false)
    const viaWrapper = await s2.run(new ContentAddressedStore({ store: s2.store }), { checkpointRoot: s2.checkpoint, deliveries: [{ kind: 'stdin', data: 'xy' }] }, 'eager')
    expect((perfCounters()['wasm-continuation.warm-instance-hit'] ?? 0) - proxyHitsBefore).toBe(1)
    expect(viaWrapper.output).toEqual(cold2.output)
    clearWarmContinuationInstances()
  })

  it('hydrates host-only pages in the background via fetchNodes and switches to unguarded execution (Part D)', async () => {
    clearWarmContinuationInstances()
    const compiled = await compileWasmContinuation(wasm(WAT), { allowWasi: true, maxMemoryBytes: MAX_MEMORY, stackMemoryBytes: 64 * 1024, polls: 'io', residency: true })
    const descriptorBase = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MAX_MEMORY, maxFuel: 10_000_000 }
    const beforeHydrated = perfCounters()['wasm-continuation.background-hydrated'] ?? 0

    // Host CAS produces checkpoint 1; cold reader gets only program + checkpoint metadata + stack + memory root (no memory pages).
    const privHostCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const privProg = await putWasmContinuationProgram(privHostCas, compiled, 'private')
    const privDesc = { ...descriptorBase, program: privProg }
    const p1 = (await executeWasiProcV3({ cas: privHostCas, descriptor: privDesc, partition: 'private', context: {}, inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000 } } })).output as Record<string, JsonValue>
    expect(p1).toMatchObject({ status: 'suspended' })

    const pColdCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const copyPriv = async (hash: string) => {
      const node = await privHostCas.get(hash, 'any')
      if (node === null || await pColdCas.get(hash, 'private') !== null) return
      for (const link of node.links) await copyPriv(link)
      await pColdCas.put(node.bytes, node.links, 'private')
    }
    await copyPriv(privProg.slice('cas:sha256-'.length))
    const p1Hash = (p1.checkpointRoot as string).slice('cas:sha256-'.length)
    const p1Node = (await privHostCas.get(p1Hash, 'any'))!
    const p1Payload = JSON.parse(new TextDecoder().decode(p1Node.bytes)) as { memoryRoot: string; stackRoot: string }
    const p1MemRoot = p1Payload.memoryRoot.slice('cas:sha256-'.length)
    const p1StackRoot = p1Payload.stackRoot.slice('cas:sha256-'.length)
    await copyPriv(p1StackRoot)
    const p1MemNode = (await privHostCas.get(p1MemRoot, 'any'))!
    await pColdCas.put(p1MemNode.bytes, p1MemNode.links, 'private')
    await pColdCas.put(p1Node.bytes, p1Node.links, 'private')

    let remoteBatches = 0
    let remoteNodes = 0
    const fetchPrivNodes = async (hashes: readonly string[]) => {
      remoteBatches++
      for (const h of hashes) {
        const node = await privHostCas.get(h, 'any')
        if (node !== null) {
          remoteNodes++
          await pColdCas.put(node.bytes, node.links, 'private')
        }
      }
    }

    clearWarmContinuationInstances()
    const p1Ckpt = p1.checkpointRoot as string
    const coldStep2 = (await executeWasiProcV3({
      cas: pColdCas, descriptor: privDesc, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, save: true, checkpointRoot: p1Ckpt, deliveries: [{ kind: 'stdin', data: 'xy' }] } },
      fetchNodes: fetchPrivNodes,
    })).output as Record<string, JsonValue>
    expect(coldStep2).toMatchObject({ status: 'suspended' })
    const nodesAfterStep2 = remoteNodes

    // Wait for background hydration to fetch the remaining host-only pages and finish
    const deadline = Date.now() + 5_000
    while ((perfCounters()['wasm-continuation.background-hydrated'] ?? 0) === beforeHydrated && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 15))
    }
    expect((perfCounters()['wasm-continuation.background-hydrated'] ?? 0) - beforeHydrated).toBe(1)
    expect(remoteNodes).toBeGreaterThan(nodesAfterStep2)
    expect(remoteBatches).toBeGreaterThan(1)

    // Step 3 now runs on the hydrated warm instance and matches the host's output bit-for-bit
    const coldStep3 = (await executeWasiProcV3({
      cas: pColdCas, descriptor: privDesc, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, checkpointRoot: coldStep2.checkpointRoot as string, deliveries: [{ kind: 'stdin', data: 'z' }] } },
      fetchNodes: fetchPrivNodes,
    })).output as Record<string, JsonValue>
    const hostStep2 = (await executeWasiProcV3({
      cas: privHostCas, descriptor: privDesc, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, save: true, checkpointRoot: p1Ckpt, deliveries: [{ kind: 'stdin', data: 'xy' }] } },
    })).output as Record<string, JsonValue>
    const hostStep3 = (await executeWasiProcV3({
      cas: privHostCas, descriptor: privDesc, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, checkpointRoot: hostStep2.checkpointRoot as string, deliveries: [{ kind: 'stdin', data: 'z' }] } },
    })).output as Record<string, JsonValue>
    expect(coldStep3).toEqual(hostStep3)
    expect(coldStep3).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'ok\n' })

    // Offline host resilience: if background fetchNodes fails after parking, hydration stops cleanly without crashing
    clearWarmContinuationInstances()
    const offlineCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const copyOffline = async (hash: string) => {
      const node = await privHostCas.get(hash, 'any')
      if (node === null || await offlineCas.get(hash, 'private') !== null) return
      for (const link of node.links) await copyOffline(link)
      await offlineCas.put(node.bytes, node.links, 'private')
    }
    await copyOffline(privProg.slice('cas:sha256-'.length))
    await copyOffline(p1StackRoot)
    await offlineCas.put(p1MemNode.bytes, p1MemNode.links, 'private')
    await offlineCas.put(p1Node.bytes, p1Node.links, 'private')
    let allowFetch = true
    const flakyFetch = async (hashes: readonly string[]) => {
      if (!allowFetch) throw new Error('HOST_OFFLINE')
      for (const h of hashes) {
        const node = await privHostCas.get(h, 'any')
        if (node !== null) await offlineCas.put(node.bytes, node.links, 'private')
      }
    }
    const hydratedBeforeOffline = perfCounters()['wasm-continuation.background-hydrated'] ?? 0
    const offStep2 = (await executeWasiProcV3({
      cas: offlineCas, descriptor: privDesc, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, save: true, checkpointRoot: p1Ckpt, deliveries: [{ kind: 'stdin', data: 'xy' }] } },
      fetchNodes: flakyFetch,
    })).output as Record<string, JsonValue>
    allowFetch = false
    await new Promise(resolve => setTimeout(resolve, 60))
    expect((perfCounters()['wasm-continuation.background-hydrated'] ?? 0) - hydratedBeforeOffline).toBe(0)
    allowFetch = true
    const offStep3 = (await executeWasiProcV3({
      cas: offlineCas, descriptor: privDesc, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, checkpointRoot: offStep2.checkpointRoot as string, deliveries: [{ kind: 'stdin', data: 'z' }] } },
      fetchNodes: flakyFetch,
    })).output as Record<string, JsonValue>
    expect(offStep3).toEqual(hostStep3)
    clearWarmContinuationInstances()
  })

  it('hydrates untouched pages in the background on noted steps too (including after memory.grow) and matches cold eager runs bit-for-bit', async () => {
    clearWarmContinuationInstances()
    // Four phases: phase 1 fills 2,048 pages; phase 2 (noted, no save: true) modifies pages 400, 500,
    // 700, 800 and calls memory.grow(1) + writes page IMAGE_PAGES; phase 3 (save: true, promoted to
    // unguarded after background hydration) verifies modified, grown and untouched hydrated pages and
    // mutates an untouched hydrated page (900); phase 4 checks all of it and writes "ok\n" from page 600.
    const FOUR_PHASE_WAT = `(module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
      (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
      (memory (export "memory") ${IMAGE_PAGES / 16} ${IMAGE_PAGES / 8})
      (func $eq (param $a i32) (param $b i32) (if (i32.ne (local.get $a) (local.get $b)) (then (unreachable))))
      (func $pause (loop $w (br_if $w (i32.eqz (call $wait (i32.const 0))))))
      (func (export "_start") (local $p i32)
        (local.set $p (i32.const ${PAGE}))
        (loop $fill
          (i32.store (local.get $p) (local.get $p))
          (local.set $p (i32.add (local.get $p) (i32.const ${PAGE})))
          (br_if $fill (i32.lt_u (local.get $p) (i32.const ${at(IMAGE_PAGES)}))))
        (i32.store8 (i32.const ${at(600, 16)}) (i32.const 111))
        (i32.store8 (i32.const ${at(600, 17)}) (i32.const 107))
        (i32.store8 (i32.const ${at(600, 18)}) (i32.const 10))
        (call $pause)
        (call $eq (i32.load (i32.const ${at(5)})) (i32.const ${at(5)}))
        (memory.copy (i32.const ${at(400, 8)}) (i32.const ${at(300)}) (i32.const 4))
        (memory.fill (i32.const ${at(500, 8)}) (i32.const 127) (i32.const 4))
        (i32.store (i32.const ${at(800, 4)}) (i32.const 4660))
        (i32.store (i32.const 32) (i32.const ${at(700, 100)})) (i32.store (i32.const 36) (i32.const 2))
        (call $eq (call $read (i32.const 0) (i32.const 32) (i32.const 1) (i32.const 40)) (i32.const 0))
        (call $eq (memory.grow (i32.const 1)) (i32.const ${IMAGE_PAGES / 16}))
        (i32.store (i32.const ${at(IMAGE_PAGES, 4)}) (i32.const 99))
        (call $pause)
        (call $eq (i32.load (i32.const ${at(400, 8)})) (i32.const ${at(300)}))
        (call $eq (i32.load (i32.const ${at(500, 8)})) (i32.const 2139062143))
        (call $eq (i32.load (i32.const ${at(800, 4)})) (i32.const 4660))
        (call $eq (i32.load8_u (i32.const ${at(700, 101)})) (i32.const 121))
        (call $eq (i32.load (i32.const ${at(IMAGE_PAGES, 4)})) (i32.const 99))
        (call $eq (i32.load (i32.const ${at(900)})) (i32.const ${at(900)}))
        (i32.store (i32.const ${at(900, 8)}) (i32.const 777))
        (i32.store (i32.const 32) (i32.const ${at(900, 16)})) (i32.store (i32.const 36) (i32.const 1))
        (call $eq (call $read (i32.const 0) (i32.const 32) (i32.const 1) (i32.const 40)) (i32.const 0))
        (call $pause)
        (call $eq (i32.load (i32.const ${at(900, 8)})) (i32.const 777))
        (call $eq (i32.load (i32.const ${at(IMAGE_PAGES, 4)})) (i32.const 99))
        (i32.store (i32.const 0) (i32.const ${at(600, 16)})) (i32.store (i32.const 4) (i32.const 3))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`

    const compiled = await compileWasmContinuation(wasm(FOUR_PHASE_WAT), { allowWasi: true, maxMemoryBytes: MAX_MEMORY, stackMemoryBytes: 64 * 1024, polls: 'io', residency: true })
    const hostCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const progRef = await putWasmContinuationProgram(hostCas, compiled, 'private')
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: progRef, maxMemoryBytes: MAX_MEMORY, maxFuel: 10_000_000 }

    const p1 = (await executeWasiProcV3({
      cas: hostCas, descriptor, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000 } },
    })).output as Record<string, JsonValue>
    expect(p1).toMatchObject({ status: 'suspended' })
    const p1Ckpt = p1.checkpointRoot as string

    // Cold reader gets only program + checkpoint 1 metadata + stack + memory root (no memory leaves).
    const coldCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const copySubtree = async (hash: string) => {
      const node = await hostCas.get(hash, 'any')
      if (node === null || await coldCas.get(hash, 'private') !== null) return
      for (const link of node.links) await copySubtree(link)
      await coldCas.put(node.bytes, node.links, 'private')
    }
    await copySubtree(progRef.slice('cas:sha256-'.length))
    const p1Hash = p1Ckpt.slice('cas:sha256-'.length)
    const p1Node = (await hostCas.get(p1Hash, 'any'))!
    const p1Payload = JSON.parse(new TextDecoder().decode(p1Node.bytes)) as { memoryRoot: string; stackRoot: string }
    await copySubtree(p1Payload.stackRoot.slice('cas:sha256-'.length))
    const p1MemNode = (await hostCas.get(p1Payload.memoryRoot.slice('cas:sha256-'.length), 'any'))!
    await coldCas.put(p1MemNode.bytes, p1MemNode.links, 'private')
    await coldCas.put(p1Node.bytes, p1Node.links, 'private')

    let remoteNodes = 0
    const fetchRemote = async (hashes: readonly string[]) => {
      for (const h of hashes) {
        const node = await hostCas.get(h, 'any')
        if (node !== null) {
          remoteNodes++
          await coldCas.put(node.bytes, node.links, 'private')
        }
      }
    }

    clearWarmContinuationInstances()
    const beforeNoted = perfCounters()['wasi-proc-v3.step-noted'] ?? 0
    const beforeHydrated = perfCounters()['wasm-continuation.background-hydrated'] ?? 0

    // Step 2: noted step (no save: true) — modifies pages and grows memory.
    const coldStep2 = (await executeWasiProcV3({
      cas: coldCas, descriptor, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, checkpointRoot: p1Ckpt, deliveries: [{ kind: 'stdin', data: 'xy' }] } },
      fetchNodes: fetchRemote,
    })).output as Record<string, JsonValue>
    expect(coldStep2).toMatchObject({ status: 'suspended' })
    expect((perfCounters()['wasi-proc-v3.step-noted'] ?? 0) - beforeNoted).toBe(1)
    const nodesAfterStep2 = remoteNodes

    // Wait for background hydration of untouched pages below saved.memoryBytes to finish.
    const deadline = Date.now() + 5_000
    while ((perfCounters()['wasm-continuation.background-hydrated'] ?? 0) === beforeHydrated && Date.now() < deadline) {
      await new Promise(resolve => setTimeout(resolve, 15))
    }
    expect((perfCounters()['wasm-continuation.background-hydrated'] ?? 0) - beforeHydrated).toBe(1)
    expect(remoteNodes).toBeGreaterThan(nodesAfterStep2)

    // Step 3: promotes zero-copy to unguarded and saves a full checkpoint (save: true).
    const beforePromote = perfCounters()['wasm-continuation.zero-copy-promote'] ?? 0
    const coldStep3 = (await executeWasiProcV3({
      cas: coldCas, descriptor, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, save: true, checkpointRoot: coldStep2.checkpointRoot as string, deliveries: [{ kind: 'stdin', data: 'a' }] } },
      fetchNodes: fetchRemote,
    })).output as Record<string, JsonValue>
    expect((perfCounters()['wasm-continuation.zero-copy-promote'] ?? 0) - beforePromote).toBe(1)
    expect(coldStep3).toMatchObject({ status: 'suspended' })

    // Step 4: finishes and writes "ok\n" from untouched page 600.
    const coldStep4 = (await executeWasiProcV3({
      cas: coldCas, descriptor, partition: 'private', context: {},
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, checkpointRoot: coldStep3.checkpointRoot as string, deliveries: [{ kind: 'stdin', data: 'b' }] } },
      fetchNodes: fetchRemote,
    })).output as Record<string, JsonValue>
    expect(coldStep4).toMatchObject({ status: 'exited', exitCode: 0, stdout: 'ok\n' })

    // Compare against a cold eager run of steps 2, 3, 4 on hostCas: bit-identical outputs and checkpoints!
    clearWarmContinuationInstances()
    const eagerStep2 = (await executeWasiProcV3({
      cas: hostCas, descriptor, partition: 'private', context: {}, memory: 'eager',
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, checkpointRoot: p1Ckpt, deliveries: [{ kind: 'stdin', data: 'xy' }] } },
    })).output as Record<string, JsonValue>
    clearWarmContinuationInstances()
    const eagerStep3 = (await executeWasiProcV3({
      cas: hostCas, descriptor, partition: 'private', context: {}, memory: 'eager',
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, save: true, checkpointRoot: eagerStep2.checkpointRoot as string, deliveries: [{ kind: 'stdin', data: 'a' }] } },
    })).output as Record<string, JsonValue>
    clearWarmContinuationInstances()
    const eagerStep4 = (await executeWasiProcV3({
      cas: hostCas, descriptor, partition: 'private', context: {}, memory: 'eager',
      inputs: { quantum: { entry: '_start', quantumFuel: 2_000_000, checkpointRoot: eagerStep3.checkpointRoot as string, deliveries: [{ kind: 'stdin', data: 'b' }] } },
    })).output as Record<string, JsonValue>

    expect(coldStep2).toEqual(eagerStep2)
    expect(coldStep3).toEqual(eagerStep3)
    expect(coldStep4).toEqual(eagerStep4)
    clearWarmContinuationInstances()
  })
})
