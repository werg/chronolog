// One-shot builds (`WasiProgramBuilds`): a program a one-shot run lowered and metered is kept as a
// build, and a later run whose memory cache is cold (a new worker, a reload) takes it instead of
// doing that work again. What `find` may give is the session's rule (log-side-builds.test.ts): here
// a store answers it. The outcome, reads and fuel are the same cold, warm and restored, with or
// without builds; a build that cannot be read is built again; a program over the compile budget is
// refused alike, and its build is never kept. A build the descriptor's packages pin (`tool.builds`) is
// taken as the caller's builds allow, and only the builds a run takes are read.
import binaryen from 'binaryen'
import { readFileSync } from 'node:fs'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, putBlobDag, putPackageDag, putTreeDag, readBlobDag } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { buildKey, WASI_PROC_V3_BUILD_FORMAT, WASI_PROC_V3_BUILDER, WASM_CONTINUATION_BUILD_FORMAT, wasiProcV3BuildKey, wasiProcV3BuildSource, wasiProgramBuilds, type ProgramBuilds, type WasiProgramBuilds } from './program-builds.js'
import { HOST_READS } from './reducer-host.js'
import { WASM_CONTINUATION_COMPILER } from './wasm-continuation-prototype.js'
import { HostReads, JOB_READ_PROXIES } from './reducer-worker.js'
import { tightenWasmModule } from './wasm-tight.js'
import { lowerWasmExceptions } from './wasm-exception-lowering.js'
import { WASM_COMPILE_BUDGET } from './wasm-compile-budget.js'
import { forkSourceOf } from './wasm-fork-build.js'
import {
  clearCompiledWasiProcV3Modules, clearPureWasiProcV3Memo, executeWasiProcV3, wasiProcV3Build, WASI_PROC_V3_DESCRIPTOR_FORMAT,
  WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'

const MEMORY = 4 * 1024 * 1024
const FUEL = 50_000_000

function wasm(wat: string, features = false): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    if (features) module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

/** Counts to 1,000 and prints `ok`. */
const counter = wasm(`(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 64) "ok\\n")
  (func (export "_start") (local $i i32)
    (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 1000))))
    (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
/** The C++ fixture that throws and catches (lowered as `static`). */
const cxx = new Uint8Array(readFileSync(new URL('./fixtures/cxx-exceptions/main.wasm', import.meta.url)))

/** A store's builds, with what was asked of it. */
function store(): WasiProgramBuilds & { readonly kept: Map<string, string>; readonly asked: string[]; readonly builtKeys: string[] } {
  const kept = new Map<string, string>()
  const asked: string[] = []
  const builtKeys: string[] = []
  return {
    kept, asked, builtKeys,
    find(key) { asked.push(key); return kept.get(key)?.slice('cas:sha256-'.length) },
    built(key, programRef) { builtKeys.push(key); kept.set(key, programRef) },
  }
}

async function runOf(cas: ContentAddressedStore, program: Uint8Array, builds?: WasiProgramBuilds) {
  const descriptor: WasiProcV3Descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, program)).hash),
    maxMemoryBytes: MEMORY, maxFuel: FUEL,
  }
  return executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { args: ['p'], stdin: '123456' }, ...(builds === undefined ? {} : { programBuilds: builds }) })
}

const cold = () => { clearCompiledWasiProcV3Modules(); clearPureWasiProcV3Memo() }
afterEach(cold)

describe('one-shot builds', () => {
  it('keeps a run\'s build, and a later cold run takes it: the same outcome, reads and fuel, cold, warm and restored', async () => {
    for (const program of [counter, cxx]) {
      const bytes = new MemoryBytesStore()
      const builds = store()
      cold()
      const plain = await runOf(new ContentAddressedStore({ store: new MemoryBytesStore() }), program)
      expect(plain.output).toMatchObject({ exitCode: 0 })
      cold()
      const first = await runOf(new ContentAddressedStore({ store: bytes }), program, builds)
      expect(first).toEqual(plain)
      const key = wasiProcV3BuildKey(computeBlobDagHash(program), { maxMemoryBytes: MEMORY, lowering: 'static' })
      expect(builds.builtKeys).toEqual([key])
      // The build is the source lowered and metered, as the run compiles it.
      const made = tightenWasmModule(lowerWasmExceptions(program), { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: MEMORY }).bytes
      const reopened = new ContentAddressedStore({ store: bytes })
      expect(await readBlobDag(reopened, builds.kept.get(key)!.slice('cas:sha256-'.length))).toEqual(made)
      expect(wasiProcV3Build(program, { maxMemoryBytes: MEMORY, lowering: 'static' })).toEqual(made)
      // Warm: the memory cache answers, and the store is not asked.
      const asked = builds.asked.length
      expect(await runOf(reopened, program, builds)).toEqual(plain)
      expect(builds.asked.length).toBe(asked)
      // Restored: a cold cache over the reopened store takes the build.
      cold()
      resetPerfCounters()
      expect(await runOf(new ContentAddressedStore({ store: bytes }), program, builds)).toEqual(plain)
      expect(perfCounters()['wasi-proc-v3.build-taken']).toBe(1)
      expect(builds.builtKeys).toEqual([key])
      expect(perfCounters()['wasi-proc-v3.compile-restart']).toBe(1)
    }
  })

  it('keeps the builds of the side modules a dynamic main loads, and takes them with the main\'s', async () => {
    const fixture = (name: string) => new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
    const content = new MemoryBytesStore()
    const run = async (builds?: WasiProgramBuilds) => {
      cold()
      const cas = new ContentAddressedStore({ store: content })
      const lib = (await putTreeDag(cas, Object.fromEntries(['liba.so', 'libb.so'].map(n => [n, fixture(n)])), 'public')).ref
      return executeWasiProcV3({
        cas, partition: 'public', context: {}, inputs: { stdin: 'abXtsq', env: { LD_LIBRARY_PATH: '/pkg/lib' } },
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, fixture('main.wasm'))).hash),
          packages: { lib }, maxMemoryBytes: MEMORY, maxFuel: FUEL },
        ...(builds === undefined ? {} : { programBuilds: builds }),
      })
    }
    const plain = await run()
    expect(plain.output).toMatchObject({ stdout: expect.stringMatching(/^start\na: liba count=1007/u) })
    const builds = store()
    expect(await run(builds)).toEqual(plain)
    const keyOf = (bytes: Uint8Array, lowering: 'main' | 'side') => wasiProcV3BuildKey(wasiProcV3BuildSource(bytes, lowering), { maxMemoryBytes: MEMORY, lowering })
    const keys = [keyOf(fixture('main.wasm'), 'main'), keyOf(fixture('liba.so'), 'side'), keyOf(fixture('libb.so'), 'side')]
    expect([...builds.builtKeys].sort()).toEqual([...keys].sort())
    // Each is what wasiProcV3Build makes ahead (as an image pins them)
    for (const [name, lowering] of [['main.wasm', 'main'], ['liba.so', 'side'], ['libb.so', 'side']] as const) {
      const ref = builds.kept.get(keyOf(fixture(name), lowering))!
      expect(await readBlobDag(new ContentAddressedStore({ store: content }), ref.slice('cas:sha256-'.length))).toEqual(wasiProcV3Build(fixture(name), { maxMemoryBytes: MEMORY, lowering }))
    }
    // Restored: the main and both libraries are taken, none built again.
    resetPerfCounters()
    expect(await run(builds)).toEqual(plain)
    expect(perfCounters()['wasi-proc-v3.build-taken']).toBe(3)
    expect(builds.builtKeys).toHaveLength(3)
  })

  it('does not read a build again that it holds compiled, however long ago the store let go of it; a store without it gives none', async () => {
    // A custom section makes it 2 MB, in a store that keeps 64 KiB in memory
    const noise = new Uint8Array(2 << 20).map((_, i) => (i * 2654435761) >>> 13), name = [1, 'x'.charCodeAt(0)]
    const size = noise.length + name.length, leb = [size & 127 | 128, size >> 7 & 127 | 128, size >> 14 & 127 | 128, size >> 21]
    const large = new Uint8Array([...counter, 0, ...leb, ...name, ...noise])
    const content = new MemoryBytesStore(), builds = store()
    let read = 0
    const get = content.get.bind(content)
    content.get = async (...args) => { read++; return get(...args) }
    const cas = new ContentAddressedStore({ store: content, maxCacheBytes: 64 << 10, maxRetainedBytes: 64 << 10 })
    const program = casRef((await putBlobDag(cas, large)).hash)
    const run = async (on: ContentAddressedStore) => {
      clearPureWasiProcV3Memo()
      read = 0
      const out = await executeWasiProcV3({ cas: on, partition: 'public', context: {}, inputs: { args: ['p'] }, programBuilds: builds,
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: MEMORY, maxFuel: FUEL } })
      return { out, read }
    }
    const key = wasiProcV3BuildKey(program.slice('cas:sha256-'.length), { maxMemoryBytes: MEMORY, lowering: 'static' })
    builds.kept.set(key, casRef((await putBlobDag(cas, new Uint8Array([...wasiProcV3Build(counter, { maxMemoryBytes: MEMORY, lowering: 'static' }), 0, ...leb, ...name, ...noise]))).hash))
    const first = await run(cas)
    expect(first.out.output).toMatchObject({ exitCode: 0, stdout: 'ok\n' })
    expect(first.read).toBeGreaterThan(30)
    for (let i = 0; i < 2; i++) {
      const again = await run(cas)
      expect(again.out).toEqual(first.out)
      expect(again.read).toBeLessThan(8)
    }
    await expect(run(new ContentAddressedStore({ store: new MemoryBytesStore() }))).rejects.toThrow()
  })

  it('builds again a build the store names but cannot give, to the same outcome', async () => {
    const builds = store()
    const plain = await runOf(new ContentAddressedStore({ store: new MemoryBytesStore() }), counter)
    cold()
    const key = wasiProcV3BuildKey(computeBlobDagHash(counter), { maxMemoryBytes: MEMORY, lowering: 'static' })
    // Another device's build, which this one never received.
    builds.kept.set(key, `cas:sha256-${'ab'.repeat(32)}`)
    resetPerfCounters()
    await expect(runOf(new ContentAddressedStore({ store: new MemoryBytesStore() }), counter, builds)).resolves.toEqual(plain)
    expect(perfCounters()['wasi-proc-v3.build-taken']).toBeUndefined()
    expect(builds.builtKeys).toEqual([key])
    expect(builds.kept.get(key)).not.toBe(`cas:sha256-${'ab'.repeat(32)}`)
    // A build whose root arrived without its chunks: the same.
    cold()
    const elsewhere = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { hash } = await putBlobDag(elsewhere, new Uint8Array(3 * 65_536).fill(7))
    const root = (await elsewhere.get(hash, 'public'))!
    const partial = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(await partial.put(root.bytes, root.links, 'public')).toBe(hash)
    builds.kept.set(key, casRef(hash))
    await expect(runOf(partial, counter, builds)).resolves.toEqual(plain)
    expect(builds.kept.get(key)).not.toBe(casRef(hash))
  })

  it('refuses a program over the compile budget alike, cold or with a stored build, and never keeps its build', async () => {
    // One function (exported as _start) with locals x blocks just over the budget, written by hand.
    const leb = (n: number): number[] => { const out: number[] = []; do { let b = n & 0x7f; n >>>= 7; if (n) b |= 0x80; out.push(b) } while (n); return out }
    const section = (id: number, body: number[]) => [id, ...leb(body.length), ...body]
    const locals = 5000
    const body = [1, ...leb(locals), 0x7f]
    for (let i = 0; i < Math.ceil(WASM_COMPILE_BUDGET / locals) + 1; i++) body.push(0x02, 0x40, 0x0b)
    body.push(0x0b)
    const heavy = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, ...section(1, [1, 0x60, 0, 0]), ...section(3, [1, 0]),
      ...section(5, [1, 0, 1]), ...section(7, [2, 6, ...utf8('_start'), 0, 0, 6, ...utf8('memory'), 2, 0]), ...section(10, [1, ...leb(body.length), ...body])])
    const plain = await runOf(new ContentAddressedStore({ store: new MemoryBytesStore() }), heavy)
    expect((plain.output as { rejected?: string }).rejected).toMatch(/^wasi:module_too_complex:/u)
    cold()
    const builds = store()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(await runOf(cas, heavy, builds)).toEqual(plain)
    expect(builds.builtKeys).toEqual([])
    // A stored build over the budget (made before the budget changed, say) is refused the same.
    cold()
    const key = wasiProcV3BuildKey(computeBlobDagHash(heavy), { maxMemoryBytes: MEMORY, lowering: 'static' })
    const made = tightenWasmModule(heavy, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: MEMORY }).bytes
    builds.kept.set(key, casRef((await putBlobDag(cas, made)).hash))
    expect(await runOf(cas, heavy, builds)).toEqual(plain)
    expect(builds.builtKeys).toEqual([])
  })

  it('takes a build the descriptor\'s packages pin, reads no other, and leaves the choice to the caller\'s builds', async () => {
    const make = (program: Uint8Array) => tightenWasmModule(program, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: MEMORY }).bytes
    const key = wasiProcV3BuildKey(computeBlobDagHash(counter), { maxMemoryBytes: MEMORY, lowering: 'static' })
    /** Prints `no` instead: what a pin that lies about counter's build gives. */
    const other = wasm(`(module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1)
      (data (i32.const 64) "no\\n")
      (func (export "_start")
        (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 3))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
    const run = async (pins: Record<string, Uint8Array>, { builds, inInputs = false, warm = false }: { builds?: WasiProgramBuilds; inInputs?: boolean; warm?: boolean } = {}) => {
      if (!warm) cold()
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const pinned: Record<string, string> = {}
      for (const [k, bytes] of Object.entries(pins)) pinned[k] = casRef((await putBlobDag(cas, bytes)).hash)
      const pkg = casRef((await putPackageDag(cas, {
        runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': counter }, wasm: { entry: 'bin/p.wasm', abi: 'wasi-proc-v3' }, tool: { bin: { p: 'bin/p.wasm' }, builds: pinned },
      })).hash)
      const raw = casRef((await putBlobDag(cas, counter)).hash)
      const read: string[] = []
      for (const method of ['get', 'getSyncView'] as const) {
        const original = cas[method].bind(cas) as (hash: string, ...rest: unknown[]) => unknown
        vi.spyOn(cas, method).mockImplementation(((hash: string, ...rest: unknown[]) => { read.push(hash); return original(hash, ...rest) }) as never)
      }
      resetPerfCounters()
      const result = await executeWasiProcV3({
        cas, partition: 'public', context: {}, inputs: { args: ['p'], stdin: '123456', ...(inInputs ? { packages: { p: pkg } } : {}) },
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: inInputs ? raw : pkg, maxMemoryBytes: MEMORY, maxFuel: FUEL },
        ...(builds === undefined ? {} : { programBuilds: builds }),
      })
      return { output: result.output, taken: perfCounters()['wasi-proc-v3.build-taken'], read: new Set(read), pinned }
    }
    const plain = await run({})
    expect(plain.output).toMatchObject({ exitCode: 0, stdout: 'ok\n' })
    expect(plain.taken).toBeUndefined()
    // Without the caller's builds the pin is taken; a pinned build the run never asks for (a side
    // module's, say) is never read.
    const sideKey = wasiProcV3BuildKey('e'.repeat(64), { maxMemoryBytes: MEMORY, lowering: 'side' })
    const pinnedRun = await run({ [key]: make(counter), [sideKey]: make(other) })
    expect(pinnedRun.output).toEqual(plain.output)
    expect(pinnedRun.taken).toBe(1)
    expect(pinnedRun.read.has(pinnedRun.pinned[key]!.slice('cas:sha256-'.length))).toBe(true)
    expect(pinnedRun.read.has(pinnedRun.pinned[sideKey]!.slice('cas:sha256-'.length))).toBe(false)
    // The pin is what vouches for the build: one that lies is taken as it is…
    expect((await run({ [key]: make(other) })).output).toMatchObject({ stdout: 'no\n' })
    // …and only for a run its pin vouches for: in the same process, a run of the same source
    // without the pin builds its own.
    expect((await run({}, { warm: true })).output).toEqual(plain.output)
    // …unless the caller's builds refuse it (a policy that builds it again): `find` is given the
    // pinned build, the run builds its own, and `built` gets it to compare.
    const refusing = store()
    const lie = await run({ [key]: make(other) }, { builds: refusing })
    expect(lie.output).toEqual(plain.output)
    expect(lie.taken).toBeUndefined()
    expect(refusing.builtKeys).toEqual([key])
    const asked: (string | undefined)[] = []
    const taking: WasiProgramBuilds = { find: (_k, pinned) => { asked.push(pinned); return pinned?.slice('cas:sha256-'.length) }, built: () => {} }
    const taken = await run({ [key]: make(counter) }, { builds: taking })
    expect(taken.taken).toBe(1)
    // Asked as what it is, and as the kinds it might be, which have no pin here
    expect(asked).toEqual([taken.pinned[key], undefined, undefined])
    // A package an input names pins nothing: only the descriptor's pin vouches.
    const fromInputs = await run({ [key]: make(other) }, { inInputs: true })
    expect(fromInputs.output).toEqual(plain.output)
    expect(fromInputs.taken).toBeUndefined()
  })

  it('takes a pinned build without its source, which a device need not hold; a run that must build reads it', async () => {
    const key = wasiProcV3BuildKey(computeBlobDagHash(counter), { maxMemoryBytes: MEMORY, lowering: 'static' })
    const whole = new ContentAddressedStore({ store: new MemoryBytesStore() }), device = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const build = (await putBlobDag(device, wasiProcV3Build(counter, { maxMemoryBytes: MEMORY, lowering: 'static' }))).hash
    const pkg = (await putPackageDag(whole, {
      runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': counter }, wasm: { entry: 'bin/p.wasm', abi: 'wasi-proc-v3' }, tool: { bin: { p: 'bin/p.wasm' }, builds: { [key]: casRef(build) } },
    })).hash
    // The package's own node arrived, its program did not
    const node = (await whole.get(pkg, 'public'))!
    expect(await device.put(node.bytes, node.links, 'public')).toBe(pkg)
    const run = (cas: ContentAddressedStore, builds?: WasiProgramBuilds) => {
      cold()
      return executeWasiProcV3({
        cas, partition: 'public', context: {}, inputs: { args: ['p'] }, ...(builds === undefined ? {} : { programBuilds: builds }),
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(pkg), maxMemoryBytes: MEMORY, maxFuel: FUEL },
      })
    }
    const refusing = store()
    const built = await run(whole, refusing)
    expect(refusing.builtKeys).toEqual([key])
    expect(await run(device)).toEqual(built)
    // A policy that has this device build it again needs the source, and says which content is missing
    await expect(run(device, store())).rejects.toMatchObject({ hash: computeBlobDagHash(counter) })
  })

  it('a build that stops names its program and leaves it out, and a run that takes it reads the program where that is', async () => {
    const lowering = 'stopping', build = wasiProcV3Build(counter, { maxMemoryBytes: MEMORY, lowering }), named = computeBlobDagHash(counter)
    expect(forkSourceOf(build)).toMatchObject({ named, needsProgram: true })
    const holds = (of: Uint8Array, bytes: Uint8Array) => Buffer.from(of).includes(Buffer.from(bytes))
    expect(holds(build, counter.subarray(8))).toBe(false)
    // Lowering makes another module of one that throws, which nobody else has: that one is in the build
    const throwing = wasiProcV3Build(cxx, { maxMemoryBytes: MEMORY, lowering })
    expect(forkSourceOf(throwing)).toMatchObject({ named: computeBlobDagHash(cxx), needsProgram: false })
    expect(holds(throwing, lowerWasmExceptions(cxx))).toBe(true)

    const key = wasiProcV3BuildKey(named, { maxMemoryBytes: MEMORY, lowering })
    const page = async (pinned: Uint8Array) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), whole = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const pkg = (await putPackageDag(whole, {
        runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': counter }, wasm: { entry: 'bin/p.wasm', abi: 'wasi-proc-v3' },
        tool: { bin: { p: 'bin/p.wasm' }, builds: { [key]: casRef((await putBlobDag(cas, pinned)).hash) } },
      })).hash, node = (await whole.get(pkg, 'public'))!
      await cas.put(node.bytes, node.links, 'public')
      const run = async () => {
        cold()
        resetPerfCounters()
        const { output } = await executeWasiProcV3({
          cas, partition: 'public', context: {}, inputs: { args: ['p'] },
          descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(pkg), maxMemoryBytes: MEMORY, maxFuel: FUEL },
        })
        return { output, taken: perfCounters()['wasi-proc-v3.build-taken'] ?? 0 }
      }
      return { cas, run }
    }
    const { cas, run } = await page(build)
    // The program is waited for as any content
    await expect(run()).rejects.toMatchObject({ hash: named })
    await putBlobDag(cas, counter)
    const { output, taken } = await run()
    expect(output).toMatchObject({ stdout: 'ok\n' })
    expect(taken).toBe(1)
    // What is of another program is no build of this one: it is built from its source
    const other = await page(throwing)
    await putBlobDag(other.cas, counter)
    expect(await other.run()).toEqual({ output, taken: 0 })
  })

  it('takes the form that stops wherever a program runs: as the first of a run, and started by another', async () => {
    const key = (tool: Uint8Array, lowering: 'static' | 'stopping') => wasiProcV3BuildKey(computeBlobDagHash(tool), { maxMemoryBytes: MEMORY, lowering })
    const parent = wasm(`(module
      (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (data (i32.const 64) "/pkg/p")
      (func (export "_start")
        (if (call $spawn (i32.const 64) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 128)) (then (unreachable)))
        (if (call $wait (i32.load (i32.const 128)) (i32.const 132) (i32.const 0)) (then (unreachable)))
        (if (i32.load (i32.const 132)) (then (unreachable)))))`)
    const run = async (how: 'first' | 'child', lowering?: 'static' | 'stopping', tool = counter) => {
      cold()
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const builds = lowering === undefined ? {} : { [key(tool, lowering)]: casRef((await putBlobDag(cas, wasiProcV3Build(tool, { maxMemoryBytes: MEMORY, lowering }))).hash) }
      const pkg = casRef((await putPackageDag(cas, {
        runtime: 'wasi-proc-v3', files: { 'bin/p.wasm': tool }, wasm: { entry: 'bin/p.wasm', abi: 'wasi-proc-v3' }, tool: { bin: { p: 'bin/p.wasm' }, builds },
      })).hash)
      const program = how === 'first' ? pkg : casRef((await putBlobDag(cas, parent)).hash)
      resetPerfCounters()
      const { output } = await executeWasiProcV3({
        cas, partition: 'public', context: {}, inputs: { args: ['p'] },
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, packages: { p: pkg }, maxMemoryBytes: MEMORY, maxFuel: FUEL },
      })
      return { output, taken: perfCounters()['wasi-proc-v3.build-taken'] ?? 0 }
    }
    for (const how of ['first', 'child'] as const) {
      const without = await run(how)
      expect(without.output).toMatchObject({ stdout: 'ok\n' })
      expect(await run(how, 'stopping')).toEqual({ output: without.output, taken: 1 })
      // The other form has no place to stop at, which a program that another starts needs
      expect(await run(how, 'static')).toEqual({ output: without.output, taken: how === 'child' ? 0 : 1 })
    }
    // A program that cannot stop has a build under the same key, which is the plain one
    const whole = wasm(`(module (memory (export "memory") 1) (table 1 1 funcref)
      (func (export "_start") (table.set (i32.const 0) (table.get (i32.const 0)))))`, true)
    expect(wasiProcV3Build(whole, { maxMemoryBytes: MEMORY, lowering: 'stopping' })).toEqual(wasiProcV3Build(whole, { maxMemoryBytes: MEMORY, lowering: 'static' }))
    for (const how of ['first', 'child'] as const) {
      const without = await run(how, undefined, whole)
      expect(without.output).not.toHaveProperty('rejected')
      expect(await run(how, 'stopping', whole)).toEqual({ output: without.output, taken: 1 })
    }
  })

  it('names the pausing compiler in the key of every build in its form, so that nobody takes another version\'s', () => {
    const library = wasm(`(module (import "env" "memory" (memory 1)) (import "env" "__indirect_function_table" (table 0 funcref))
      (func (export "f") (param i32) (result i32) (local.get 0)))`)
    const about = [8, ...utf8('dylink.0'), 1, 4, 16, 2, 0, 0] // 16 bytes of memory, aligned to 4
    const side = new Uint8Array([...library.subarray(0, 8), 0, about.length, ...about, ...library.subarray(8)])
    for (const lowering of ['static', 'main', 'side', 'stopping'] as const) {
      const source = lowering === 'side' ? side : counter, named = wasiProcV3BuildSource(source, lowering)
      const build = new WebAssembly.Module(wasiProcV3Build(source, { maxMemoryBytes: MEMORY, lowering }) as BufferSource)
      const pauses = WebAssembly.Module.exports(build).some(e => e.name.startsWith('__chronolog_pause'))
      expect([lowering, pauses]).toEqual([lowering, lowering !== 'static'])
      expect(wasiProcV3BuildKey(named, { maxMemoryBytes: MEMORY, lowering }), lowering).toBe(buildKey({
        format: WASI_PROC_V3_BUILD_FORMAT, source: named, limits: { maxMemoryBytes: MEMORY },
        profile: { builder: WASI_PROC_V3_BUILDER, lowering, ...(pauses ? { compiler: WASM_CONTINUATION_COMPILER } : {}) },
      }))
    }
  })

  it('pins a build\'s bytes: a change to lowering or metering that changes them needs a new WASI_PROC_V3_BUILDER, or compiler', () => {
    const made = tightenWasmModule(counter, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes: MEMORY }).bytes
    expect(bytesToHex(sha256Sync(made)), 'bump WASI_PROC_V3_BUILDER, then this digest').toBe(PINNED_BUILD)
    const stopping = wasiProcV3Build(counter, { maxMemoryBytes: MEMORY, lowering: 'stopping' })
    expect(bytesToHex(sha256Sync(stopping)), 'bump WASI_PROC_V3_BUILDER, or the compiler that its key names too, then this digest').toBe(PINNED_STOPPING_BUILD)
  })

  it('asks the session from a reducer worker: find, then built, under the session\'s rules', async () => {
    const kept = new Map<string, string>()
    const pins: (string | undefined)[] = [], formats: string[] = []
    const session: ProgramBuilds = {
      find: (key, pinned) => { pins.push(pinned); return kept.get(key)?.slice('cas:sha256-'.length) },
      built: (key, programRef, format) => { formats.push(format); kept.set(key, programRef) },
      claims: () => [],
    }
    const job = { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), programBuilds: wasiProgramBuilds(session) }
    expect(HOST_READS.programBuild.offered({ job })).toBe(true)
    expect(HOST_READS.programBuild.offered({ job: { cas: job.cas } })).toBe(false)
    const reads = new HostReads(async read => ({ value: await HOST_READS.programBuild.serve({ job }, read.payload as never) }))
    const worker = JOB_READ_PROXIES.programBuild(reads).programBuilds!
    const key = 'c'.repeat(64)
    expect(await worker.find(key)).toBeUndefined()
    await worker.built(key, `cas:sha256-${'d'.repeat(64)}`, WASI_PROC_V3_BUILD_FORMAT)
    // A side module a process compiled is kept from a worker too, as what it is
    await worker.built('f'.repeat(64), `cas:sha256-${'d'.repeat(64)}`, WASM_CONTINUATION_BUILD_FORMAT)
    expect(formats).toEqual([WASI_PROC_V3_BUILD_FORMAT, WASM_CONTINUATION_BUILD_FORMAT])
    expect(kept.get(key)).toBe(`cas:sha256-${'d'.repeat(64)}`)
    expect(await worker.find(key)).toBe('d'.repeat(64))
    // The build the run's packages pin reaches the session's `find`.
    await worker.find(key, `cas:sha256-${'e'.repeat(64)}`)
    expect(pins).toEqual([undefined, undefined, `cas:sha256-${'e'.repeat(64)}`])
  })
})

const PINNED_STOPPING_BUILD = '59c79410cca21d1f3efc659a263bc261c2b08427b4e2cddef629a59f36f89e7f'
const PINNED_BUILD = 'd10a02a6d4761d0338526319cfa6b2d566909d841b18ce5998d44a98a1cbfb4c'
