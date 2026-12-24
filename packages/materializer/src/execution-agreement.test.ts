import { expect, it } from 'vitest'
import { bytesToHex, concatBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson } from '@chronolog/protocol'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { runWasmContinuationQuantum } from './wasm-continuation-prototype.js'
import { instrumentWasmModule, WASM_FUEL_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import { assemble, PROGRAM } from './wasm-deep-calls-test-programs.js'
import { device } from './wasi-proc-v3-test-fixture.js'

/**
 * What two devices, and an image and the devices that take its compiled builds, have to agree on
 * about how a program runs: the bytes the compiler makes of it, its results, its fuel and its
 * checkpoints. A change of any of these goes out with a new 0.x, never as a patch: Chronolog OS takes
 * every patch of the version it was made with. Before that version is released, only the digests
 * change here.
 */
const RECORDED = {
  metered: 'd7543aaacaec37a7', io: 'f4ed13404ead5692', slices: 'f4ed13404ead5692', resident: 'f8164e1ef7605dce',
  library: 'abe262419d8b591e',
  deep: { value: 450241.5000336001, fuel: 37_526n, saved: ['3e60766f7dab64e2', 'a6503a882a9dc187', '540c742ad316654e'] },
  command: '44eb14073bf75f0a',
}

const PAGE = 65_536
const digest = (value: Uint8Array): string => bytesToHex(sha256Sync(value)).slice(0, 16)

it('programs are compiled, run, charged and saved as in every patch of this version', async () => {
  const source = assemble(PROGRAM), found: Record<string, unknown> = {
    metered: digest(instrumentWasmModule(source, { memoryMaxBytes: 10 * PAGE }).bytes),
  }
  for (const [name, options] of Object.entries({
    io: { polls: 'io' }, slices: { polls: 'io+fuel' }, resident: { polls: 'io+fuel', residency: true },
  } as const)) found[name] = digest((await compileWasmContinuation(source, { maxMemoryBytes: 10 * PAGE, ...options })).bytes)

  const library = assemble(`(module (import "env" "memory" (memory 1)) (import "env" "__indirect_function_table" (table 0 funcref))
    (import "env" "__memory_base" (global $base i32)) (import "env" "next" (func $next (param i32) (result i32)))
    (func (export "add") (param i32) (result i32) (local $n i32)
      (loop $l (i32.store (global.get $base) (call $next (local.get $n))) (br_if $l (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (local.get 0))))
      (i32.load (global.get $base))))`)
  const about = concatBytes(new Uint8Array([8]), utf8('dylink.0'), new Uint8Array([1, 4, 4, 2, 0, 0])) // 4 bytes of memory, aligned to 4
  const side = concatBytes(library.subarray(0, 8), new Uint8Array([0, about.length]), about, library.subarray(8))
  found.library = digest((await compileWasmContinuation(side, { side: true, maxMemoryBytes: 10 * PAGE, polls: 'io+fuel', residency: true })).bytes)

  // Calls deeper than the engine's stack holds, stopped on the way
  const program = await compileWasmContinuation(source, { maxMemoryBytes: 10 * PAGE, polls: 'io+fuel' })
  // The fuel is that of the metered module, here at a depth that this one reaches too
  const { ping, [WASM_FUEL_GLOBAL_EXPORT]: fuel } = new WebAssembly.Instance(new WebAssembly.Module(instrumentWasmModule(source, { memoryMaxBytes: 10 * PAGE }).bytes)).exports as { ping: (n: number, a: number, b: number) => number; [WASM_FUEL_GLOBAL_EXPORT]: WebAssembly.Global }
  fuel.value = 1_000_000n
  const value = ping(400, 1.5, 0.5), used = 1_000_000n - (fuel.value as bigint)
  expect(await runWasmContinuationQuantum(program, { entry: 'ping', args: [400, 1.5, 0.5], fuelPolicy: 'lifetime', maxFuel: 1e9, quantumFuel: 1e9 })).toMatchObject({ status: 'returned', value, cumulativeFuelUsed: used })
  const saved: string[] = []
  for (let checkpoint: Uint8Array | undefined; ;) {
    const step = await runWasmContinuationQuantum(program, { entry: 'ping', args: [1_340, 1.5, 0.5], fuelPolicy: 'lifetime', maxFuel: 1e9, quantumFuel: 10_000 }, checkpoint)
    if (step.status === 'returned') { found.deep = { value: step.value, fuel: step.cumulativeFuelUsed, saved }; break }
    checkpoint = step.checkpoint
    saved.push(digest(checkpoint))
  }

  const d = await device()
  const run = await d.table(await d.describeProgram(assemble(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1) (data (i32.const 64) "/mnt/a/mnt/b")
    (func (export "_start")
      (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 100))
      (if (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 6) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 8)) (then (unreachable)))
      (if (call $read (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)) (then (unreachable)))
      (i32.store (i32.const 4) (i32.load (i32.const 12)))
      (if (call $open (i32.const 3) (i32.const 0) (i32.const 70) (i32.const 6) (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 8)) (then (unreachable)))
      (if (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)) (then (unreachable)))
      (if (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)) (then (unreachable)))))`)))(await d.drive({ '/a': utf8('same everywhere\n') }))
  expect(run.outcome).toBe(0)
  found.command = digest(utf8(canonicalJson({ output: run.known.output, reads: run.known.reads })))
  expect(found).toEqual(RECORDED)
})
