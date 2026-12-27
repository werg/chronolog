import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { perfCounters, wasmCompileCounters } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, putBlobDag, putPackageDag, putTreeDag, readBlobDag } from '@chronolog/records'
import {
  clearCompiledWasiProcV3Modules, executeWasiProcV3, putWasiProcV3Descriptor, readWasiProcV3Descriptor, wasiProcV3Build, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESS_START_FUEL,
  WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'
import { wasiProcV3BuildKey, type WasiProgramBuilds } from './program-builds.js'
import { HostFaultError } from './sandbox-errors.js'
import { runWasiProcessForProof } from './wasi-process-proof.js'

// The `posix-processes-v1` profile: `fork`, and processes bounded by the run's fuel alone.

function wasm(wat: string): Uint8Array {
  // Imports come first in a module, wherever a test adds one
  const imports = wat.match(/^\s*\(import .*$/gmu) ?? []
  const module = binaryen.parseText(wat.replace(/^\s*\(import .*$/gmu, '').replace('(module', () => ['(module', ...imports].join('\n')))
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

const PRELUDE = `
  (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
  (import "wasi_ext" "pipe" (func $pipe (param i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 2)
  (data (i32.const 64) "child ")
  (data (i32.const 80) "parent ")
  (func $put (param $fd i32) (param $at i32) (param $n i32)
    (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
    (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func $num (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.const 32))
    (call $put (i32.const 1) (i32.const 512) (i32.const 3)))
  ;; The PID (0 in the child) goes to 32
  (func $dofork (result i32)
    (if (call $fork (i32.const 0) (i32.const 32)) (then (return (i32.const -1))))
    (i32.load (i32.const 32)))`

/** The same for a program that never forks. */
const NO_FORK = PRELUDE.replace(/\(import "wasi_ext" "fork".*/u, '(func $fork (param i32 i32) (result i32) (i32.const 52))')

/**
 * Forks below two calls with a local, a global and memory set. The child changes all three, writes
 * to a pipe and exits 7; the parent then prints its own values, the pipe's text and the status.
 */
const FORKS = `(module ${PRELUDE}
  (global $g (mut i32) (i32.const 11))
  (func $inner (param $local i32)
    (local $pid i32)
    (local.set $pid (call $dofork))
    (if (i32.eqz (local.get $pid)) (then
      (call $num (local.get $local)) (call $num (global.get $g)) (call $num (i32.load (i32.const 40)))
      (global.set $g (i32.const 90)) (i32.store (i32.const 40) (i32.const 91))
      (call $put (i32.load (i32.const 20)) (i32.const 64) (i32.const 6))
      (call $exit (i32.const 7))))
    (call $num (local.get $local)) (call $num (global.get $g)) (call $num (i32.load (i32.const 40)))
    (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 32))
    (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
    (call $put (i32.const 1) (i32.const 600) (i32.load (i32.const 8)))
    (call $num (local.get $pid))
    (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
    (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))
  (func (export "_start")
    (drop (call $pipe (i32.const 16) (i32.const 0)))
    (i32.store (i32.const 40) (i32.const 12))
    (global.set $g (i32.const 21))
    (call $inner (i32.const 31))
    (call $put (i32.const 1) (i32.const 80) (i32.const 7))))`

/** Forks and reaps in a loop: `count` times, or for ever. Prints the last number it reached. */
const repeat = (count: number | null): string => `(module ${PRELUDE}
  (func (export "_start") (local $i i32) (local $pid i32)
    (block $done (loop $again
      (local.set $pid (call $dofork))
      (if (i32.eqz (local.get $pid)) (then (call $exit (i32.const 0))))
      (if (i32.lt_s (local.get $pid) (i32.const 0)) (then (br $done)))
      (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      ${count === null ? '(br $again)' : `(br_if $again (i32.lt_u (local.get $i) (i32.const ${count})))`}))
    (call $num (i32.div_u (local.get $i) (i32.const 10)))))`

async function descriptorOf(cas: ContentAddressedStore, program: Uint8Array, over: Partial<WasiProcV3Descriptor> = {}): Promise<WasiProcV3Descriptor> {
  return {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1,
    program: casRef((await putBlobDag(cas, program, 'public')).hash), maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 1_000_000_000, ...over,
  }
}
const run = async (cas: ContentAddressedStore, descriptor: WasiProcV3Descriptor) =>
  (await executeWasiProcV3({ cas, descriptor, inputs: { args: ['t'] }, context: { drive: null }, partition: 'public' }))
    .output as { stdout?: string; exitCode?: number; rejected?: string; usage?: { wasmOps: number } }

/** A side module of `wat`: 16 bytes of memory and one table slot. */
function library(wat: string): Uint8Array {
  const body = wasm(wat.replace('(module', `(module
    (import "env" "memory" (memory 1))
    (import "env" "__indirect_function_table" (table 0 funcref))
    (import "env" "__memory_base" (global $m i32))
    (import "env" "__table_base" (global $t i32))`))
  const content = [8, ...new TextEncoder().encode('dylink.0'), 1, 4, 16, 2, 1, 0]
  return new Uint8Array([...body.subarray(0, 8), 0, content.length, ...content, ...body.subarray(8)])
}
/** A program that opens `/pkg/lib/lib.so`, calls its `work` with 3 and does `then`. Its functions of `PRELUDE` are the library's to call. */
const opens = (then: string): Uint8Array => wasm(`(module ${PRELUDE}
  (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "env" "dlsym" (func $dlsym (param i32 i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (type $work (func (param i32) (result i32)))
  (table (export "__indirect_function_table") 1 funcref)
  (global $free (mut i32) (i32.const 70000))
  (data (i32.const 200) "/pkg/lib/lib.so") (data (i32.const 220) "work") (data (i32.const 230) "later") (data (i32.const 240) "/pkg/child")
  (export "dofork" (func $dofork)) (export "num" (func $num)) (export "exit" (func $exit)) (export "waitpid" (func $waitpid)) (export "spawn" (func $spawn))
  (func (export "aligned_alloc") (param i32 i32) (result i32) (local $at i32)
    (local.set $at (global.get $free)) (global.set $free (i32.add (local.get $at) (i32.add (local.get 1) (i32.const 64)))) (local.get $at))
  (func $calls (param $name i32) (param $with i32) (result i32)
    (call_indirect (type $work) (local.get $with) (call $dlsym (call $dlopen (i32.const 200) (i32.const 2)) (local.get $name))))
  (func (export "_start") (local $pid i32) (local $i i32)
    (local.set $pid (call $calls (i32.const 220) (i32.const 3)))
    ${then}))`)

describe('a program that opens libraries', () => {
  const start = async (program: Uint8Array, lib: string, packages: Record<string, Uint8Array> = {}) => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const refs = Object.fromEntries(await Promise.all(Object.entries(packages).map(async ([name, bytes]) => [name, casRef((await putBlobDag(cas, bytes, 'public')).hash)] as const)))
    const descriptor = await descriptorOf(cas, program, { packages: { ...refs, lib: (await putTreeDag(cas, { 'lib.so': library(lib) }, 'public')).ref } })
    return run(cas, descriptor)
  }
  /** Adds what it is given to a number of its own, and forks below that. `later` gives the number, one higher each time. */
  const FORKING = `(module
    (import "env" "dofork" (func $dofork (result i32)))
    (import "env" "num" (func $num (param i32)))
    (global $own (mut i32) (i32.const 5)) (global $wide (mut f64) (f64.const 0.5))
    (func (export "work") (param $x i32) (result i32) (local $pid i32) (local $kept i32)
      (global.set $own (i32.add (global.get $own) (local.get $x)))
      (global.set $wide (f64.const 1.25))
      (local.set $kept (i32.const 40))
      (i32.store (global.get $m) (i32.const 50))
      (local.set $pid (call $dofork))
      (call $num (i32.add (local.get $kept) (local.get $x)))
      (if (f64.ne (global.get $wide) (f64.const 1.25)) (then (unreachable)))
      (if (i32.eqz (local.get $pid)) (then (global.set $own (i32.const 20)) (i32.store (global.get $m) (i32.const 60))))
      (local.get $pid))
    (func (export "later") (param $x i32) (result i32)
      (global.set $own (i32.add (global.get $own) (i32.const 1)))
      (call $num (i32.load (global.get $m)))
      (i32.add (global.get $own) (local.get $x))))`

  it('forks below a call of a library: the copy has its library, whose state neither sees the other change', async () => {
    const program = opens(`
      (if (local.get $pid) (then (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0))) (call $num (i32.load (i32.const 36)))))
      ;; A function whose address nobody had asked for before the fork
      (call $num (call $calls (i32.const 230) (i32.const 10)))`)
    const first = await start(program, FORKING)
    expect(first).toMatchObject({ exitCode: 0, stdout: '43 60 31 43 00 50 19 ' })
    expect(await start(program, FORKING)).toEqual(first)
  })

  it('tells how many parameters the functions of its libraries take, in either form and after a fork', async () => {
    const lib = `(module
      (func (export "work") (param $x i32) (result i32) (local.get $x))
      (func (export "none")) (func (export "two") (param i32 i64)) (func (export "three") (param i32 f64 i32) (result i32) (i32.const 0)))`
    // Addresses: 0 none, 1 the place the library has in the table, 2 on what was asked for. 9 is written before each question
    const ask = `
      (memory.fill (i32.const 640) (i32.const 9) (i32.const 8))
      (call $num (call $counts (i32.const 0) (i32.const 7) (i32.const 640)))
      (local.set $i (i32.const 0))
      (loop $next (call $num (i32.load8_u offset=640 (local.get $i)))
        (br_if $next (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 8))))
      ;; past the end, and with no room for the answer
      (call $num (call $counts (i32.const 6) (i32.const 7) (i32.const 640)))
      (call $num (call $counts (i32.const 0) (i32.const 7) (i32.const -1)))`
    const program = (fork: boolean) => {
      return wasm(`(module ${fork ? PRELUDE : NO_FORK}
        (import "env" "dl_param_counts" (func $counts (param i32 i32 i32) (result i32)))
        (import "env" "dlopen" (func $dlopen (param i32 i32) (result i32)))
        (import "env" "dlsym" (func $dlsym (param i32 i32) (result i32)))
        (table (export "__indirect_function_table") 1 funcref)
        (data (i32.const 200) "/pkg/lib/lib.so") (data (i32.const 220) "work") (data (i32.const 230) "none") (data (i32.const 240) "two") (data (i32.const 250) "three")
        (func (export "aligned_alloc") (param i32 i32) (result i32) (i32.const 70000))
        (func (export "_start") (local $h i32) (local $i i32) (local $pid i32)
          (local.set $h (call $dlopen (i32.const 200) (i32.const 2)))
          (drop (call $dlsym (local.get $h) (i32.const 220))) (drop (call $dlsym (local.get $h) (i32.const 230)))
          (drop (call $dlsym (local.get $h) (i32.const 240))) (drop (call $dlsym (local.get $h) (i32.const 250)))
          ${fork ? '(local.set $pid (call $dofork)) (if (local.get $pid) (then (drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))))' : ''}
          ${ask}))`)
    }
    const none = 'I5' // 255, as `num` writes it
    const said = `06 ${none} ${none} 01 00 02 03 09 09 00 00 `
    expect(await start(program(false), lib)).toMatchObject({ exitCode: 0, stdout: said })
    expect(await start(program(true), lib)).toMatchObject({ exitCode: 0, stdout: said + said })
  })

  it('goes on with its libraries after its instance was given up', async () => {
    // Forty copies, all at a pipe that is closed once the last is there
    const program = opens(`
      (drop (call $pipe (i32.const 16) (i32.const 0)))
      (loop $more
        (if (i32.eqz (call $dofork)) (then
          (drop (call $close (i32.load (i32.const 20))))
          (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 32))
          (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))
          (call $exit (i32.ne (call $calls (i32.const 230) (local.get $i)) (i32.add (i32.const 9) (local.get $i))))))
        (br_if $more (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 40))))
      (drop (call $close (i32.load (i32.const 20))))
      (loop $reap
        (if (call $waitpid (i32.add (local.get $i) (i32.const 1)) (i32.const 36) (i32.const 0)) (then (call $exit (i32.const 8))))
        (if (i32.load (i32.const 36)) (then (call $exit (i32.const 9))))
        (br_if $reap (local.tee $i (i32.sub (local.get $i) (i32.const 1)))))
      (call $num (call $calls (i32.const 230) (i32.const 0)))`)
    const lib = FORKING.replace('(local.set $pid (call $dofork))', '(local.set $pid (i32.const 1))')
    const before = perfCounters()['wasi-proc-v3.instance-given-up'] ?? 0
    const { exitCode, stdout } = await start(program, lib)
    expect({ exitCode, stdout }).toEqual({ exitCode: 0, stdout: `43 ${'50 '.repeat(41)}09 ` })
    expect(perfCounters()['wasi-proc-v3.instance-given-up'] ?? 0).toBeGreaterThan(before)
  })

  it('in a constructor starts a program and waits for it there, and cannot fork', async () => {
    const lib = `(module
      (import "env" "dofork" (func $dofork (result i32)))
      (import "env" "num" (func $num (param i32)))
      (import "env" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
      (import "env" "spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (func (export "__wasm_call_ctors")
        (call $num (i32.add (i32.const 11) (call $dofork)))
        (call $num (call $spawn (i32.const 240) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
        (call $num (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
        (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))
      (func (export "work") (param i32) (result i32) (call $num (local.get 0)) (i32.const 0)))`
    const child = wasm(`(module ${PRELUDE} (func (export "_start") (call $put (i32.const 1) (i32.const 64) (i32.const 6)) (call $exit (i32.const 7))))`)
    expect(await start(opens('(call $num (i32.const 1))'), lib, { child })).toMatchObject({ exitCode: 0, stdout: '10 00 child 00 07 03 01 ' })
  })
})

describe('fork', () => {
  it('copies the frames, globals, memory and descriptors; the child ends first, and neither sees the other\'s later changes', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = await descriptorOf(cas, wasm(FORKS))
    const first = await run(cas, descriptor)
    expect(first.stdout).toBe('31 21 12 31 21 12 child 02 07 parent ')
    expect(first.exitCode).toBe(0)
    // Another device runs it to the same output and the same fuel
    const other = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(await run(other, await descriptorOf(other, wasm(FORKS)))).toEqual(first)
  })

  it('answers ENOSYS without the profile, and to a program whose table or segments change, which a copy would lack', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const { processes: _, ...plain } = await descriptorOf(cas, wasm(repeat(1)))
    expect((await run(cas, plain)).stdout).toBe('00 ')
    // A fork that returned -1 leaves the loop at once: no process was counted
    for (const [state, change] of [['(table 1 1 funcref)', '(table.set (i32.const 0) (table.get (i32.const 0)))'], ['(data $later "abc")', '(memory.init $later (i32.const 0) (i32.const 0) (i32.const 1))']] as const) {
      const changes = repeat(1).replace('(func (export "_start")', `${state} (func (export "change") ${change}) (func (export "_start")`)
      expect((await run(cas, await descriptorOf(cas, wasm(changes)))).stdout).toBe('00 ')
    }
  })

  it('copies integers and floats of every width, NaN bits too, below a call through the table, and goes on in a loop inside blocks', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const nan = 'nan:0x200001'
    const program = wasm(`(module ${PRELUDE}
      (table 1 1 funcref) (elem (i32.const 0) $fork)
      (type $f (func (param i32 i32) (result i32)))
      (global $i64 (mut i64) (i64.const 5)) (global $f32 (mut f32) (f32.const 1)) (global $f64 (mut f64) (f64.const 2))
      (func $same (param $a i64) (param $b i64) (result i32) (i64.eq (local.get $a) (local.get $b)))
      (func (export "_start") (local $i i32) (local $l i64) (local $s f32) (local $d f64)
        (local.set $l (i64.const 0x123456789abcdef0)) (local.set $s (f32.const ${nan})) (local.set $d (f64.const 0.1))
        (global.set $i64 (i64.const -7)) (global.set $f32 (f32.const ${nan})) (global.set $f64 (f64.const -0.3))
        (loop $again
          (block $skip
            (if (i32.eq (local.get $i) (i32.const 1)) (then
              ;; An operand lies below the call
              (call $num (i32.add (i32.const 40) (call_indirect (type $f) (i32.const 0) (i32.const 32) (i32.const 0))))
              (if (i32.load (i32.const 32)) (then (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))))
              (br $skip)))
            (call $num (local.get $i)))
          (br_if $again (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 3))))
        (call $num (i32.add (i32.add
          (call $same (local.get $l) (i64.const 0x123456789abcdef0))
          (i32.eq (i32.reinterpret_f32 (local.get $s)) (i32.reinterpret_f32 (f32.const ${nan}))))
          (i32.add (i32.add (f64.eq (local.get $d) (f64.const 0.1)) (call $same (global.get $i64) (i64.const -7)))
            (i32.add (i32.eq (i32.reinterpret_f32 (global.get $f32)) (i32.reinterpret_f32 (f32.const ${nan}))) (f64.eq (global.get $f64) (f64.const -0.3))))))))`)
    expect((await run(cas, await descriptorOf(cas, program))).stdout).toBe('00 40 02 06 40 02 06 ')
  })

  it('takes the kept build of a program that forks, and does not read the program for it', async () => {
    const program = wasm(FORKS), kept = new Map<string, string>(), builds: WasiProgramBuilds = {
      find: key => kept.get(key)?.slice('cas:sha256-'.length), built: (key, ref) => { kept.set(key, ref) },
    }
    const store = new MemoryBytesStore(), runWith = async (of: MemoryBytesStore, programBuilds?: WasiProgramBuilds) => {
      clearCompiledWasiProcV3Modules()
      const cas = new ContentAddressedStore({ store: of }), descriptor = await descriptorOf(cas, program)
      return (await executeWasiProcV3({ cas, descriptor, inputs: { args: ['t'] }, context: { drive: null }, partition: 'public', ...(programBuilds === undefined ? {} : { programBuilds }) })).output
    }
    const plain = await runWith(new MemoryBytesStore())
    expect(await runWith(store, builds)).toEqual(plain)
    const key = wasiProcV3BuildKey(computeBlobDagHash(program), { maxMemoryBytes: 4 * 1024 * 1024, lowering: 'stopping' })
    expect(await readBlobDag(new ContentAddressedStore({ store }), kept.get(key)!.slice('cas:sha256-'.length))).toEqual(wasiProcV3Build(program, { maxMemoryBytes: 4 * 1024 * 1024, lowering: 'stopping' }))
    const taken = perfCounters()['wasi-proc-v3.build-taken'] ?? 0
    expect(await runWith(store, builds)).toEqual(plain)
    expect(perfCounters()['wasi-proc-v3.build-taken']! - taken).toBe(1)
  })

  it('bounds processes by fuel: hundreds run, and a program that never stops forking runs out', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const many = await run(cas, await descriptorOf(cas, wasm(repeat(300))))
    expect(many.stdout).toBe('30 ')
    expect(many.usage!.wasmOps).toBeGreaterThan(300 * WASI_PROC_V3_PROCESS_START_FUEL)
    const endless = await descriptorOf(cas, wasm(repeat(null)), { maxFuel: 50 * WASI_PROC_V3_PROCESS_START_FUEL })
    expect((await run(cas, endless)).rejected).toBe('wasi:fuel_exhausted')
  })
})

/** The parent forks a child that reads a pipe to its end, then goes on: `after` is what it does with the write end (fd at 20) and the child. */
const waits = (after: string): string => `(module ${PRELUDE}
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (data (i32.const 96) "data ")
  (func (export "_start") (local $pid i32)
    (drop (call $pipe (i32.const 16) (i32.const 0)))
    (local.set $pid (call $dofork))
    (if (i32.eqz (local.get $pid)) (then
      (drop (call $close (i32.load (i32.const 20))))
      (call $put (i32.const 1) (i32.const 64) (i32.const 6))
      (loop $more
        (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 32))
        (if (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)) (then (call $exit (i32.const 9))))
        (call $put (i32.const 1) (i32.const 600) (i32.load (i32.const 8)))
        (br_if $more (i32.load (i32.const 8))))
      (call $exit (i32.const 7))))
    (call $put (i32.const 1) (i32.const 80) (i32.const 7))
    (call $put (i32.load (i32.const 20)) (i32.const 96) (i32.const 5))
    ${after}))`

describe('a child that reads what its parent has yet to write', () => {
  it('waits there while the parent goes on, and goes on itself with what the parent writes', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const result = await run(cas, await descriptorOf(cas, wasm(waits(`
      (call $num (call $waitpid (local.get $pid) (i32.const 36) (i32.const 1)))
      (call $put (i32.load (i32.const 20)) (i32.const 96) (i32.const 5))
      (drop (call $close (i32.load (i32.const 20))))
      (call $num (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8)))`))))
    // Still running (EAGAIN) for WNOHANG; then both writes read, and its own status
    expect(result.stdout).toBe('child parent 06 data data 00 07 ')
  })

  it('goes on when the parent ends without waiting', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect((await run(cas, await descriptorOf(cas, wasm(waits(''))))).stdout).toBe('child parent data ')
  })

  it('is a deadlock when the parent waits for it and keeps the pipe open', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const result = await run(cas, await descriptorOf(cas, wasm(waits(
      '(call $num (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0))) (call $exit (i32.const 3))'))))
    expect(result.rejected).toBe('wasi:deadlock')
  })
})

describe('the processes profile', () => {
  it('lists the commands in /bin as executable files, and a trap ends the child alone', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const child = await putPackageDag(cas, { name: 'bad', runtime: 'wasi-proc-v3', tool: { bin: { bad: 'bin/bad.wasm' } },
      files: { 'bin/bad.wasm': wasm('(module (memory (export "memory") 1) (func (export "_start") unreachable))') } }, 'public')
    const parent = wasm(`(module ${NO_FORK}
      (import "wasi_ext" "path_stat" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (data (i32.const 128) "/bin/bad") (data (i32.const 144) "/bin/not")
      (func (export "_start")
        (call $num (call $stat (i32.const 3) (i32.const 0) (i32.const 129) (i32.const 7) (i32.const 700)))
        (call $num (i32.shr_u (i32.load (i32.const 764)) (i32.const 6)))
        (call $num (call $stat (i32.const 3) (i32.const 0) (i32.const 145) (i32.const 7) (i32.const 700)))
        (call $num (call $spawn (i32.const 128) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
        (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
        (call $num (i32.load (i32.const 36)))))`)
    const descriptor = await descriptorOf(cas, parent, { packages: { bad: child.ref } })
    // Found, r-x for its owner (5); ENOENT; started; ended by SIGILL (4)
    expect((await run(cas, descriptor)).stdout).toBe('00 05 44 00 04 ')
    const { processes: _, ...plain } = descriptor
    expect((await run(cas, plain)).stdout).toMatch(/^44 /u)
  })

  it('sets modes and modification times, and stages both for the drive', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = wasm(`(module ${NO_FORK}
      (import "wasi_ext" "path_chmod" (func $chmod (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_filestat_set_times" (func $times (param i32 i32 i32 i32 i64 i64 i32) (result i32)))
      (data (i32.const 128) "mnt/a")
      (func (export "_start")
        (call $num (call $chmod (i32.const 3) (i32.const 128) (i32.const 5) (i32.const 493)))
        (call $num (call $open (i32.const 3) (i32.const 0) (i32.const 128) (i32.const 5) (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 32)))
        (call $num (call $chmod (i32.const 3) (i32.const 128) (i32.const 5) (i32.const 493)))
        (call $num (call $times (i32.const 3) (i32.const 0) (i32.const 128) (i32.const 5) (i64.const 0) (i64.const 5000000007) (i32.const 4)))))`)
    const descriptor = await descriptorOf(cas, program)
    const result = await run(cas, descriptor) as { stdout?: string; commands?: unknown }
    expect(result.stdout).toBe('44 00 00 00 ')
    expect(result.commands).toEqual([
      { command: 'writeFile', arguments: { path: '/a', base64: '', mode: 0o755 } },
      { command: 'utimes', arguments: { times: { '/a': '5000000007' } } },
    ])
    // Without the profile a mode cannot be set, and says so
    const { processes: _, ...plain } = descriptor
    expect((await run(cas, plain)).stdout).toBe('52 00 52 00 ')
  })

  it('has no second name for a file, and says so (EPERM)', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = await descriptorOf(cas, wasm(`(module ${NO_FORK}
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_link" (func $link (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (data (i32.const 96) "/tmp/a") (data (i32.const 104) "/tmp/b")
      (func (export "_start")
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 96) (i32.const 6) (i32.const 9) (i64.const 66) (i64.const 66) (i32.const 0) (i32.const 40)))
        (call $num (call $link (i32.const 3) (i32.const 0) (i32.const 96) (i32.const 6) (i32.const 3) (i32.const 104) (i32.const 6)))
        ;; Nothing was made
        (call $num (call $open (i32.const 3) (i32.const 0) (i32.const 104) (i32.const 6) (i32.const 0) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 40)))))`))
    expect((await run(cas, descriptor)).stdout).toBe('63 44 ')
    const { processes: _, ...plain } = descriptor
    expect((await run(cas, plain)).stdout).toBe('63 44 ')
  })

  it('starts more than 128 children, with it or without', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const child = await putPackageDag(cas, { name: 'nop', runtime: 'wasi-proc-v3', tool: { bin: { nop: 'bin/nop.wasm' } },
      files: { 'bin/nop.wasm': wasm('(module (memory (export "memory") 1) (func (export "_start")))') } }, 'public')
    const parent = wasm(`(module
      (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1) (data (i32.const 64) "/pkg/nop")
      (func (export "_start") (local $i i32)
        (loop $again
          (if (call $spawn (i32.const 64) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)) (then (call $exit (local.get $i))))
          (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $again (i32.lt_u (local.get $i) (i32.const 200))))))`)
    const descriptor = await descriptorOf(cas, parent, { packages: { nop: child.ref } })
    expect((await run(cas, descriptor)).exitCode).toBe(0)
    const { processes: _, ...plain } = descriptor
    expect((await run(cas, plain)).exitCode).toBe(0)
  })

  it('keeps output that is not UTF-8 as a blob', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = await descriptorOf(cas, wasm(`(module ${NO_FORK} (data (i32.const 96) "caf\\e9")
      (func (export "_start") (call $put (i32.const 1) (i32.const 96) (i32.const 4)) (call $put (i32.const 2) (i32.const 80) (i32.const 6))))`))
    const latin1 = casRef((await putBlobDag(cas, new Uint8Array([0x63, 0x61, 0x66, 0xe9]), 'public')).hash)
    expect(await run(cas, descriptor)).toMatchObject({ exitCode: 0, stdout: '', stdoutRef: latin1, stderr: 'parent' })
  })

  it('is part of the descriptor and of what a proof says, and refuses another value', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = await descriptorOf(cas, wasm('(module (memory (export "memory") 1) (func (export "_start")))'))
    expect((await readWasiProcV3Descriptor(cas, await putWasiProcV3Descriptor(cas, descriptor))).processes).toBe(WASI_PROC_V3_PROCESSES_V1)
    await expect(putWasiProcV3Descriptor(cas, { ...descriptor, processes: 'unbounded' as never })).rejects.toThrow('WASI_PROC_V3_DESCRIPTOR_INVALID')
    const { processes: _, ...plain } = descriptor
    const [posix, other] = await Promise.all([descriptor, plain].map(d => runWasiProcessForProof({ cas, descriptor: d, inputs: {}, context: null, partition: 'public' })))
    expect(posix!.input.processes).toBe(WASI_PROC_V3_PROCESSES_V1)
    expect(posix!.fields.grants).not.toEqual(other!.fields.grants)
    await expect(runWasiProcessForProof({ cas, descriptor: { ...descriptor, processes: 'unbounded' as never }, inputs: {}, context: null, partition: 'public' })).rejects.toThrow('NOT_PROVABLE:processes')
  })
})

describe('a program that a run started before', () => {
  it('is read and hashed once, and is the new program after a write of one byte', async () => {
    // Exits with 33, a byte of its file
    const file = wasm('(module (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) (memory (export "memory") 1) (func (export "_start") (call $exit (i32.const 33))))')
    const at = file.findIndex((byte, i) => byte === 0x41 && file[i + 1] === 33) + 1
    expect(at).toBeGreaterThan(1)
    const runsTwiceThen = (change: string): string => `(module ${NO_FORK}
      (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_pwrite" (func $pwrite (param i32 i32 i32 i64 i32) (result i32)))
      (data (i32.const 128) "/tmp/x") (data (i32.const 140) "x\\00") (data (i32.const 144) "\\22")
      (data (i32.const 1024) "${[...file].map(byte => '\\' + byte.toString(16).padStart(2, '0')).join('')}")
      (func $runs
        (call $num (call $spawn (i32.const 128) (i32.const 6) (i32.const 140) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 32)))
        (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
        (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8))))
      (func (export "_start")
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 128) (i32.const 6) (i32.const 9) (i64.const 66) (i64.const 66) (i32.const 0) (i32.const 40)))
        (call $put (i32.load (i32.const 40)) (i32.const 1024) (i32.const ${file.byteLength}))
        (call $runs) (call $runs)
        (i32.store (i32.const 0) (i32.const 144)) (i32.store (i32.const 4) (i32.const 1))
        ${change}
        (call $runs)))`
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const change = `(drop (call $pwrite (i32.load (i32.const 40)) (i32.const 0) (i32.const 1) (i64.const ${at}) (i32.const 8)))`
    expect((await run(cas, await descriptorOf(cas, wasm(runsTwiceThen(change))))).stdout).toBe('00 33 00 33 00 34 ')
    expect((await run(cas, await descriptorOf(cas, wasm(runsTwiceThen(''))))).stdout).toBe('00 33 00 33 00 33 ')
  })
})

describe('a program that cannot be loaded', () => {
  // Writes its data (`file`) to /tmp/x, runs it, prints the errno and that it went on
  const runs = (file: Uint8Array, chunk = 1): string => `(module
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 4)
    (data (i32.const 64) "/tmp/x")
    (data (i32.const 80) "x\\00")
    (data (i32.const 1024) "${[...file].map(byte => '\\' + byte.toString(16).padStart(2, '0')).join('')}")
    (func $put (param $fd i32) (param $at i32) (param $n i32)
      (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
      (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8))))
    (data (i32.const 90) "\\ff")
    (func (export "_start") (local $errno i32) (local $i i32)
      ;; A name that is not UTF-8 is an errno
      (if (i32.ne (i32.const 25) (call $open (i32.const 3) (i32.const 0) (i32.const 90) (i32.const 1) (i32.const 9) (i64.const 66) (i64.const 66) (i32.const 0) (i32.const 40))) (then (unreachable)))
      (drop (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 6) (i32.const 9) (i64.const 66) (i64.const 66) (i32.const 0) (i32.const 40)))
      ;; In pieces: the file is part of a module for a while
      (loop $more
        (call $put (i32.load (i32.const 40)) (i32.add (i32.const 1024) (local.get $i)) (i32.const ${chunk}))
        (br_if $more (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const ${chunk}))) (i32.const ${file.byteLength}))))
      (local.set $errno (call $spawn (i32.const 64) (i32.const 6) (i32.const 80) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 36)))
      (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $errno) (i32.const 10))))
      (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $errno) (i32.const 10))))
      (call $put (i32.const 1) (i32.const 512) (i32.const 2))))`

  it('is ENOEXEC to the process that starts it, which goes on; one that loads runs', async () => {
    const outcome = async (file: Uint8Array) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      return run(cas, await descriptorOf(cas, wasm(runs(file))))
    }
    const starts = '(func (export "_start"))) '
    expect((await outcome(wasm(`(module (memory (export "memory") 1) ${starts}`))).stdout).toBe('00')
    expect((await outcome(wasm(`(module (import "wasi_ext" "no_such_call" (func (param i32) (result i32))) (memory (export "memory") 1) ${starts}`))).stdout).toBe('45')
    expect((await outcome(wasm(`(module (import "env" "missing" (func)) (memory (export "memory") 1) ${starts}`))).stdout).toBe('45')
    expect((await outcome(wasm('(module (memory (export "memory") 1))'))).stdout).toBe('45')
    // Names that are not UTF-8: an object file or an archive a linker is still writing may hold any bytes
    const named = (bytes: Uint8Array): Uint8Array => bytes.map((byte, i) => (byte === 0x7e && bytes[i + 1] === 0x7e ? 0xff : byte))
    expect((await outcome(named(wasm(`(module (memory (export "memory") 1) (func (export "~~")) ${starts}`)))).stdout).toBe('45')
    expect((await outcome(named(wasm(`(module (import "env" "~~" (func)) (memory (export "memory") 1) ${starts}`)))).stdout).toBe('45')
  })

  /**
   * Starts /pkg/bad and prints the errno, then the status it waits for. Then a child of its own waits
   * on a pipe until the parent has written "data " and closed it.
   */
  const goesOn = async (bad: Uint8Array, over: { maxFuel?: number; libraries?: Record<string, Uint8Array>; inputs?: Record<string, JsonValue> } = {}): Promise<string | undefined> => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const child = await putPackageDag(cas, { name: 'bad', runtime: 'wasi-proc-v3',
      tool: { bin: { bad: 'bin/bad.wasm' }, ...(over.maxFuel === undefined ? {} : { limits: { maxFuel: over.maxFuel } }) }, files: { 'bin/bad.wasm': bad } }, 'public')
    const parent = waits(`
      (drop (call $close (i32.load (i32.const 20))))
      (call $num (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0)))
      (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8)))`)
      .replace('(data (i32.const 96)', `(import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
        (data (i32.const 128) "/pkg/bad") (data (i32.const 96)`)
      .replace('(local $pid i32)', `(local $pid i32)
        (local.set $pid (call $spawn (i32.const 128) (i32.const 8) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
        (call $num (local.get $pid))
        (if (i32.eqz (local.get $pid)) (then
          (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
          (call $num (i32.load (i32.const 36)))))`)
    const lib = over.libraries === undefined ? {} : { lib: (await putTreeDag(cas, over.libraries, 'public')).ref }
    const descriptor = await descriptorOf(cas, wasm(parent), { packages: { bad: child.ref, ...lib }, queriesLog: true })
    return ((await executeWasiProcV3({ cas, descriptor, inputs: { args: ['t'], ...over.inputs }, context: { drive: null }, partition: 'public' })).output as { stdout?: string }).stdout
  }
  const WENT_ON = 'child parent data 00 07 '

  it('leaves the processes as they were, whatever it fails on', async () => {
    const start = '(func (export "_start"))'
    expect(await goesOn(wasm(`(module (memory (export "memory") 1) ${start})`))).toBe(`00 00 ${WENT_ON}`)
    expect(await goesOn(wasm('(module (memory (export "memory") 1))'))).toBe(`45 ${WENT_ON}`)
    expect(await goesOn(wasm(`(module (memory (export "memory") 1) (data (i32.const 65533) "past") ${start})`))).toBe(`45 ${WENT_ON}`)
    expect(await goesOn(wasm(`(module (memory (export "memory") 1) (data (i32.const 65532) "last") ${start})`))).toBe(`00 00 ${WENT_ON}`)
    // It loads libraries, but has no table to put their functions in
    expect(await goesOn(wasm(`(module (import "env" "dlclose" (func (param i32) (result i32))) (memory (export "memory") 1) ${start})`))).toBe(`45 ${WENT_ON}`)
  })

  it('is not one this device has no memory for: the run ends unrecorded, and goes through once it has', async () => {
    const child = wasm('(module (memory (export "memory") 3) (func (export "_start")) (func (export "short")))')
    const Real = WebAssembly.Instance
    // How an engine says so is its own affair
    for (const failure of [new WebAssembly.RuntimeError('could not allocate memory'), new RangeError('could not allocate memory')]) {
      WebAssembly.Instance = class extends Real {
        constructor(module: WebAssembly.Module, imports?: WebAssembly.Imports) {
          if (WebAssembly.Module.exports(module).some(e => e.name === 'short')) throw failure
          super(module, imports)
        }
      }
      try { await expect(goesOn(child)).rejects.toBeInstanceOf(HostFaultError) } finally { WebAssembly.Instance = Real }
      expect(await goesOn(child)).toBe(`00 00 ${WENT_ON}`)
    }
  })

  it('is not one that ran: what it asks for badly is answered, and it goes on', async () => {
    // Calls `name` with bytes that are not UTF-8 or text that is no JSON, prints "ran " and how it was refused
    const asks = (name: string, args: string, params: number): Uint8Array => wasm(`(module
      (import "chronolog_proc" "${name}" (func $ask (param ${'i32 '.repeat(params)}) (result i32)))
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1) (data (i32.const 64) "ran ") (data (i32.const 80) "\\ff{")
      (func $put (param $at i32) (param $n i32)
        (i32.store (i32.const 0) (local.get $at)) (i32.store (i32.const 4) (local.get $n))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
      (func (export "_start")
        (call $put (i32.const 64) (i32.const 4))
        (i32.store8 (i32.const 300) (i32.sub (i32.const 48) (call $ask ${args.split(' ').map(n => `(i32.const ${n})`).join(' ')})))
        (call $put (i32.const 300) (i32.const 1))))`)
    for (const [name, args, params] of [['log_query', '80 1 0 0 300 200', 6], ['spawn', '81 1 300 200', 4], ['cas_get', '80 1 300 200', 4], ['cas_put', '64 4 81 1 300', 5]] as const) {
      expect([name, await goesOn(asks(name, args, params))]).toEqual([name, `ran 200 00 ${WENT_ON}`])
    }
  })

  it('is not one that loads a broken library: its dlopen fails', async () => {
    const fixture = (name: string): Uint8Array => new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
    const library = fixture('liba.so')
    const name = library.findIndex((_, i) => new TextDecoder().decode(library.subarray(i, i + 13)) === '__memory_base')
    // The fixture opens libunresolved.so for the `u` it reads, prints the error and goes on to `q`
    for (const broken of [library.subarray(0, library.byteLength - 40), library.map((byte, i) => (i === name ? 0xff : byte))]) {
      expect(await goesOn(fixture('main.wasm'), { libraries: { 'libunresolved.so': broken }, inputs: { stdin: 'uq', env: { LD_LIBRARY_PATH: '/pkg/lib' } } }))
        .toBe(`start\ndlopen libunresolved.so: /pkg/lib/libunresolved.so: malformed module\n00 00 ${WENT_ON}`)
    }
  })

  it('is not one that loads a library whose functions do not fit the table: its dlopen fails', async () => {
    const fixture = new Uint8Array(readFileSync(new URL('./fixtures/dynamic-linking/main.wasm', import.meta.url)))
    const side = (at: number): Uint8Array => {
      const body = wasm(`(module (import "env" "memory" (memory 1)) (import "env" "__indirect_function_table" (table 0 funcref)) (import "env" "__memory_base" (global $m i32)) (import "env" "__table_base" (global $t i32))
        (func $f) (elem (offset (i32.add (global.get $t) (i32.const ${at}))) $f) (func (export "nobody")))`)
      // dylink.0: 16 bytes of memory, one table slot
      const content = [8, ...new TextEncoder().encode('dylink.0'), 1, 4, 16, 2, 1, 0]
      return new Uint8Array([...body.subarray(0, 8), 0, content.length, ...content, ...body.subarray(8)])
    }
    const opens = (library: Uint8Array) => goesOn(fixture, { libraries: { 'libunresolved.so': library }, inputs: { stdin: 'uq', env: { LD_LIBRARY_PATH: '/pkg/lib' } } })
    expect(await opens(side(0))).not.toContain('out of bounds')
    expect(await opens(side(100_000))).toBe(`start\ndlopen libunresolved.so: /pkg/lib/libunresolved.so: a segment is out of bounds\n00 00 ${WENT_ON}`)
  })

  it('is not one that uses up the budget it shares: the program whose budget it is stops, or it alone when that has ended', async () => {
    // Its child says so and runs on, at once or when the pipe it reads is closed, which is when the program ends
    const spends = (child: string, parent: string): Uint8Array => wasm(`(module ${PRELUDE}
      (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
      (func (export "_start") (local $pid i32)
        (drop (call $pipe (i32.const 16) (i32.const 0)))
        (local.set $pid (call $dofork))
        (if (i32.eqz (local.get $pid)) (then ${child} (call $put (i32.const 1) (i32.const 64) (i32.const 6)) (loop $on (br $on))))
        ${parent}))`)
    const waited = '(drop (call $waitpid (local.get $pid) (i32.const 36) (i32.const 0))) (call $put (i32.const 1) (i32.const 80) (i32.const 7))'
    const forPipe = `(drop (call $close (i32.load (i32.const 20)))) (i32.store (i32.const 0) (i32.const 600)) (i32.store (i32.const 4) (i32.const 32))
      (drop (call $read (i32.load (i32.const 16)) (i32.const 0) (i32.const 1) (i32.const 8)))`
    // SIGXCPU is 24
    expect(await goesOn(spends('', waited), { maxFuel: 20_000_000 })).toBe(`child 00 24 ${WENT_ON}`)
    expect(await goesOn(spends(forPipe, '(call $put (i32.const 1) (i32.const 80) (i32.const 7))'), { maxFuel: 20_000_000 })).toBe('parent 00 00 child parent child data 00 07 ')
  })

  it('that the run built is compiled in place: the run does not start again', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const large = wasm(`(module (memory (export "memory") 2) (data (i32.const 1024) "${'large '.repeat(12_000)}") (func (export "_start")))`)
    const descriptor = await descriptorOf(cas, wasm(runs(large, large.byteLength)))
    const before = perfCounters()['wasi-proc-v3.compile-restart'] ?? 0
    const first = await run(cas, descriptor)
    expect(first.stdout).toBe('00')
    expect(perfCounters()['wasi-proc-v3.compile-restart'] ?? 0).toBe(before)
    // Nor is it compiled by the next run that builds the same, whose outcome does not show it
    const compiled = wasmCompileCounters.sync
    expect(await run(cas, descriptor)).toEqual(first)
    expect(wasmCompileCounters.sync).toBe(compiled)
  })
  /** A run that starts `count` programs, each its own package, of `size` bytes at least. */
  const many = async (count: number, size: number) => {
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), packages: Record<string, string> = {}
    for (let i = 0; i < count; i++) {
      const text = `${i} `, bytes = wasm(`(module (memory (export "memory") 2) (data (i32.const 1024) "${text.repeat(Math.ceil(size / text.length))}") (func (export "_start")))`)
      packages[`p${String(i).padStart(3, '0')}`] = casRef((await putBlobDag(cas, bytes, 'public')).hash)
    }
    const descriptor = await descriptorOf(cas, wasm(`(module
      (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1)
      (data (i32.const 64) "/pkg/p000")
      (data (i32.const 80) "p\\00")
      (func (export "_start") (local $i i32)
        (loop $more
          (i32.store8 (i32.const 70) (i32.add (i32.const 48) (i32.div_u (local.get $i) (i32.const 100))))
          (i32.store8 (i32.const 71) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $i) (i32.const 10)) (i32.const 10))))
          (i32.store8 (i32.const 72) (i32.add (i32.const 48) (i32.rem_u (local.get $i) (i32.const 10))))
          (if (call $spawn (i32.const 64) (i32.const 9) (i32.const 80) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 36)) (then (call $exit (i32.const 1))))
          (br_if $more (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))))`))
    return { store, cas, descriptor: { ...descriptor, packages: { ...descriptor.packages, ...packages } } }
  }
  const restarts = () => perfCounters()['wasi-proc-v3.compile-restart'] ?? 0

  it('from more packages than the caches hold is compiled where it is started', async () => {
    const { cas, descriptor } = await many(140, 66_000), before = restarts()
    expect(await run(cas, descriptor)).toMatchObject({ exitCode: 0 })
    expect(restarts()).toBe(before)
  })

  it('makes no difference to a run that finds nothing loaded, built or compiled, however many there are', async () => {
    const { store, cas, descriptor } = await many(300, 1)
    const kept = new Map<string, string>()
    const programBuilds: WasiProgramBuilds = { find: key => Promise.resolve(kept.get(key)), built: (key, ref) => { kept.set(key, ref); return Promise.resolve() } }
    const warm = await executeWasiProcV3({ cas, descriptor, programBuilds, inputs: { args: ['t'] }, context: { drive: null }, partition: 'public' })
    expect(warm.output).toMatchObject({ exitCode: 0 })
    expect(kept.size).toBe(301)
    clearCompiledWasiProcV3Modules()
    const before = restarts()
    const cold = await executeWasiProcV3({ cas: new ContentAddressedStore({ store }), descriptor, programBuilds, inputs: { args: ['t'] }, context: { drive: null }, partition: 'public' })
    expect(cold).toEqual(warm)
    // For its own program's build, and its first two children: the second time for all there are
    expect(restarts() - before).toBeLessThanOrEqual(5)
  })
})
