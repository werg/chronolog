// The forms a program runs in (docs/OWN_PAUSING.md) differ in speed only: a run that finds out that it needs another one begins
// again in that, and ends with the same outcome and fuel.
import binaryen from 'binaryen'
import { beforeEach, describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, putPackageDag } from '@chronolog/records'
import { PROCESS_MAX_CALL_DEPTH, WASM_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import {
  clearCompiledWasiProcV3Modules, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

/** Runs `parent`, which finds `child` at /pkg/child. `exact`: as for a proof, where every program has the form with exact traps. */
async function run(parent: string, child?: string, exact = false) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const packages = child === undefined ? {} : { child: (await putPackageDag(cas, {
    name: 'child', runtime: 'wasi-proc-v3', tool: { bin: { child: 'bin/child.wasm' } }, files: { 'bin/child.wasm': wasm(child) },
  }, 'public')).ref }
  const descriptor: WasiProcV3Descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, processes: WASI_PROC_V3_PROCESSES_V1, packages,
    program: casRef((await putBlobDag(cas, wasm(parent), 'public')).hash), maxMemoryBytes: 64 * 65_536, maxFuel: 1_000_000_000_000,
  }
  const { output } = await executeWasiProcV3({
    cas, descriptor, inputs: { args: ['a'] }, context: { drive: null }, partition: 'public', ...(exact ? { observer: { wrapImports: imports => imports } } : {}),
  })
  return output as { readonly exitCode?: number; readonly rejected?: string; readonly stdout?: string; readonly usage?: { readonly wasmOps: number } & Record<string, JsonValue> }
}

/** Nests `calls` calls of one unit each below `_start`, and exits with whether all came back. */
const NESTS = (calls: number): string => `(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (func $down (param $n i32) (result i32)
    (if (result i32) (local.get $n) (then (i32.add (i32.const 1) (call $down (i32.sub (local.get $n) (i32.const 1))))) (else (i32.const 0))))
  (func (export "_start") (call $exit (i32.ne (call $down (i32.const ${calls - 1})) (i32.const ${calls - 1})))))`

/** Starts /pkg/child, waits, and exits with the signal that ended it. */
const STARTS = `(module
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1)
  (data (i32.const 96) "/bin/child")
  (func (export "_start")
    (if (call $spawn (i32.const 96) (i32.const 10) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)) (then (call $exit (i32.const 99))))
    (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
    (call $exit (i32.load (i32.const 36)))))`

beforeEach(() => { clearCompiledWasiProcV3Modules(); resetPerfCounters() })

describe('calls that nest deeper than an engine\'s stack', () => {
  it('begins again with its frames in memory, once, and has room for as many as the rules allow', async () => {
    const shallow = await run(NESTS(WASM_MAX_CALL_DEPTH - 1))
    expect([shallow.exitCode, perfCounters()['wasi-proc-v3.form-restart'] ?? 0]).toEqual([0, 0])
    const deep = NESTS(PROCESS_MAX_CALL_DEPTH - 1), first = await run(deep)
    expect([first.exitCode, perfCounters()['wasi-proc-v3.form-restart']]).toEqual([0, 1])
    // It is known now
    expect(await run(deep)).toEqual(first)
    expect(perfCounters()['wasi-proc-v3.form-restart']).toBe(1)
    expect(await run(deep, undefined, true)).toEqual(first)
    expect(await run(NESTS(PROCESS_MAX_CALL_DEPTH))).toEqual({ rejected: 'wasi:stack_exhausted' })
  })

  it('has the same room in a program that another one starts, which hears of SIGSEGV past it', async () => {
    expect((await run(STARTS, NESTS(PROCESS_MAX_CALL_DEPTH - 1))).exitCode).toBe(0)
    expect((await run(STARTS, NESTS(PROCESS_MAX_CALL_DEPTH))).exitCode).toBe(11)
  })
})

describe('a program that crashes beside others', () => {
  // Clears words from 65,000 on until it comes round zero: at the end of its memory it crashes
  const CRASHES = `(module (memory (export "memory") 1)
    (func (export "_start") (local $at i32)
      (local.set $at (i32.const 65000))
      (loop $next
        (i32.store (local.get $at) (i32.const 0))
        (br_if $next (local.tee $at (i32.add (local.get $at) (i32.const 4)))))))`

  it('leaves them the fuel it had, not what its loop would have used', async () => {
    const exact = await run(STARTS, CRASHES, true)
    expect(exact.exitCode).toBe(4)
    expect(exact.usage!.wasmOps).toBeLessThan(2_000_000)
    clearCompiledWasiProcV3Modules()
    expect(await run(STARTS, CRASHES)).toEqual(exact)
    expect(perfCounters()['wasi-proc-v3.form-restart']).toBe(1)
    expect(await run(STARTS, CRASHES)).toEqual(exact)
    expect(perfCounters()['wasi-proc-v3.form-restart']).toBe(1)
  })

  it('ends the run without another try when it is the run\'s own program', async () => {
    expect(await run(CRASHES)).toEqual({ rejected: 'wasi:trapped' })
    expect(perfCounters()['wasi-proc-v3.form-restart'] ?? 0).toBe(0)
  })
})
