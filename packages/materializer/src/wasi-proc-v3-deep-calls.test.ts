import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, putPackageDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor } from './wasi-proc-v3.js'
import { compileDeepCalls } from './wasm-deep-calls.js'

// A command compiled with `compileDeepCalls` keeps the frames of nested calls in a second memory.

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

/** Nests `calls` calls and exits with their number modulo 101. */
const nest = (calls: number, imports = ''): Uint8Array => wasm(`(module
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32))) ${imports}
  (memory (export "memory") 1 2)
  (func $down (param i32) (result i32) (if (result i32) (local.get 0) (then (i32.add (i32.const 1) (call $down (i32.sub (local.get 0) (i32.const 1))))) (else (i32.const 0))))
  (func (export "_start") (call $exit (i32.rem_u (call $down (i32.const ${calls})) (i32.const 101)))))`)

/** Runs /pkg/nest and exits with 100 if a signal ended it, else with its status. */
const parent = wasm(`(module
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1) (data (i32.const 1024) "/pkg/nest")
  (func (export "_start")
    (drop (call $spawn (i32.const 1024) (i32.const 9) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))
    (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
    (if (i32.and (i32.load (i32.const 36)) (i32.const 127)) (then (call $exit (i32.const 100))))
    (call $exit (i32.shr_u (i32.load (i32.const 36)) (i32.const 8)))))`)

const frames = { frameMemoryBytes: 2 << 20 }
const limits = { maxMemoryBytes: 8 << 20, maxFuel: 200_000_000 }

async function descriptor(cas: ContentAddressedStore, program: Uint8Array, child?: Uint8Array): Promise<WasiProcV3Descriptor> {
  const store = async (bytes: Uint8Array): Promise<string> => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const packages = child === undefined ? {} : {
    nest: casRef((await putPackageDag(cas, { name: 'nest', version: '1.0.0', files: { 'bin/nest.wasm': child }, tool: { bin: { nest: 'bin/nest.wasm' } } }, 'public')).hash),
  }
  return { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: await store(program), ...limits, packages }
}
const run = async (program: Uint8Array, child?: Uint8Array, kind: Pick<WasiProcV3Descriptor, 'processes'> = {}): Promise<unknown> => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  return (await executeWasiProcV3({ cas, descriptor: { ...await descriptor(cas, program, child), ...kind }, partition: 'public', context: {}, inputs: { args: ['nest'] } })).output
}

describe('commands compiled for deep calls', () => {
  it('nest their calls as deep as their memory for frames holds, where the plain program ends at the counted depth', async () => {
    expect(await run(nest(20_000))).toMatchObject({ exitCode: 20_000 % 101 })
    expect(await run(nest(70_000))).toEqual({ rejected: 'wasi:stack_exhausted' })
    expect(await run((await compileDeepCalls(nest(70_000), frames)).bytes)).toMatchObject({ exitCode: 70_000 % 101 })
    expect(await run((await compileDeepCalls(nest(2_000_000), frames)).bytes)).toEqual({ rejected: 'wasi:stack_exhausted' })
  })

  it('do so as the child of a command; a process that can be stopped nests them as deep by itself', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const child = (await compileDeepCalls(nest(20_000), frames)).bytes
    expect(await run(parent, child)).toMatchObject({ exitCode: 20_000 % 101 })
    const once = await descriptor(cas, parent, nest(20_000))
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(parent, { allowWasi: true, maxMemoryBytes: limits.maxMemoryBytes, stackMemoryBytes: 64 * 1024 }), 'public')
    const { output } = await executeWasiProcV3({ cas, descriptor: { ...once, program }, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } } })
    expect(output).toMatchObject({ status: 'exited', exitCode: 20_000 % 101 })
  })

  it('cannot fork: `fork` is not there for a program whose frames are in a second memory', async () => {
    // Exits with what `fork` answers, or 77 as the child
    const forks = wasm(`(module
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (import "wasi_ext" "fork" (func $fork (param i32 i32) (result i32)))
      (memory (export "memory") 1 2)
      (func $down (param i32) (result i32) (if (result i32) (local.get 0) (then (i32.add (i32.const 1) (call $down (i32.sub (local.get 0) (i32.const 1))))) (else (i32.const 0))))
      (func (export "_start") (local i32) (i32.store (i32.const 68) (call $down (i32.const 9))) (local.set 0 (call $fork (i32.const 0) (i32.const 64)))
        (if (i32.eqz (i32.or (local.get 0) (i32.load (i32.const 64)))) (then (call $exit (i32.const 77))))
        (call $exit (local.get 0))))`)
    expect(await run(forks, undefined, { processes: WASI_PROC_V3_PROCESSES_V1 })).toMatchObject({ exitCode: 0 })
    expect(await run((await compileDeepCalls(forks, frames)).bytes, undefined, { processes: WASI_PROC_V3_PROCESSES_V1 })).toMatchObject({ exitCode: 52 })
  })
})
