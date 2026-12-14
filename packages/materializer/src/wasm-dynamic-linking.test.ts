import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import { compileWasmContinuationPrototype } from '../../../tools/prototypes/compile-wasm-continuation.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import {
  clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3Output,
} from './wasi-proc-v3.js'
import { DynamicLinkError, isDynamicMain, parseSideModule } from './wasm-dynamic-linking.js'

const fixture = (name: string): Uint8Array => new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
const LIBRARIES = ['liba.so', 'libb.so', 'libthrow.so', 'libunresolved.so']

/** Run the fixture's dynamic main once, with its side modules in /pkg/lib. */
async function runMain(stdin: string, libraries: Record<string, Uint8Array> = Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)]))) {
  clearPureWasiProcV3Memo()
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = casRef(await cas.put(fixture('main.wasm'), [], 'public'))
  const lib = (await putTreeDag(cas, libraries, 'public')).ref
  // A host error is an outcome too: it must differ from the expected output, not end the test.
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: {},
    inputs: { stdin, env: { LD_LIBRARY_PATH: '/pkg/lib' } },
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program,
      packages: { lib }, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 20_000_000,
    },
  }).catch((error: unknown) => ({ output: { rejected: `threw:${error instanceof Error ? error.message : String(error)}` } }))
  return result.output as unknown as WasiProcV3Output & { readonly rejected?: string }
}

function wasmFromText(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

/** A side module from text, with a `dylink.0` section of `memSize` bytes in front. */
function sideFromText(wat: string, memSize = 16): Uint8Array {
  const body = wasmFromText(wat)
  const info = [1, 4, memSize, 2, 0, 0]
  const name = [...utf8('dylink.0')]
  const content = [name.length, ...name, ...info]
  return new Uint8Array([...body.subarray(0, 8), 0, content.length, ...content, ...body.subarray(8)])
}

describe('dynamic linking', () => {
  it('loads side modules into a one-shot run: data, constructors, function pointers, needed libraries and exceptions across modules', async () => {
    expect(isDynamicMain(fixture('main.wasm'))).toBe(true)
    const out = await runMain('abXtsq')
    expect(out.exitCode).toBe(0)
    expect(out.stdout).toBe([
      'start',
      // liba's constructor ran once, after its data was copied.
      'a: liba count=1007 main_counter=101',
      // libb found liba as its needed library; it waited for input with its frame on the stack.
      'b: liba got X a_count=1008',
      'b_entry=52 same=1',
      // An exception thrown in a side module caught by the main, and the reverse.
      'main caught 10',
      'catcher=-8',
      'nope=1: symbol not found: nope',
      'again=1 close=0',
      '',
    ].join('\n'))
  })

  it('reports a missing library and an unresolved symbol through dlerror, and keeps running', async () => {
    const out = await runMain('muaq')
    expect(out.exitCode).toBe(0)
    expect(out.stdout).toBe([
      'start',
      'dlopen missing.so: missing.so: cannot open shared object file',
      'dlopen libunresolved.so: /pkg/lib/libunresolved.so: symbol not found: nobody_defines_this',
      'a: liba count=1007 main_counter=101',
      '',
    ].join('\n'))
    // A library that needs a missing one fails before anything is loaded.
    const { 'liba.so': _, ...withoutA } = Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)]))
    expect((await runMain('bq', withoutA)).stdout).toBe('start\ndlopen libb.so: liba.so: cannot open shared object file (needed by /pkg/lib/libb.so)\n')
  })

  it('splits a side module into its data and the code the host instantiates', () => {
    const side = parseSideModule(fixture('libb.so'))
    expect(side.dylink).toEqual({ memSize: 36, memAlign: 2, tableSize: 1, tableAlign: 0, needed: ['liba.so'] })
    expect(side.data.map(d => [d.offset, d.bytes.length])).toEqual([[0, 36]])
    expect(side.imports.filter(i => i.module !== 'env')).toEqual([
      { module: 'GOT.mem', name: 'b_ptr', kind: 'global' }, { module: 'GOT.mem', name: 'a_count', kind: 'global' },
      { module: 'GOT.func', name: 'a_twice', kind: 'global' }, { module: 'GOT.func', name: 'main_value', kind: 'global' },
    ])
    const imports = WebAssembly.Module.imports(new WebAssembly.Module(side.prepared as Uint8Array<ArrayBuffer>))
    expect(imports.some(i => i.kind === 'memory')).toBe(true)
    // liba's start function (zeroing its bss) and its data segments are gone.
    const a = new WebAssembly.Module(parseSideModule(fixture('liba.so')).prepared as Uint8Array<ArrayBuffer>)
    expect(WebAssembly.Module.exports(a).map(e => e.name)).toContain('__wasm_call_ctors')
  })

  it.each([
    ['forbidden import wasi_snapshot_preview1.fd_close', '(module (import "wasi_snapshot_preview1" "fd_close" (func (param i32) (result i32))))'],
    ['reserved import env.__chronolog_fuel', '(module (import "env" "__chronolog_fuel" (global (mut i64))))'],
    ['side module defines an exception tag', '(module (tag $t (param i32)) (export "t" (tag $t)))'],
    ['side module defines a memory', '(module (memory 1))'],
    ['data segment not at the memory base', '(module (import "env" "memory" (memory 1)) (data (i32.const 8) "x"))'],
    ['passive data segment', '(module (import "env" "memory" (memory 1)) (data "x"))'],
    ['initializer reads a defined global', '(module (import "env" "memory" (memory 1)) (global $a i32 (i32.const 1)) (global i32 (global.get $a)))'],
  ])('refuses a side module: %s', (reason, wat) => {
    expect(() => parseSideModule(sideFromText(wat))).toThrow(new DynamicLinkError(reason))
  })

  it('refuses a module without dylink.0 and data beyond its declared size', () => {
    expect(() => parseSideModule(fixture('main.wasm'))).toThrow(new DynamicLinkError('missing dylink.0 section'))
    const wat = '(module (import "env" "memory" (memory 1)) (import "env" "__memory_base" (global i32)) (data (global.get 0) "0123456789"))'
    expect(parseSideModule(sideFromText(wat, 10)).data[0]!.bytes.length).toBe(10)
    expect(() => parseSideModule(sideFromText(wat, 9))).toThrow(new DynamicLinkError('data segment beyond mem_size'))
  })

  it('loads side modules into a resident process, which stops inside a side module and resumes, in steps of any size', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
    const resident = async (name: string, side: boolean) =>
      putWasmContinuationProgram(cas, await compileWasmContinuationPrototype(fixture(name), { ...limits, allowWasi: true, side }), 'public')
    const libraries: Record<string, string> = {}
    for (const name of ['liba.so', 'libb.so', 'libthrow.so']) libraries[bytesToHex(sha256Sync(fixture(name)))] = await resident(name, true)
    const lib = (await putTreeDag(cas, Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)])), 'public')).ref
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib }, libraries,
      program: await resident('main.wasm', false), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
    } as const
    interface Output { status?: string; waitReason?: string; stdout?: string; checkpointRoot?: string; cumulativeFuelUsed?: string; rejected?: string }
    const run = async (quantum: Record<string, JsonValue>, d: typeof descriptor = descriptor) => (await executeWasiProcV3({
      cas, descriptor: d, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib' }, ...quantum } },
    })).output as Output
    const done = (await runMain('abXtsq')).stdout
    // One byte a step: after `b` the process waits in libb's frame, under main's indirect call.
    let state = await run({})
    for (const data of 'abXtsq') {
      expect(state).toMatchObject({ status: 'suspended', waitReason: 'stdin' })
      state = await run({ checkpointRoot: state.checkpointRoot!, deliveries: [{ kind: 'stdin', data }] })
      if (data === 'b') expect(state.stdout).toBe('start\na: liba count=1007 main_counter=101\n')
    }
    expect(state).toMatchObject({ status: 'exited', exitCode: 0, stdout: done })
    // All input at once, cut into small quanta: the same output at the same cost.
    const whole = await run({ stdin: 'abXtsq' })
    expect(whole).toMatchObject({ status: 'exited', stdout: done })
    let sliced = await run({ stdin: 'abXtsq', quantumFuel: 1_000 })
    let stops = 0
    while (sliced.status === 'suspended') {
      stops++
      sliced = await run({ checkpointRoot: sliced.checkpointRoot!, quantumFuel: 1_000 })
    }
    expect(stops).toBeGreaterThan(30)
    expect(sliced).toMatchObject({ status: 'exited', stdout: done, cumulativeFuelUsed: whole.cumulativeFuelUsed })
    // Nearest refusal: a library without a resident build fails its dlopen, and the process goes on.
    const { [bytesToHex(sha256Sync(fixture('libthrow.so')))]: _, ...withoutThrow } = libraries
    expect(await run({ stdin: 'taq' }, { ...descriptor, libraries: withoutThrow })).toMatchObject({
      status: 'exited',
      stdout: 'start\ndlopen libthrow.so: /pkg/lib/libthrow.so: no resident build of this library\na: liba count=1007 main_counter=101\n',
    })
    // A build listed under another library's hash is refused.
    const liba = libraries[bytesToHex(sha256Sync(fixture('liba.so')))]!
    expect(await run({ stdin: 'tq' }, { ...descriptor, libraries: { ...withoutThrow, [bytesToHex(sha256Sync(fixture('libthrow.so')))]: liba } })).toMatchObject({
      status: 'exited', stdout: 'start\ndlopen libthrow.so: /pkg/lib/libthrow.so: resident build of other bytes\n',
    })
  })

  it('gives a dynamic child the same loader as a top-level process, in a one-shot run and in a resident process', async () => {
    // The parent spawns /pkg/dyn, the dynamic main, waits for it and exits with its status.
    const bytes = wasmFromText(`(module
      (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1 2)
      (data (i32.const 72) "/pkg/dyn") (data (i32.const 88) "dyn\\00")
      (func (export "_start")
        (if (call $spawn (i32.const 72) (i32.const 8) (i32.const 88) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 16))
          (then (unreachable)))
        (if (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)) (then (unreachable)))
        (call $exit (i32.shr_u (i32.load (i32.const 20)) (i32.const 8)))))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const lib = (await putTreeDag(cas, Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)])), 'public')).ref
    const dyn = casRef(await cas.put(fixture('main.wasm'), [], 'public'))
    const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib, dyn },
      maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
    } as const
    const oneShot = async (env: Record<string, string>, stdin = 'abXtsq') => (await executeWasiProcV3({
      cas, partition: 'public', context: {}, inputs: { stdin, env },
      descriptor: { ...descriptor, program: casRef(await cas.put(bytes, [], 'public')) },
    })).output
    const resident = { ...descriptor, program: await putWasmContinuationProgram(cas, await compileWasmContinuationPrototype(bytes, { ...limits, allowWasi: true }), 'public') }
    const step = async (env: Record<string, string>, stdin = 'abXtsq') => (await executeWasiProcV3({
      cas, partition: 'public', context: {}, descriptor: resident,
      inputs: { quantum: { entry: '_start', stdin, env } },
    })).output
    const done = (await runMain('abXtsq')).stdout
    const env = { LD_LIBRARY_PATH: '/pkg/lib' }
    expect(await oneShot(env)).toMatchObject({ exitCode: 0, stdout: done })
    expect(await step(env)).toMatchObject({ status: 'exited', exitCode: 0, stdout: done })
    // Nearest refusal: the child inherits its parent's environment, so without a library path
    // it finds nothing, in both hosts alike.
    const missing = 'dlopen liba.so: liba.so: cannot open shared object file\n'
    expect(await oneShot({}, 'aq')).toMatchObject({ exitCode: 0, stdout: `start\n${missing}` })
    expect(await step({}, 'aq')).toMatchObject({ status: 'exited', exitCode: 0, stdout: `start\n${missing}` })
  })
})
