import { readFileSync } from 'node:fs'
import binaryen from 'binaryen'
import { describe, expect, it, vi } from 'vitest'
import * as compiler from './wasm-continuation-compiler.js'
import { JetRegistry } from '@chronolog/kernel'
import { decodeCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putTreeDag } from '@chronolog/records'
import { HostFaultError, MissingDependencyError } from './sandbox-errors.js'
import { WasmModuleRejectedError } from './wasm-instrumentation.js'
import { compileWasmContinuation, compileWasmContinuationSide, compileWasmContinuationSync } from './wasm-continuation-compiler.js'
import { isContinuationAdmitted, WASM_CONTINUATION_COMPILER } from './wasm-continuation-prototype.js'
import { clearSideBuilds, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { sideBuildKey, type ProgramBuilds } from './program-builds.js'
import { linksIn } from './wasi-proc-v3-test-fixture.js'
import {
  clearPureWasiProcV3Memo, executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3JetInput, type WasiProcV3Output,
} from './wasi-proc-v3.js'
import {
  DynamicLinker, DynamicLinkError, emptyDynamicLinkState, isDynamicMain, MAX_LOADED_MODULES, parseSideModule,
} from './wasm-dynamic-linking.js'

const fixture = (name: string): Uint8Array => new Uint8Array(readFileSync(new URL(`./fixtures/dynamic-linking/${name}`, import.meta.url)))
const LIBRARIES = ['liba.so', 'libb.so', 'libthrow.so', 'libunresolved.so', 'libloader.so']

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

/** Copy a node and everything it links from one store to another. */
async function copyTree(from: ContentAddressedStore, to: ContentAddressedStore, hash: string): Promise<void> {
  const node = await from.get(hash, 'public')
  if (node === null) throw new Error(`missing ${hash}`)
  await to.put(node.bytes, node.links, 'public')
  for (const link of node.links) await copyTree(from, to, link)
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

  it('gives a side module the host dl calls, sharing the main\'s handles and dlerror slot, in a one-shot run and a resident process forked while it waits', async () => {
    // libloader opens liba itself, waits for input inside its own frame, then leaves an error
    // that the main reads; the main's dlopen of liba returns the library's handle.
    const loaded = (c: string) => `start\nloader: got ${c} twice=10\nloader_entry=11 same=1 main dlerror: symbol not found: nope\n`
    expect(await runMain('lXq')).toMatchObject({ exitCode: 0, stdout: loaded('X') })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
    const lib = (await putTreeDag(cas, Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)])), 'public')).ref
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib }, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
      program: await putWasmContinuationProgram(cas, await compileWasmContinuation(fixture('main.wasm'), { ...limits, allowWasi: true }), 'public'),
    }
    const run = async (quantum: Record<string, JsonValue>) => (await executeWasiProcV3({
      cas, descriptor, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib' }, ...quantum } },
    })).output as { status?: string; stdout?: string; checkpointRoot?: string }
    const waiting = await run({ stdin: 'l' })
    expect(waiting).toMatchObject({ status: 'suspended', stdout: 'start\n' })
    // Two forks of the process stopped inside libloader, with liba loaded from there.
    for (const c of 'XY') {
      expect(await run({ checkpointRoot: waiting.checkpointRoot!, deliveries: [{ kind: 'stdin', data: `${c}q` }] }))
        .toMatchObject({ status: 'exited', stdout: loaded(c) })
    }
    // Nearest refusal: a side module whose dl call has another signature is refused.
    const bad = sideFromText('(module (import "env" "dlopen" (func $open (param i32) (result i32))) (func (export "f") (drop (call $open (i32.const 0)))))', 0)
    expect((await runMain('uq', { ...Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)])), 'libunresolved.so': bad })).stdout)
      .toBe('start\ndlopen libunresolved.so: /pkg/lib/libunresolved.so: refused (WASM_MODULE_REJECTED:import_signature:env.dlopen)\n')
    // A main may import any of the four calls: CPython's never imports dlclose.
    expect(isDynamicMain(wasmFromText('(module (import "env" "dlerror" (func (result i32))))'))).toBe(true)
    expect(isDynamicMain(wasmFromText('(module (import "env" "dlclosed" (func (result i32))))'))).toBe(false)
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

  it('runs the internal GOT relocation of a side module\'s start function, and refuses any other start function', () => {
    // As wasm-ld links a module whose files reach each other's globals through the GOT: __wasm_start
    // calls __wasm_apply_global_relocs (internal GOT entries from the bases), then
    // __wasm_init_memory (zeroes the bss).
    const lib = (start: string) => sideFromText(`(module
      (import "env" "memory" (memory 1))
      (import "env" "__indirect_function_table" (table 1 funcref))
      (import "env" "__memory_base" (global $mb i32))
      (import "env" "__table_base" (global $tb i32))
      (global $data (mut i32) (i32.const 0))
      (global $fn (mut i32) (i32.const 0))
      (func $relocs (global.set $data (i32.add (global.get $mb) (i32.const 8)))
        (global.set $fn (i32.add (global.get $tb) (i32.const 1))))
      (func $init (memory.fill (i32.add (global.get $mb) (i32.const 12)) (i32.const 0) (i32.const 4)))
      (func $other (i32.store (global.get $mb) (i32.const 7)))
      ${start}
      (func (export "__wasm_call_ctors"))
      (func (export "read") (result i32) (i32.add (global.get $data) (global.get $fn))))`, 16)
    const memory = new WebAssembly.Memory({ initial: 1 })
    const table = new WebAssembly.Table({ initial: 3, element: 'anyfunc' })
    const main = { exports: { memory, __indirect_function_table: table, aligned_alloc: () => 1024 } }
    new TextEncoder().encodeInto('/lib/x.so\0', new Uint8Array(memory.buffer, 64))
    const open = (bytes: Uint8Array) => {
      const linker = new DynamicLinker({
        readFile: path => path === '/lib/x.so' ? bytes : null, cwd: () => '/', libraryPath: () => [],
        charge: () => undefined, callGuest: call => call(),
        compile: side => new WebAssembly.Module(side.prepared as Uint8Array<ArrayBuffer>),
        compiled: (): never => expect.unreachable('nothing is restored'),
      }, main)
      const handle = linker.imports().dlopen!(64, 2)
      const exports = handle === 0 ? null : linker.instances[0]!.exports as Record<string, () => number>
      return [handle, linker.state.error, exports?.read!() ?? null, linker.state.modules[0]?.tableBase ?? null]
    }
    for (const start of ['(func $start (call $relocs) (call $init)) (start $start)', '(start $relocs)']) {
      const side = parseSideModule(lib(start))
      expect(WebAssembly.Module.exports(new WebAssembly.Module(side.prepared as Uint8Array<ArrayBuffer>)).map(e => e.name))
        .toContain('__wasm_apply_global_relocs')
      // The data address 1024 + 8 and the function slot at the module's table base + 1, set before
      // anything of the module runs.
      const [handle, error, read, tableBase] = open(lib(start))
      expect([handle, error]).toEqual([2, null])
      expect(read).toBe(1024 + 8 + (tableBase as number) + 1)
    }
    // A start function that only zeroes the bss runs nothing: the host zeroes it.
    expect(WebAssembly.Module.exports(new WebAssembly.Module(parseSideModule(lib('(start $init)')).prepared as Uint8Array<ArrayBuffer>))
      .map(e => e.name)).not.toContain('__wasm_apply_global_relocs')
    for (const start of ['(start $other)', '(func $start (call $init) (call $relocs)) (start $start)']) {
      expect(() => parseSideModule(lib(start))).toThrow(new DynamicLinkError('unsupported start function'))
    }
  })

  it('names the import a provider gives with another type, and loads the library whose types agree', () => {
    // numpy declares a LAPACK subroutine as returning int; the library defines it as returning nothing.
    const provider = new WebAssembly.Instance(new WebAssembly.Module(binaryen.parseText(`(module
      (func (export "copy_") (param i32))
      (func (export "getrf_") (param i32) (result i32) (local.get 0)))`).emitBinary() as Uint8Array<ArrayBuffer>))
    const lib = (copyResult: string) => sideFromText(`(module
      (import "env" "memory" (memory 1))
      (import "env" "__indirect_function_table" (table 1 funcref))
      (import "env" "__memory_base" (global i32))
      (import "env" "__table_base" (global i32))
      (import "env" "getrf_" (func $getrf (param i32) (result i32)))
      (import "env" "copy_" (func $copy (param i32) ${copyResult}))
      (func (export "__wasm_call_ctors"))
      (func (export "run") (result i32) (call $getrf (i32.const 5))))`)
    const memory = new WebAssembly.Memory({ initial: 1 })
    const main = { exports: { memory, __indirect_function_table: new WebAssembly.Table({ initial: 1, element: 'anyfunc' }),
      aligned_alloc: () => 1024, ...provider.exports } }
    new TextEncoder().encodeInto('/lib/x.so\0', new Uint8Array(memory.buffer, 64))
    const open = (bytes: Uint8Array) => {
      const linker = new DynamicLinker({
        readFile: path => path === '/lib/x.so' ? bytes : null, cwd: () => '/', libraryPath: () => [],
        charge: () => undefined, callGuest: call => call(),
        compile: side => new WebAssembly.Module(side.prepared as Uint8Array<ArrayBuffer>),
        compiled: (): never => expect.unreachable('nothing is restored'),
      }, main)
      const handle = linker.imports().dlopen!(64, 2)
      return [handle, linker.state.error, handle === 0 ? null : (linker.instances[0]!.exports as Record<string, () => number>).run!()]
    }
    expect(open(lib('(result i32)'))).toEqual([0, '/lib/x.so: symbol of another type: copy_', null])
    expect(open(lib(''))).toEqual([2, null, 5])
  })

  it('refuses a library beyond the most one process loads', () => {
    const memory = new WebAssembly.Memory({ initial: 1 })
    const main = { exports: { memory, __indirect_function_table: new WebAssembly.Table({ initial: 1, element: 'anyfunc' }) } }
    new TextEncoder().encodeInto('/lib/liba.so\0', new Uint8Array(memory.buffer, 64))
    const host = {
      readFile: (path: string) => path === '/lib/liba.so' ? fixture('liba.so') : null, cwd: () => '/', libraryPath: () => [],
      charge: () => undefined, callGuest: <T>(call: () => T) => call(),
      // Resolving liba's imports fails before anything is built: building one fails the test
      compile: (): never => expect.unreachable('built a library whose imports do not resolve'),
      compiled: (): never => expect.unreachable('built a library whose imports do not resolve'),
    }
    const loaded = (n: number) => ({
      ...emptyDynamicLinkState(),
      modules: Array.from({ length: n }, (_, i) => ({
        path: `/lib/x${i}.so`, hash: '0'.repeat(64), global: false, refs: 1, memoryBase: 0, tableBase: 0, needed: [], bindings: [],
      })),
    })
    const open = (n: number) => {
      const linker = new DynamicLinker(host, main, loaded(n))
      return [linker.imports().dlopen!(64, 2), linker.state.error]
    }
    expect(open(MAX_LOADED_MODULES)).toEqual([0, '/lib/liba.so: too many loaded libraries'])
    // One fewer gets past the limit, to resolving liba's imports against this bare main.
    expect(open(MAX_LOADED_MODULES - 1)).toEqual([0, '/lib/liba.so: symbol not found: malloc'])
  })

  it('fails a dlopen when the library is refused, and never when the device fails while building it', () => {
    const memory = new WebAssembly.Memory({ initial: 1 })
    const main = { exports: { memory, __indirect_function_table: new WebAssembly.Table({ initial: 1, element: 'anyfunc' }) } }
    new TextEncoder().encodeInto('/lib/x.so\0', new Uint8Array(memory.buffer, 64))
    const bare = sideFromText('(module (func (export "f")))', 0)
    const open = (thrown: Error) => {
      const linker = new DynamicLinker({
        readFile: path => path === '/lib/x.so' ? bare : null, cwd: () => '/', libraryPath: () => [],
        charge: () => undefined, callGuest: call => call(),
        compile: () => { throw thrown }, compiled: () => { throw thrown },
      }, main)
      return [linker.imports().dlopen!(64, 2), linker.state.error]
    }
    const refusal = new WasmModuleRejectedError('simd')
    expect(open(refusal)).toEqual([0, `/lib/x.so: refused (${refusal.message})`])
    // A store not loaded yet, a host fault, the engine's stack, a missing compiler or an engine that
    // does not compile what was admitted: the step stops with the fault, which no replica records, and runs again.
    for (const fault of [
      new MissingDependencyError('ab'.repeat(32), 'cas'), new HostFaultError('disk'),
      new RangeError('Maximum call stack size exceeded'), new Error('WASM_CONTINUATION_COMPILER_NOT_LOADED'),
      new WebAssembly.CompileError('words of some engine'),
    ]) expect(() => open(fault)).toThrow(fault)
  })

  it('fails a dlopen of a library that is no module, or that does not fit its place, and goes on', async () => {
    const library = fixture('liba.so')
    const name = library.findIndex((_, i) => new TextDecoder().decode(library.subarray(i, i + 13)) === '__memory_base')
    // The fixture opens libunresolved.so for the `u` it reads, prints the error and goes on to `q`
    const opens = async (bytes: Uint8Array) => (await runMain('uq', { 'libunresolved.so': bytes })).stdout
    for (const broken of [library.subarray(0, library.byteLength - 40), library.map((byte, i) => (i === name ? 0xff : byte))]) {
      expect(await opens(broken)).toBe('start\ndlopen libunresolved.so: /pkg/lib/libunresolved.so: malformed module\n')
    }
    const slot = (at: number) => sideFromText(`(module (import "env" "memory" (memory 1)) (import "env" "__indirect_function_table" (table 0 funcref))
      (import "env" "__memory_base" (global $m i32)) (import "env" "__table_base" (global $t i32))
      (func $f) (elem (offset (i32.add (global.get $t) (i32.const ${at}))) $f) (func (export "nobody")))`)
    expect(await opens(slot(100_000))).toBe('start\ndlopen libunresolved.so: /pkg/lib/libunresolved.so: a segment is out of bounds\n')
  })

  it('records nothing when the engine has no memory for a library, and loads it once it has', async () => {
    const libraries = Object.fromEntries(LIBRARIES.map(name => [name, fixture(name)])), whole = await runMain('aq', libraries)
    expect(whole.stdout).toContain('start')
    const Real = WebAssembly.Instance
    // How an engine says so is its own affair
    for (const failure of [new WebAssembly.RuntimeError('could not allocate memory'), new RangeError('could not allocate memory')]) {
      WebAssembly.Instance = class extends Real {
        constructor(module: WebAssembly.Module, imports?: WebAssembly.Imports) {
          if (WebAssembly.Module.exports(module).every(e => e.name !== '_start')) throw failure
          super(module, imports)
        }
      }
      try { expect((await runMain('aq', libraries)).rejected).toBe('threw:HOST_FAULT: wasi: the engine could not instantiate a library') } finally { WebAssembly.Instance = Real }
    }
    expect(await runMain('aq', libraries)).toEqual(whole)
  })

  it('refuses a program that opens libraries and has no memory or table for them, in both kinds of run', async () => {
    const run = async (exported: string): Promise<unknown> => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const bytes = wasmFromText(`(module (import "env" "dlclose" (func $c (param i32) (result i32))) ${exported} (func (export "_start")))`)
      const program = casRef(await cas.put(bytes, [], 'public'))
      return [(await executeWasiProcV3({
        cas, partition: 'public', context: {}, inputs: {},
        descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 20_000_000 },
      })).output, isContinuationAdmitted((await compileWasmContinuation(bytes, { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 })).bytes)]
    }
    const memory = '(memory (export "memory") 1)', table = '(table (export "__indirect_function_table") 1 funcref)'
    expect(await run(`${memory} ${table}`)).toMatchObject([{ exitCode: 0 }, true])
    for (const lacking of [memory, `(memory 1) ${table}`, `(memory (export "memory") 1) (table (export "table") 1 funcref)`]) {
      expect(await run(lacking)).toEqual([{ rejected: 'wasi:module_rejected' }, false])
    }
  })

  it('refuses a module without dylink.0 and data beyond its declared size', () => {
    expect(() => parseSideModule(fixture('main.wasm'))).toThrow(new DynamicLinkError('missing dylink.0 section'))
    const wat = '(module (import "env" "memory" (memory 1)) (import "env" "__memory_base" (global i32)) (data (global.get 0) "0123456789"))'
    expect(parseSideModule(sideFromText(wat, 10)).data[0]!.bytes.length).toBe(10)
    expect(() => parseSideModule(sideFromText(wat, 9))).toThrow(new DynamicLinkError('data segment beyond mem_size'))
  })

  it('loads side modules into a resident process, which stops inside a side module and resumes, in steps of any size', async () => {
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
    const main = await compileWasmContinuation(fixture('main.wasm'), { ...limits, allowWasi: true })
    expect(main.profile).toEqual({ compiler: WASM_CONTINUATION_COMPILER, polls: 'fuel', optimize: 'fast' })
    const lib = (await putTreeDag(cas, Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)])), 'public')).ref
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib },
      program: await putWasmContinuationProgram(cas, main, 'public'), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
    } as const
    interface Output {
      status?: string; waitReason?: string; stdout?: string; checkpointRoot?: string; cumulativeFuelUsed?: string; rejected?: string
    }
    const run = async (quantum: Record<string, JsonValue>, d: typeof descriptor = descriptor, on = cas) => (await executeWasiProcV3({
      cas: on, descriptor: d, partition: 'public', context: {},
      inputs: { quantum: { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib' }, ...quantum } },
    })).output as Output
    const done = (await runMain('abXtsq')).stdout
    // One byte a step: after `b` the process waits in libb's frame, under main's indirect call.
    let state = await run({})
    let insideB = ''
    for (const data of 'abXtsq') {
      expect(state).toMatchObject({ status: 'suspended', waitReason: 'stdin' })
      state = await run({ checkpointRoot: state.checkpointRoot!, deliveries: [{ kind: 'stdin', data }] })
      if (data === 'b') {
        expect(state.stdout).toBe('start\na: liba count=1007 main_counter=101\n')
        insideB = state.checkpointRoot!
      }
    }
    expect(state).toMatchObject({ status: 'exited', exitCode: 0, stdout: done })
    // The process built its libraries from their bytes and the main's profile, and its checkpoint
    // links those builds.
    const node = async (ref: string) => (await cas.get(parseCasRef(ref), 'public'))!.bytes
    const stored = JSON.parse(new TextDecoder().decode(await node(insideB))) as { linkRoot: string } & Record<string, JsonValue>
    const [linkRow, libraries] = decodeCanonicalCbor(await node(stored.linkRoot), DEFAULT_DECODE_LIMITS) as [Uint8Array, string[]]
    expect(libraries).toEqual(await Promise.all(['liba.so', 'libb.so'].map(async n =>
      putWasmContinuationProgram(cas, compileWasmContinuationSide(main, fixture(n)), 'public'))))
    // A replica whose store has not loaded the checkpoint, its builds or the libraries yet
    // resumes inside libb with the same output and cost.
    await cas.looseSettled
    const rest = { checkpointRoot: insideB, deliveries: [{ kind: 'stdin', data: 'Xtsq' }] }
    expect(await run(rest, descriptor, new ContentAddressedStore({ store, maxCacheBytes: 64 * 1024 }))).toEqual(await run(rest))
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

    // Nearest refusals. A checkpoint resumes only with builds of the modules it loaded, made with
    // the main's profile: one missing, one of other code under libb's hash, or one built otherwise.
    const resume = async (refs: string[], links = linksIn(refs.join())) => {
      const linkRoot = casRef(await cas.put(encodeCanonicalCbor([linkRow, refs]), links, 'public')), text = canonicalJson({ ...stored, linkRoot })
      const forged = casRef(await cas.put(utf8(text), linksIn(text), 'public'))
      return run({ checkpointRoot: forged, deliveries: [{ kind: 'stdin', data: 'X' }] })
    }
    expect(await resume(libraries)).toMatchObject({
      status: 'suspended', stdout: expect.stringMatching(/\nb: liba got X a_count=1008\nb_entry=52 same=1\n$/u) as unknown,
    })
    expect(await resume([libraries[0]!])).toEqual({ rejected: 'wasi:wasm_continuation_checkpoint_library' })
    expect(await resume(Array.from({ length: MAX_LOADED_MODULES + 1 }, () => libraries[0]!))).toEqual({ rejected: 'wasi:invalid_checkpoint' })
    expect(await resume(libraries, [])).toEqual({ rejected: 'wasi:invalid_checkpoint' })
    const liba = compileWasmContinuationSide(main, fixture('liba.so'))
    const libb = compileWasmContinuationSide(main, fixture('libb.so'))
    const otherCode = await putWasmContinuationProgram(cas, { ...liba, sourceHash: libb.sourceHash }, 'public')
    expect(await resume([libraries[0]!, otherCode])).toEqual({ rejected: 'wasi:wasm_continuation_checkpoint_link' })
    const otherProfile = await putWasmContinuationProgram(cas, compileWasmContinuationSync(fixture('libb.so'), { ...limits, side: true, optimize: 'none' }), 'public')
    expect(await resume([libraries[0]!, otherProfile])).toEqual({ rejected: 'wasi:wasm_continuation_checkpoint_library' })
    // A main without a profile cannot build libraries: its dlopen fails, and the process goes on.
    const { profile: _, ...unprofiled } = main
    expect(await run({ stdin: 'aq' }, { ...descriptor, program: await putWasmContinuationProgram(cas, unprofiled, 'public') })).toMatchObject({
      status: 'exited', stdout: 'start\ndlopen liba.so: /pkg/lib/liba.so: program has no compiler profile\n',
    })
  })

  it('keeps a side module build beyond the run, and takes a kept build instead of compiling only when it is that build', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const limits = { maxMemoryBytes: 4 * 1024 * 1024, stackMemoryBytes: 64 * 1024 }
    const main = await compileWasmContinuation(fixture('main.wasm'), { ...limits, allowWasi: true })
    const lib = (await putTreeDag(cas, Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)])), 'public')).ref
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib },
      program: await putWasmContinuationProgram(cas, main, 'public'), maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 20_000_000,
    } as const
    /** A device's kept builds: what it finds, and what its runs compiled */
    const device = (known: ReadonlyMap<string, string> = new Map()) => {
      const compiled = new Map<string, string>()
      const builds: ProgramBuilds = { find: key => known.get(key)?.slice('cas:sha256-'.length), built: (key, ref) => { compiled.set(key, ref) }, claims: () => [] }
      return { builds, compiled }
    }
    const run = async (builds: ProgramBuilds, on = cas) => {
      clearPureWasiProcV3Memo()
      return (await executeWasiProcV3({
        cas: on, descriptor, partition: 'public', context: {}, builds,
        inputs: { quantum: { entry: '_start', tty: { raw: true }, env: { LD_LIBRARY_PATH: '/pkg/lib' }, stdin: 'abXtsq' } },
      })).output as { readonly status?: string; readonly stdout?: string }
    }
    const done = (await runMain('abXtsq')).stdout
    const build = (name: string) => compileWasmContinuationSide(main, fixture(name))
    const keyOf = (name: string) => sideBuildKey(main, build(name).sourceHash)
    const refOf = async (name: string) => putWasmContinuationProgram(cas, build(name), 'public')

    // The first device compiles liba and libb and keeps them, by key, as stored programs
    clearSideBuilds()
    const first = device()
    const coldCompiler = vi.spyOn(compiler, 'wasmContinuationCompilerLoaded').mockReturnValueOnce(false)
    const load = vi.spyOn(compiler, 'loadWasmContinuationCompiler')
    try {
      expect(await run(first.builds)).toMatchObject({ status: 'exited', stdout: done })
      expect(load).toHaveBeenCalledTimes(1)
    } finally { load.mockRestore(); coldCompiler.mockRestore() }
    const loaded = LIBRARIES.filter(name => first.compiled.has(keyOf(name)))
    expect(loaded).toContain('liba.so')
    expect(loaded).toContain('libb.so')
    expect(first.compiled).toEqual(new Map(await Promise.all(loaded.map(async name => [keyOf(name), await refOf(name)] as const))))
    // A key names the source, the main's transform, profile and limits
    expect(sideBuildKey({ ...main, maxMemoryBytes: main.maxMemoryBytes * 2 }, build('liba.so').sourceHash)).not.toBe(keyOf('liba.so'))
    expect(sideBuildKey({ ...main, profile: { ...main.profile!, optimize: 'none' } }, build('liba.so').sourceHash)).not.toBe(keyOf('liba.so'))

    // Another device that finds those builds compiles nothing and runs alike
    clearSideBuilds()
    const second = device(first.compiled)
    // A browser with the compiled programs ships without Binaryen.
    const unavailable = vi.spyOn(compiler, 'loadWasmContinuationCompiler').mockRejectedValue(new Error('WASM_COMPILER_UNAVAILABLE'))
    try {
      expect(await run(second.builds)).toMatchObject({ status: 'exited', stdout: done })
      expect(unavailable).not.toHaveBeenCalled()
      clearSideBuilds()
      const coldCompiler = vi.spyOn(compiler, 'wasmContinuationCompilerLoaded').mockReturnValue(false)
      try {
        await expect(run(device().builds)).rejects.toBeInstanceOf(HostFaultError)
        expect(unavailable).toHaveBeenCalledTimes(1)
      } finally { coldCompiler.mockRestore() }
    } finally { unavailable.mockRestore() }
    expect(second.compiled.size).toBe(0)

    // A build under the wrong key (liba's program for libb) is not taken: libb is compiled here
    clearSideBuilds()
    const forged = device(new Map([...first.compiled, [keyOf('libb.so'), await refOf('liba.so')]]))
    expect(await run(forged.builds)).toMatchObject({ status: 'exited', stdout: done })
    expect(forged.compiled).toEqual(new Map([[keyOf('libb.so'), await refOf('libb.so')]]))
    // Nor is one that is no program at all: it neither fails the dlopen nor stops the step
    clearSideBuilds()
    const junk = casRef(await cas.put(utf8('not a program'), [], 'public'))
    const malformed = device(new Map([...first.compiled, [keyOf('libb.so'), junk]]))
    await expect(run(malformed.builds)).resolves.toMatchObject({ status: 'exited', stdout: done })
    expect(malformed.compiled).toEqual(new Map([[keyOf('libb.so'), await refOf('libb.so')]]))

    // A device that holds none of a found build's nodes fetches them: the run stops on the first
    clearSideBuilds()
    const cold = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const ref of [descriptor.program, lib]) await copyTree(cas, cold, parseCasRef(ref))
    await expect(run(device(first.compiled).builds, cold)).rejects.toBeInstanceOf(MissingDependencyError)
    clearSideBuilds()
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
    const resident = { ...descriptor, program: await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { ...limits, allowWasi: true }), 'public') }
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
  it('runs a dynamic main canonically under a local engine, the program or a child, with the run the engine-free one gives', async () => {
    // A parent that spawns `path` (named `name`), waits for it and exits with its status.
    const parent = (path: string, name: string) => wasmFromText(`(module
      (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
      (import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
      (memory (export "memory") 1 2)
      (data (i32.const 72) "${path}") (data (i32.const 88) "${name}\\00")
      (func (export "_start")
        (if (call $spawn (i32.const 72) (i32.const ${path.length}) (i32.const 88) (i32.const ${name.length + 1}) (i32.const 0) (i32.const 0) (i32.const 16))
          (then (unreachable)))
        (if (call $wait (i32.load (i32.const 16)) (i32.const 20) (i32.const 0)) (then (unreachable)))
        (call $exit (i32.shr_u (i32.load (i32.const 20)) (i32.const 8)))))`)
    const hello = wasmFromText(`(module
      (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
      (memory (export "memory") 1 2)
      (data (i32.const 64) "static child\\n")
      (func (export "_start")
        (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 13))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = async (bytes: Uint8Array) => casRef(await cas.put(bytes, [], 'public'))
    const lib = (await putTreeDag(cas, Object.fromEntries(LIBRARIES.map(n => [n, fixture(n)])), 'public')).ref
    const dyn = await put(fixture('main.wasm'))
    const stat = await put(hello)
    const base = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, packages: { lib, dyn, stat },
      maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 20_000_000,
    } as const
    // The engine a native jet gives: it runs a module in its own instance, whose table and memory
    // the host cannot reach. It runs static modules alone; it records what it is given.
    const given: string[] = []
    const engine = (bytes: Uint8Array, imports: WebAssembly.Imports): WebAssembly.Instance => {
      given.push(isDynamicMain(bytes) ? 'dynamic' : 'static')
      const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes.slice()), imports)
      const { __indirect_function_table: _table, ...exports } = instance.exports
      return { exports }
    }
    const run = async (program: string, stdin: string, jet: boolean) => {
      clearPureWasiProcV3Memo()
      const jetRegistry = new JetRegistry({ auditSampleRate: 0 })
      if (jet) {
        jetRegistry.register<WasiProcV3JetInput, undefined, unknown>({
          jetId: 'native-engine', version: '1', profileId: WASI_PROC_V3_PROFILE, programHash: parseCasRef(program),
          async invoke({ runWithEngine }) {
            const value = await runWithEngine(engine)
            return { value, usage: (value.output as unknown as WasiProcV3Output).usage, maxCallDepth: 0 }
          },
        })
      }
      return executeWasiProcV3({
        cas, partition: 'public', context: {}, jetRegistry,
        inputs: { stdin, env: { LD_LIBRARY_PATH: '/pkg/lib' } }, descriptor: { ...base, program },
      })
    }
    const done = (await runMain('abXtsq')).stdout
    for (const program of [await put(parent('/pkg/dyn', 'dyn')), dyn]) {
      given.length = 0
      const canonical = await run(program, 'abXtsq', false)
      expect(canonical.output).toMatchObject({ exitCode: 0, stdout: done })
      // The same output, fuel and reads: the engine was asked for the static parent alone.
      await expect(run(program, 'abXtsq', true)).resolves.toEqual(canonical)
      expect(given).toEqual(program === dyn ? [] : ['static'])
    }
    // Nearest refusal to run in the engine: a static child still runs there, as its parent does.
    given.length = 0
    const viaStatic = await run(await put(parent('/pkg/stat', 'stat')), '', true)
    expect(viaStatic.output).toMatchObject({ exitCode: 0, stdout: 'static child\n' })
    expect(given).toEqual(['static', 'static'])
  })
})
