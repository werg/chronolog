// A program that fails has an outcome on every device: a crash, output that is no text, a module no
// engine takes. A run that throws instead records nothing, and the fold of its log stops at the
// write that asked for it. Each case runs in every way a program can run; what a resident process
// records is what version 0.3.5 recorded there, except for the bound on tables, which is new.
import binaryen from 'binaryen'
import { expect, it } from 'vitest'
import { pushAll } from './push-all.js'
import { linksIn } from './wasi-proc-v3-test-fixture.js'
import { MissingDependencyError } from './sandbox-errors.js'
import { encodeU32 } from './wasm-instrumentation.js'
import { encodeCanonicalCbor, joinBytes } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, putPackageDag, putTreeDag, readBlobDag } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_EXCEPTIONS_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { assertWasmEngineLimits, WASM_ENGINE_LIMITS, WASM_TABLE_ENTRIES } from './wasm-engine-limits.js'

const limits = { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 * 1024 }

function wat(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

const section = (id: number, body: Uint8Array): Buffer => Buffer.concat([Buffer.from([id, ...encodeU32(body.length)]), body])
const text = (s: string): number[] => [s.length, ...Buffer.from(s)]

const END = 0x0b
const NOTHING = Buffer.from([0, END])
/** A program that does nothing, with a function nobody calls (`body`, its local declarations included) and tables of `tables` entries each. */
function program(body: Uint8Array, tables: readonly number[] = []): Uint8Array {
  return new Uint8Array(Buffer.concat([
    Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]),
    section(1, Buffer.from([1, 0x60, 0, 0])), section(3, Buffer.from([2, 0, 0])),
    section(4, Buffer.concat([Buffer.from([tables.length]), ...tables.map(n => Buffer.from([0x70, 0, ...encodeU32(n)]))])),
    section(5, Buffer.from([1, 1, 1, 1])),
    section(7, Buffer.from([2, ...text('_start'), 0, 0, ...text('memory'), 2, 0])),
    section(10, Buffer.concat([Buffer.from([2, NOTHING.length, ...NOTHING, ...encodeU32(body.length)]), body])),
  ]))
}
/** A body of `count` locals that does nothing. */
const locals = (count: number): Buffer => Buffer.from([1, ...encodeU32(count), 0x7e, END])
/** A body of `size` bytes of `nop`. */
const sized = (size: number): Buffer => { const body = Buffer.alloc(size, 0x01); body[0] = 0; body[size - 1] = END; return body }

const WRITE = '(import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))'
const run = (body: string, data = ''): Uint8Array => wat(`(module ${WRITE} (memory (export "memory") 1 64) ${data} (func (export "_start") ${body}))`)
const print = (bytes: string, length: number, fd = 1): Uint8Array =>
  run(`(i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const ${length})) (drop (call $write (i32.const ${fd}) (i32.const 0) (i32.const 1) (i32.const 8)))`,
    `(data (i32.const 64) "${bytes}")`)

/** A one-shot program that spawns `/pkg/p` and prints the answer. */
const SPAWN = wat(`(module ${WRITE} (import "chronolog_proc" "spawn" (func $spawn (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 64) (data (i32.const 64) "{\\22package\\22:\\22p\\22}")
  (func (export "_start") (i32.store (i32.const 0) (i32.const 1024))
    (i32.store (i32.const 4) (call $spawn (i32.const 64) (i32.const 15) (i32.const 1024) (i32.const 4096)))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
/** A resident program that spawns `/pkg/p` as POSIX does. */
const POSIX_SPAWN = wat(`(module (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 64) (data (i32.const 64) "/pkg/p") (data (i32.const 96) "p\\00")
  (func (export "_start") (if (call $spawn (i32.const 64) (i32.const 6) (i32.const 96) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1024)) (then (unreachable)))))`)

interface Outcome { readonly rejected?: string; readonly exitCode?: number; readonly stdout?: string; readonly stderr?: string; readonly stdoutRef?: string; readonly stdoutDeltaRef?: string; readonly stderrRef?: string }

async function execute(root: Uint8Array, way: { readonly exceptions?: boolean; readonly resident?: boolean } = {}, child: Uint8Array = root) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const put = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const descriptor = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 100_000_000,
    packages: { p: await put(child) }, ...(way.exceptions === true ? { exceptions: WASI_PROC_V3_EXCEPTIONS_V1 } : {}),
    program: way.resident === true ? await putWasmContinuationProgram(cas, await compileWasmContinuation(root, { ...limits, allowWasi: true }), 'public') : await put(root),
  } as const
  const { output } = await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: way.resident === true ? { quantum: { entry: '_start' } } : {} })
  return { output: output as Outcome, cas }
}

/** What `bytes` records as the root and as a child of a one-shot run, each with and without exceptions, and as a resident process's child. */
async function everyWay(bytes: Uint8Array) {
  const record = async (...args: Parameters<typeof execute>) => (await execute(...args)).output.rejected
  return {
    root: await record(bytes), rootWithExceptions: await record(bytes, { exceptions: true }),
    child: await record(SPAWN, {}, bytes), childWithExceptions: await record(SPAWN, { exceptions: true }, bytes),
    residentChild: await record(POSIX_SPAWN, { resident: true }, bytes),
  }
}
const alike = (rejected: string | undefined) => ({ root: rejected, rootWithExceptions: rejected, child: rejected, childWithExceptions: rejected })

it.each([
  ['unreachable', '(unreachable)'],
  ['a division by zero', '(drop (i32.div_u (i32.const 1) (i32.load (i32.const 0))))'],
  ['a load outside its memory', '(drop (i32.load (i32.const 2000000)))'],
])('records a crash by %s as wasi:trapped, with and without exceptions', async (_, body) => {
  expect(await everyWay(run(body))).toEqual({ ...alike('wasi:trapped'), residentChild: 'wasi:wasm_continuation_guest_trap' })
  expect((await execute(run(body), { resident: true })).output).toMatchObject({ rejected: 'wasi:wasm_continuation_guest_trap' })
  // The same program without the crash ends as it always did
  expect(await everyWay(run('(nop)'))).toEqual({ ...alike(undefined), residentChild: undefined })
})

it('records output that is no UTF-8 text as a blob, each stream for itself, and text as text', async () => {
  for (const [stream, other, fd] of [['stdout', 'stderr', 1], ['stderr', 'stdout', 2]] as const) for (const exceptions of [false, true]) {
    const { output, cas } = await execute(print('a\\ff\\fe', 3, fd), { exceptions })
    expect(output).toMatchObject({ exitCode: 0, [stream]: '', [other]: '' })
    expect(output).not.toHaveProperty(`${other}Ref`)
    const { hash } = await putBlobDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), Uint8Array.of(0x61, 0xff, 0xfe), 'public')
    expect(output[`${stream}Ref`]).toBe(casRef(hash))
    expect(await cas.get(hash, 'public')).not.toBeNull()
  }
  const { output } = await execute(print('a\\c3\\bf', 3))
  expect(output).toMatchObject({ exitCode: 0, stdout: 'aÿ', stderr: '' })
  expect(output).not.toHaveProperty('stdoutRef')
})

/** A program that writes `count` letters to its output, one at a time. */
const small = (count: number): Uint8Array => run(`(local $i i32) (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 1))
  (loop $next (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
    (br_if $next (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))`, '(data (i32.const 64) "a")')

/** A program that writes `length` bytes of `bytes` to `fd`, one at a time. */
const dribble = (bytes: string, length: number, fd: number): Uint8Array => wat(`(module ${WRITE} (memory (export "memory") 1 64) (data (i32.const 64) "${bytes}")
  (func (export "_start") (local $i i32) (i32.store (i32.const 4) (i32.const 1))
    (loop $next (i32.store (i32.const 0) (i32.add (i32.const 64) (local.get $i)))
      (drop (call $write (i32.const ${fd}) (i32.const 0) (i32.const 1) (i32.const 8)))
      (br_if $next (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${length}))))))`)

it('shows what a resident process writes that is no text as a terminal does, the same in one step or many', async () => {
  interface Step { readonly status: string; readonly stdout: string; readonly stdoutDelta: string; readonly stderr: string; readonly checkpointRoot?: string }
  for (const [bytes, length, shown] of [['a\\c3\\bfb', 4, 'aÿb'], ['a\\c3\\bf\\ff\\c3', 5, 'aÿ\ufffd\ufffd']] as const) for (const fd of [1, 2]) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const descriptor = {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 1_000_000,
      program: await putWasmContinuationProgram(cas, await compileWasmContinuation(dribble(bytes, length, fd), { ...limits, allowWasi: true }), 'public'),
    }
    const step = async (quantum: { readonly quantumFuel?: number; readonly checkpointRoot?: string }) =>
      (await executeWasiProcV3({ cas, descriptor, partition: 'public', context: {}, inputs: { quantum: { entry: '_start', ...quantum } } })).output as unknown as Step
    const [stdout, stderr] = fd === 1 ? [shown, ''] : ['', shown]
    expect(await step({})).toMatchObject({ status: 'exited', stdout, stdoutDelta: stdout, stderr })
    const steps = [await step({ quantumFuel: 50 })]
    for (let last = steps[0]!; last.status === 'suspended'; last = steps.at(-1)!) steps.push(await step({ quantumFuel: 50, checkpointRoot: last.checkpointRoot! }))
    expect(steps.at(-1)).toMatchObject({ status: 'exited', stdout, stderr })
    // What each step added makes the whole. A process stopped inside the character shows one U+FFFD for it.
    expect(steps.map(s => s.stdoutDelta).join('')).toBe(stdout)
    if (fd === 1) expect(steps).toContainEqual(expect.objectContaining({ status: 'suspended', stdout: 'a\ufffd', stdoutDelta: 'a' }))
    // proc-tree finds what stderr gained as what follows the text it had
    for (const [i, s] of steps.entries()) if (i > 0) expect(s.stderr.startsWith(steps[i - 1]!.stderr)).toBe(true)
  }
})

it('refuses a module that only metering makes larger than an engine takes, wherever it runs', async () => {
  // Metering adds four locals
  expect(await everyWay(program(locals(49_997)))).toEqual({ ...alike('wasi:module_rejected'), residentChild: 'wasi:module_rejected' })
  expect(await everyWay(program(locals(49_996)))).toEqual({ ...alike(undefined), residentChild: undefined })
})

it('refuses what every engine refuses, and nothing an engine takes', () => {
  const fits = (bytes: Uint8Array): string => { try { assertWasmEngineLimits(bytes); return 'fits' } catch (error) { return (error as Error).message } }
  for (const [limit, make] of [['locals', locals], ['function_size', sized]] as const) {
    const at = program(make(WASM_ENGINE_LIMITS[limit])), over = program(make(WASM_ENGINE_LIMITS[limit] + 1))
    expect([fits(at), WebAssembly.validate(new Uint8Array(at))]).toEqual(['fits', true])
    expect([fits(over), WebAssembly.validate(new Uint8Array(over))]).toEqual([`WASM_MODULE_REJECTED:wasm_limit_${limit}`, false])
  }
})

it('bounds the entries of all tables a program starts with, before any engine makes them', async () => {
  const half = WASM_TABLE_ENTRIES / 2
  expect(await everyWay(program(NOTHING, [half, half]))).toEqual({ ...alike(undefined), residentChild: undefined })
  expect(await everyWay(program(NOTHING, [half, half, 1]))).toEqual({ ...alike('wasi:module_rejected'), residentChild: 'wasi:module_rejected' })
})

/** A one-shot program that ends with the errno of its `posix_spawn` of `/pkg/p`. */
const ERRNO = wat(`(module (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 1 64) (data (i32.const 64) "/pkg/p") (data (i32.const 96) "p\\00")
  (func (export "_start") (call $exit (call $spawn (i32.const 64) (i32.const 6) (i32.const 96) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1024)))))`)
const CHUNKED = new Uint8Array(3 << 20).fill(0x61)
const file = async (cas: ContentAddressedStore, bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
/** A package node as its author wrote it, valid or not. */
const manifest = async (cas: ContentAddressedStore, files: Readonly<Record<string, string>>, entry?: string) => casRef(await cas.put(encodeCanonicalCbor(new Map<string, unknown>([
  ['format', 'chronolog-pkg/v1'], ['name', 'p'], ['version', '1'], ['runtime', 'wasi-proc-v3'], ['files', new Map(Object.entries(files))], ['exports', new Map()], ['dependencies', new Map()], ['builtins', []],
  ...(entry === undefined ? [] : [['wasm', new Map([['entry', entry], ['abi', 'wasi-proc-v3']])] as const]),
]) as Parameters<typeof encodeCanonicalCbor>[0]), linksIn(Object.values(files).join()), 'public'))

/** `ref`, which `cas` holds as far as it does, run as the program and as a child in each way. */
async function reference(cas: ContentAddressedStore, ref: string) {
  const run = async (program: string, resident = false) => (await executeWasiProcV3({ cas, partition: 'public', context: {}, inputs: resident ? { quantum: { entry: '_start' } } : {},
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 100_000_000, program, packages: { p: ref } } })).output as Outcome
  return {
    root: () => run(ref),
    spawn: async () => run(await file(cas, SPAWN)),
    posixSpawn: async () => run(await file(cas, ERRNO)),
    resident: async () => run(await putWasmContinuationProgram(cas, await compileWasmContinuation(POSIX_SPAWN, { ...limits, allowWasi: true }), 'public'), true),
  }
}

it.each<[string, (cas: ContentAddressedStore) => Promise<string>]>([
  ['a file tree', async cas => (await putTreeDag(cas, { a: 'x' }, 'public')).ref],
  ['a text file', async cas => file(cas, Buffer.from('text'))],
  ['a text file of several chunks', async cas => file(cas, CHUNKED)],
  ['a package without a command', async cas => (await putPackageDag(cas, { name: 'p', version: '1', runtime: 'wasi-proc-v3', files: { 'a.json': '{}' } }, 'public')).ref],
  ['a package whose command names no file of it', async cas => manifest(cas, { 'a.json': await file(cas, Buffer.from('{}')) }, 'bin/p.wasm')],
])('%s is no program: refused as the command, an error to the process that starts it', async (_, put) => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const ways = await reference(cas, await put(cas))
  expect(await ways.root()).toEqual({ rejected: 'wasi:module_rejected' })
  expect(await ways.spawn()).toMatchObject({ exitCode: 0, stdout: '{"ok":false,"code":"proc:not_executable"}' })
  expect(await ways.posixSpawn()).toMatchObject({ exitCode: 45 })
  // What 0.3.5 recorded
  expect(await ways.resident()).toEqual({ rejected: 'wasi:run_failed' })
})

it('a program of which a part is not here yet has no outcome, and runs once it is', async () => {
  const from = new ContentAddressedStore({ store: new MemoryBytesStore() }), module = run('(nop)')
  const packaged = await manifest(from, { 'bin/p.wasm': await file(from, module) }, 'bin/p.wasm')
  const chunked = await file(from, CHUNKED)
  const copy = async (to: ContentAddressedStore, hash: string): Promise<readonly string[]> => {
    const node = (await from.get(hash, 'public'))!
    expect(await to.put(node.bytes, node.links, 'public')).toBe(hash)
    return node.links
  }
  const rows: readonly [string, readonly string[], object, object][] = [
    // The package is here, its module is not
    [packaged, [parseCasRef(await file(from, module))], { exitCode: 0 }, { exitCode: 0 }],
    // The first chunk already shows it is no program, but not to a run that reads the file whole
    [chunked, (await from.get(parseCasRef(chunked), 'public'))!.links, { rejected: 'wasi:module_rejected' }, { exitCode: 45 }],
  ]
  for (const [ref, rest, root, child] of rows) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ways = await reference(cas, ref)
    const waits = async () => { for (const way of Object.values(ways)) await expect(way()).rejects.toBeInstanceOf(MissingDependencyError) }
    await waits()
    await copy(cas, parseCasRef(ref))
    await waits()
    for (const part of rest) await copy(cas, part)
    expect(await ways.root()).toMatchObject(root)
    expect(await ways.posixSpawn()).toMatchObject(child)
  }
})

it('keeps output written in any number of pieces', async () => {
  const count = 300_000
  for (const resident of [false, true]) {
    const { output, cas } = await execute(small(count), { resident })
    expect(output).toMatchObject({ exitCode: 0 })
    // A long output is a blob: all of it, or, of a resident process, what this step added
    const ref = output.stdoutRef ?? output.stdoutDeltaRef
    const text = ref === undefined ? output.stdout! : Buffer.from((await readBlobDag(cas, parseCasRef(ref), 'public'))!).toString()
    expect([text.length, /^a+$/u.test(text)]).toEqual([count, true])
  }
})

it('joins and appends lists of any length', () => {
  const from: number[] = [], many = Array.from({ length: 300_000 }, (_, i) => i)
  pushAll(from, many)
  expect(from).toEqual(many)
  expect(joinBytes(many.map(i => Uint8Array.of(i & 0xff)))).toHaveLength(300_000)
})
