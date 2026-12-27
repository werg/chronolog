import binaryen from 'binaryen'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { runJournal, stateRun, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, putPackageDag, type ChronologProgramLimits } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { HostFaultError } from './sandbox-errors.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import {
  executeWasiProcV3, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor,
} from './wasi-proc-v3.js'
import { adoptWasiProcessProof, putWasiProcessProof, runWasiProcessForProof, type WasiProcessRun } from './wasi-process-proof.js'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'

// Per-program limits: a package's `tool.limits` bound each run of its commands, at any spawn
// depth, within the descriptor's caps. Each case runs in a one-shot run and in a resident
// process, which must answer the same.

function wasm(wat: string): Uint8Array {
  const module = binaryen.parseText(wat)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}

const MEMORY = 4 * 1024 * 1024
const PAGE = 65_536
const RUN_FUEL = 50_000_000

const fdWrite = '(import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))'

/** Prints `n` (0..99) as two digits and a space. */
const printer = `
  (func $num (param $n i32)
    (i32.store8 (i32.const 512) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 513) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
    (i32.store8 (i32.const 514) (i32.const 32))
    (i32.store (i32.const 0) (i32.const 512)) (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))`

/**
 * Spawns each path in turn and prints its wait status: the signal, then the exit code. With `maxFuel`
 * (two u32 words) each start names it as the most the child may use, and its errno is printed first.
 */
function spawner(paths: readonly string[], exit?: number, maxFuel?: readonly [lo: number, hi: number]): string {
  const data = paths.map((p, i) => `(data (i32.const ${1024 + i * 64}) "${p}")`).join('\n')
  const calls = paths.map((p, i) => `
    ${maxFuel === undefined ? '(drop' : `
    (i32.store (i32.const 64) (i32.const 5)) (i32.store (i32.const 68) (i32.const ${maxFuel[0]})) (i32.store (i32.const 72) (i32.const ${maxFuel[1]}))
    (i32.store (i32.const 32) (i32.const 0)) (i32.store (i32.const 36) (i32.const 0))
    (call $num`} (call $spawn (i32.const ${1024 + i * 64}) (i32.const ${utf8(p).length}) (i32.const 0) (i32.const 0) (i32.const 64) (i32.const ${maxFuel === undefined ? 0 : 1}) (i32.const 32)))
    (drop (call $waitpid (i32.load (i32.const 32)) (i32.const 36) (i32.const 0)))
    (call $num (i32.and (i32.load (i32.const 36)) (i32.const 127)))
    (call $num (i32.shr_u (i32.load (i32.const 36)) (i32.const 8)))`).join('\n')
  return `(module
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_ext" "waitpid" (func $waitpid (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    ${fdWrite}
    ${printer}
    (memory (export "memory") 1)
    ${data}
    (func (export "_start") ${calls} ${exit === undefined ? '' : `(call $exit (i32.const ${exit}))`}))`
}

/** Spawns `path` and returns from `_start` at once, without waiting or any other call. */
function launcher(path: string): string {
  return `(module
    (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 1024) "${path}")
    (func (export "_start")
      (drop (call $spawn (i32.const 1024) (i32.const ${utf8(path).length}) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 32)))))`
}

/** Runs until its fuel is gone. */
const spin = wasm('(module (memory (export "memory") 1) (func (export "_start") (loop (br 0))))')

/** Grows its memory by 3, 1 and 64 pages from one, printing `ok` or `no` for each. */
const grow = wasm(`(module
  ${fdWrite}
  (memory (export "memory") 1)
  (data (i32.const 16) "ok no ")
  (func $say (param $r i32)
    (i32.store (i32.const 0) (select (i32.const 16) (i32.const 19) (i32.ne (local.get $r) (i32.const -1))))
    (i32.store (i32.const 4) (i32.const 3))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
  (func (export "_start")
    (call $say (memory.grow (i32.const 3)))
    (call $say (memory.grow (i32.const 1)))
    (call $say (memory.grow (i32.const 64)))))`)

async function tool(cas: ContentAddressedStore, name: string, bytes: Uint8Array, limits?: ChronologProgramLimits): Promise<string> {
  const pkg = await putPackageDag(cas, {
    name, runtime: 'wasi-proc-v3', files: { 'bin/main.wasm': bytes },
    tool: { bin: { [name]: 'bin/main.wasm' }, ...(limits === undefined ? {} : { limits }) },
  }, 'public')
  return pkg.ref
}

/** A run that must finish: one that throws fails the test through an assertion. */
async function finished<T>(run: Promise<T>): Promise<T> {
  await expect(run).resolves.toBeDefined()
  return run
}

/** The parent run both ways: once, and as a resident process run to its exit. */
async function both(cas: ContentAddressedStore, parent: Uint8Array, packages: Readonly<Record<string, string>>) {
  const oneShot = {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, parent, 'public')).hash),
    maxMemoryBytes: MEMORY, maxFuel: RUN_FUEL, packages,
  } as WasiProcV3Descriptor
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(parent, {
    allowWasi: true, maxMemoryBytes: MEMORY, stackMemoryBytes: 64 * 1024,
  }), 'public')
  const resident = { ...oneShot, program }
  return {
    once: () => finished(executeWasiProcV3({ cas, descriptor: oneShot, partition: 'public', context: {}, inputs: { args: ['parent'] } })),
    resident: () => finished(executeWasiProcV3({ cas, descriptor: resident, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } } })),
    /** The runs as they settle, for a test that expects one to throw. */
    attempt: {
      once: () => executeWasiProcV3({ cas, descriptor: oneShot, partition: 'public', context: {}, inputs: { args: ['parent'] } }),
      resident: () => executeWasiProcV3({ cas, descriptor: resident, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } } }),
    },
  }
}

describe('per-program limits', () => {
  it('gives each spawned program its own package\'s limits at any depth, clamped to the descriptor\'s caps', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const packages: Record<string, string> = {
      spin: await tool(cas, 'spin', spin, { maxFuel: 200_000 }),
      grow: await tool(cas, 'grow', grow, { maxMemoryBytes: 4 * PAGE }),
      // Asks for 4 GiB in a tree that admits 4 MiB: it runs with 4 MiB.
      big: await tool(cas, 'big', grow, { maxMemoryBytes: 2 ** 32 }),
      // `make` calling `cc`: a program without limits whose children keep their own.
      nest: await tool(cas, 'nest', wasm(spawner(['/pkg/grow', '/pkg/spin'], 7))),
      // A child without a budget of its own uses its parent's: the parent stops.
      hog: await tool(cas, 'hog', wasm(spawner(['/pkg/loop'])), { maxFuel: 300_000 }),
      loop: await tool(cas, 'loop', spin),
      // The same, returning as soon as its spawn does: it stops with its child, never exits 0.
      lone: await tool(cas, 'lone', wasm(launcher('/pkg/loop')), { maxFuel: 300_000 }),
    }
    const run = await both(cas, wasm(spawner(['/pkg/spin', '/pkg/grow', '/pkg/big', '/pkg/nest', '/pkg/hog', '/pkg/lone'])), packages)
    // spin: SIGXCPU (24). grow: 4 pages. big: the 64-page cap. nest: its children as at the top,
    // then its own exit code 7. hog and lone: SIGXCPU, their child's fuel being their own.
    const stdout = '24 00 ok no no 00 00 ok ok no 00 00 ok no no 00 00 24 00 00 07 24 00 24 00 '
    expect((await run.once()).output).toMatchObject({ exitCode: 0, stdout })
    expect((await run.resident()).output).toMatchObject({ status: 'exited', stdout })

    // Without its budget, the same spinning child uses the run's fuel: the run ends.
    const unlimited = await both(cas, wasm(spawner(['/pkg/spin'])), { spin: packages.loop! })
    expect((await unlimited.once()).output).toEqual({ rejected: 'wasi:fuel_exhausted' })
    expect((await unlimited.resident()).output).toEqual({ rejected: 'wasi:wasm_continuation_fuel_exhausted' })
  })

  it('charges the parent exactly the budget of a child that used it', async () => {
    const used = async (budget: number) => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const run = await both(cas, wasm(spawner(['/pkg/spin'])), { spin: await tool(cas, 'spin', spin, { maxFuel: budget }) })
      const once = (await run.once()).output as { stdout: string; usage: { wasmOps: number } }
      const resident = (await run.resident()).output as { stdout: string; cumulativeFuelUsed: string }
      expect([once.stdout, resident.stdout]).toEqual(['24 00 ', '24 00 '])
      return [once.usage.wasmOps, Number(resident.cumulativeFuelUsed)]
    }
    const [a, b] = await Promise.all([used(100_000), used(100_001)])
    expect([b[0]! - a[0]!, b[1]! - a[1]!]).toEqual([1, 1])
  })

  it('gives a child the least of the fuel it is started with, its package\'s and its parent\'s', async () => {
    const run = async (maxFuel: readonly [number, number], limits?: ChronologProgramLimits, name = 'spin') => {
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const runs = await both(cas, wasm(spawner([`/pkg/${name}`], undefined, maxFuel)), {
        spin: await tool(cas, 'spin', spin, limits), grow: await tool(cas, 'grow', grow, limits),
      })
      const once = (await runs.once()).output as { stdout?: string; rejected?: string; usage?: { wasmOps: number } }
      const resident = (await runs.resident()).output as { stdout?: string; rejected?: string; cumulativeFuelUsed: string }
      return { printed: [once.stdout ?? once.rejected, resident.stdout ?? resident.rejected], used: [once.usage?.wasmOps ?? 0, Number(resident.cumulativeFuelUsed)] }
    }
    const twice = (text: string) => [text, text]
    const [a, b, own] = [await run([100_000, 0]), await run([100_001, 0]), await run([100_001, 0], { maxFuel: 100_000 })]
    expect([a.printed, b.printed, own.printed]).toEqual([twice('00 24 00 '), twice('00 24 00 '), twice('00 24 00 ')])
    // The parent pays exactly the budget and goes on.
    expect([b.used[0]! - a.used[0]!, b.used[1]! - a.used[1]!]).toEqual([1, 1])
    expect(own.used).toEqual(a.used)
    // Above what the parent has left, a child has the rest of it: one that ends is as any other, one that does not ends the run.
    expect((await run([-1, 0x1fffff], undefined, 'grow')).printed).toEqual(twice('ok ok no 00 00 00 '))
    expect((await run([-1, 0x1fffff])).printed).toEqual(['wasi:fuel_exhausted', 'wasi:wasm_continuation_fuel_exhausted'])
    // No fuel, and more than a safe integer: INVAL, and nothing starts.
    for (const refused of [[0, 0], [0, 0x200000], [1, -0x80000000]] as const) expect((await run(refused, undefined, 'grow')).printed).toEqual(twice('28 00 00 '))
  })

  it('takes maxFuel in a chronolog_proc.spawn request, and nothing but a positive safe integer', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const request = async (value: string) => {
      const text = `{"package":"spin","maxFuel":${value}}`
      const parent = wasm(`(module ${fdWrite}
        (import "chronolog_proc" "spawn" (func $spawn (param i32 i32 i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
        (memory (export "memory") 1) (data (i32.const 64) "${text.replaceAll('"', '\\"')}")
        (func (export "_start") (local $n i32)
          (local.set $n (call $spawn (i32.const 64) (i32.const ${text.length}) (i32.const 1024) (i32.const 1024)))
          (if (i32.lt_s (local.get $n) (i32.const 0)) (then (call $exit (i32.sub (i32.const 0) (local.get $n)))))
          (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (local.get $n))
          (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
      return (await executeWasiProcV3({
        cas, partition: 'public', context: {}, inputs: { args: ['parent'] },
        descriptor: {
          format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, parent, 'public')).hash),
          maxMemoryBytes: MEMORY, maxFuel: RUN_FUEL, packages: { spin: await tool(cas, 'spin', spin) },
        },
      })).output as { exitCode: number; stdout: string }
    }
    const ended = await request('100000')
    expect(ended).toMatchObject({ exitCode: 0 })
    expect(JSON.parse(ended.stdout)).toMatchObject({ ok: true, exitCode: 152, signal: 24 })
    for (const value of ['0', '-1', '1.5', '9007199254740992', '"9"', 'null']) expect(await request(value)).toMatchObject({ exitCode: 2, stdout: '' })
  })

  it('bounds the program a one-shot run starts by its package\'s fuel budget', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const count = wasm(`(module (memory (export "memory") 1) (func (export "_start") (local $i i32)
      (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) (br_if $l (i32.lt_u (local.get $i) (i32.const 100000))))))`)
    const run = async (limits?: ChronologProgramLimits) => (await executeWasiProcV3({
      cas, partition: 'public', context: {}, inputs: { args: ['count'] },
      descriptor: {
        format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: await tool(cas, 'count', count, limits),
        maxMemoryBytes: MEMORY, maxFuel: RUN_FUEL,
      },
    })).output
    expect(await run()).toMatchObject({ exitCode: 0 })
    expect(await run({ maxFuel: 100_000 })).toEqual({ rejected: 'wasi:fuel_exhausted' })
    // A budget above the run's fuel leaves the run's fuel as the bound.
    expect(await run({ maxFuel: 10 * RUN_FUEL })).toMatchObject({ exitCode: 0 })
  })

  it('proves a run under its programs\' limits, which its statement has, and adopts no other limits', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hello = wasm(`(module ${fdWrite} (memory (export "memory") 1) (data (i32.const 16) "hi")
      (func (export "_start") (i32.store (i32.const 0) (i32.const 16)) (i32.store (i32.const 4) (i32.const 2))
        (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
    const descriptor = async (limits?: ChronologProgramLimits) => ({
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: await tool(cas, 'hello', hello, limits),
      maxMemoryBytes: MEMORY, maxFuel: RUN_FUEL,
    }) as WasiProcV3Descriptor
    const prove = async (limits?: ChronologProgramLimits) =>
      runWasiProcessForProof({ cas, partition: 'public', context: {}, inputs: { args: ['hello'] }, descriptor: await descriptor(limits) })
    const plain = await prove()
    const limited = await prove({ maxFuel: 1_000_000, maxMemoryBytes: 2 * PAGE })
    // The same work under a budget: the same output and fuel, and another grant, which names the limits.
    expect([plain.output, limited.output]).toMatchObject([{ exitCode: 0, stdout: 'hi' }, { exitCode: 0, stdout: 'hi' }])
    expect(limited.fields.fuel).toEqual(plain.fields.fuel)
    expect(limited.fields.grants).not.toEqual(plain.fields.grants)
    expect([plain.input.programLimits, limited.input.programLimits]).toEqual([undefined, { maxFuel: 1_000_000, maxMemoryBytes: 2 * PAGE }])
    expect([plain.input.executables[0]!.limits, limited.input.executables[0]!.limits]).toEqual([undefined, { maxFuel: 1_000_000, maxMemoryBytes: 2 * PAGE }])

    // Adopting: a proof must name the package's own limits, not fewer or others.
    const d = await descriptor({ maxFuel: 1_000_000, maxMemoryBytes: 2 * PAGE })
    const adopt = async (run: WasiProcessRun) => adoptWasiProcessProof(cas, 'public', d, { args: ['hello'] }, await putWasiProcessProof(cas, {
      profile: 'risc0-wasi/v1', engine: 'reference', image: WASI_PROCESS_REFERENCE_IMAGE_ID, receipt: new Uint8Array([1, 0, 0, 0]), run,
    }))
    for (const other of [undefined, { maxFuel: 2_000_000, maxMemoryBytes: 2 * PAGE }, { maxFuel: 1_000_000 }]) {
      const { fields, ...run } = await prove(other)
      // Also if it says it was this program, as the packages differ by their limits
      const said = { ...run, fields: { ...fields, program: limited.fields.program } }
      await expect(adopt({ ...said, stated: stateRun(run.invocation.salt, said.fields), journal: runJournal(stateRun(run.invocation.salt, said.fields).run) })).rejects.toThrow('WASI_PROCESS_INVOCATION_MISMATCH')
    }
    // Its own limits pass this check, and only the receipt, which is none, is refused
    await expect(adopt(limited)).rejects.toThrow('WASI_PROCESS_PROOF_INVALID')
  })
})

describe('admitting a resident program', () => {
  it('admits a continuation program within the descriptor\'s memory cap and refuses one compiled for more', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(grow, {
      allowWasi: true, maxMemoryBytes: MEMORY, stackMemoryBytes: 64 * 1024,
    }), 'public')
    const descriptor = (maxMemoryBytes: number) => ({
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes, maxFuel: RUN_FUEL,
    }) as WasiProcV3Descriptor
    const run = (d: WasiProcV3Descriptor) =>
      executeWasiProcV3({ cas, descriptor: d, partition: 'public', context: {}, inputs: { quantum: { entry: '_start' } } })
    // At the cap and above it: admitted, and the process runs with its compiled maximum.
    for (const cap of [MEMORY, 2 * MEMORY]) {
      await expect(putWasiProcV3Descriptor(cas, descriptor(cap))).resolves.toMatch(/^cas:sha256-/u)
      expect((await run(descriptor(cap))).output).toMatchObject({ status: 'exited', stdout: 'ok ok no ' })
    }
    // Below it: binding refuses the descriptor, and an executor refuses to start the process
    // without recording an outcome.
    await expect(putWasiProcV3Descriptor(cas, descriptor(MEMORY / 2))).rejects.toThrow('WASI_PROC_V3_PROGRAM_MEMORY_EXCEEDS_DESCRIPTOR')
    await expect(run(descriptor(MEMORY / 2))).rejects.toThrow('WASI_PROC_V3_PROGRAM_MEMORY_EXCEEDS_DESCRIPTOR')
    // A one-shot program (a Wasm blob) has no compiled maximum to admit.
    const blob = casRef((await putBlobDag(cas, grow, 'public')).hash)
    await expect(putWasiProcV3Descriptor(cas, { ...descriptor(PAGE), program: blob })).resolves.toMatch(/^cas:sha256-/u)
  })
})

describe('memory the host cannot give', () => {
  afterEach(() => { vi.restoreAllMocks() })

  it('is a host fault in both hosts, not the program\'s outcome', async () => {
    // A program whose instance reports that the host refused to grow its memory below its
    // maximum, then traps: the flag the instrumented `memory.grow` sets before it traps.
    const refused = wasm('(module (memory (export "memory") 1) (func (export "refused")) (func (export "_start") (unreachable)))')
    const Instance = WebAssembly.Instance
    vi.spyOn(WebAssembly, 'Instance').mockImplementation(function (module: WebAssembly.Module, imports?: WebAssembly.Imports) {
      const instance = new Instance(module, imports)
      if ('refused' in instance.exports) (instance.exports.__chronolog_grow_refused as WebAssembly.Global).value = 1
      return instance
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const run = await both(cas, wasm(spawner(['/pkg/refused'])), { refused: await tool(cas, 'refused', refused, { maxMemoryBytes: 2 * PAGE }) })
    await expect(run.attempt.once()).rejects.toBeInstanceOf(HostFaultError)
    await expect(run.attempt.resident()).rejects.toBeInstanceOf(HostFaultError)
    // The same trap without the host's refusal is the program's own.
    vi.restoreAllMocks()
    expect((await run.attempt.once()).output).toEqual({ rejected: 'wasi:trapped' })
  })
})
