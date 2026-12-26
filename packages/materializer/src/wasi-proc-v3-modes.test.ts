import binaryen from 'binaryen'
import { afterEach, expect, it } from 'vitest'
import { decodeUtf8, utf8 } from '@chronolog/canonical'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, ContentAddressedStore, contentListText, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDag } from '@chronolog/records'
import type { JsonValue } from '@chronolog/protocol'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { clearWarmContinuationInstances, putWasmContinuationProgram, type WasiProcV3QuantumOutput } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROCESSES_V1, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// A file without its owner's write bit (docs/WASI_PROCESSES.md): it is not opened to be written, but by a job of `UID=0`.

afterEach(() => { clearWarmContinuationInstances() })

const WRITE = 64, READ = 2, CREAT = 1, TRUNC = 8

/** A program whose `_start` is `body`. `$code` prints a number of one digit. */
function assemble(body: string, data = '', more = ''): Uint8Array {
  const module = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_set_times" (func $times (param i32 i32 i32 i32 i64 i64 i32) (result i32)))
    ${data === '' ? '' : '(import "wasi_ext" "path_chmod" (func $chmod (param i32 i32 i32 i32) (result i32)))'}
    ${more}
    (memory (export "memory") 1)
    (data (i32.const 100) "mnt/ro")
    (data (i32.const 110) "mnt/rw")
    (data (i32.const 120) "tmp/f")
    (func $code (param $n i32)
      (i32.store8 (i32.const 64) (i32.add (i32.const 48) (local.get $n)))
      (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
    ;; Write a byte to the descriptor that was opened last: the errno
    (func $put (result i32)
      (i32.store (i32.const 16) (i32.const 100)) (i32.store (i32.const 20) (i32.const 1))
      (call $write (i32.load (i32.const 32)) (i32.const 16) (i32.const 1) (i32.const 24)))
    (func (export "_start") ${body}))`)
  try {
    module.setFeatures(binaryen.Features.All)
    expect(module.validate()).toBe(1)
    return module.emitBinary()
  } finally { module.dispose() }
}
const open = (at: number, length: number, oflags: number, rights: number) =>
  `(call $open (i32.const 3) (i32.const 1) (i32.const ${at}) (i32.const ${length}) (i32.const ${oflags}) (i64.const ${rights}) (i64.const 0) (i32.const 0) (i32.const 32))`
const stat = (at: number, length: number, out: number) => `(call $stat (i32.const 3) (i32.const 1) (i32.const ${at}) (i32.const ${length}) (i32.const ${out}))`
const code = (call: string) => `(call $code ${call})`

/** The drive's file of mode 0444: read, written through that descriptor, then opened to write, to cut and to make. */
const DRIVE = assemble(`${code(open(100, 6, 0, READ))} ${code('(call $put)')}
  ${code(open(100, 6, 0, WRITE))} ${code(open(100, 6, TRUNC, READ))} ${code(open(100, 6, CREAT, WRITE))}
  ${code(open(110, 6, 0, WRITE))}`)

async function drive(cas: ContentAddressedStore): Promise<JsonValue> {
  const ref = casRef((await putBlobDag(cas, utf8('x'), 'public')).hash)
  const entries = [{ path: '/', kind: 'dir' }, ...[['/ro', 0o444], ['/rw', 0o644]].map(([path, mode]) => ({ path, kind: 'file', mode, size: 1, ref }))]
  const empty = createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' })
  return { drive: { treeRoot: casRef(mutateProllyTreeSync(cas, empty, entries.map(entry => ({ type: 'set' as const, key: utf8(entry.path as string), value: utf8(JSON.stringify({ version: 1, updatedAtMs: 0, ...entry })) })), { partition: 'public' })) } }
}

async function oneShot(wasm: Uint8Array, env: Record<string, string>, posix: boolean) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: await drive(cas), inputs: { args: ['t'], env },
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(posix ? { processes: WASI_PROC_V3_PROCESSES_V1 } : {}),
      program: casRef((await putBlobDag(cas, wasm, 'public')).hash), maxMemoryBytes: 1 << 20, maxFuel: 100_000_000,
    },
  })
  return (result.output as { stdout: string }).stdout
}

async function resident(wasm: Uint8Array, env: Record<string, string>) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm, { allowWasi: true, maxMemoryBytes: 1 << 20, stackMemoryBytes: 64 * 1024 }), 'public')
  const result = await executeWasiProcV3({
    cas, partition: 'public', context: await drive(cas), inputs: { quantum: { entry: '_start', env } },
    descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 1 << 20, maxFuel: 100_000_000 },
  })
  return (result.output as { stdout: string }).stdout
}

it('opens a file without its owner\'s write bit to read, and to write only in a job of UID=0', async () => {
  for (const run of [(env: Record<string, string>) => oneShot(DRIVE, env, true), (env: Record<string, string>) => oneShot(DRIVE, env, false), (env: Record<string, string>) => resident(DRIVE, env)]) {
    // Read; a write through that descriptor is refused; EACCES to write, to cut and to open for a new one; another file is written
    for (const env of [{}, { UID: '1000' }]) expect(await run(env)).toBe('082220')
    // Also of UID=0, a descriptor opened to read doesn't write
    expect(await run({ UID: '0' })).toBe('080000')
  }
})

it('keeps the descriptor that was there before the mode changed, and the one that made the file', async () => {
  // Made and set to 0444 through calls on the path: the descriptor writes, a new one is refused
  const wasm = assemble(`${code(open(120, 5, CREAT, WRITE))}
    ${code('(call $chmod (i32.const 3) (i32.const 120) (i32.const 5) (i32.const 292))')}
    ${code('(call $put)')} ${code(open(120, 5, 0, WRITE))} ${code(open(120, 5, 0, READ))}`, 'chmod')
  expect(await oneShot(wasm, {}, true)).toBe('00020')
})

/** What a one-shot run and a long-running job of the program put on the drive, each with what it printed. `stores` receives the store of each, `step` is what the job's step gets. */
async function bothKinds(wasm: Uint8Array, stores: ContentAddressedStore[] = [], step: object = {}) {
  const all: { stdout: string; commands: unknown }[] = []
  for (const quantum of [false, true]) {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), limits = { maxMemoryBytes: 1 << 20, maxFuel: 100_000_000 }
    const program = quantum
      ? await putWasmContinuationProgram(cas, await compileWasmContinuation(wasm, { allowWasi: true, maxMemoryBytes: 1 << 20, stackMemoryBytes: 64 * 1024 }), 'public')
      : casRef((await putBlobDag(cas, wasm, 'public')).hash)
    const { output } = await executeWasiProcV3({
      cas, partition: 'public', context: { ...await drive(cas) as object, clockMs: 5000 }, inputs: quantum ? { timeMs: 5000, quantum: { entry: '_start', ...step } } : { args: ['t'], timeMs: 5000 },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, ...(quantum ? {} : { processes: WASI_PROC_V3_PROCESSES_V1 }), program, ...limits },
    })
    expect(output).toMatchObject({ exitCode: 0 })
    stores.push(cas)
    all.push(output as unknown as { stdout: string; commands: unknown })
  }
  expect(all[1]!.stdout).toBe(all[0]!.stdout)
  return all.map(({ stdout, commands }) => ({ stdout, commands }))
}
const chmodAt = (at: number, length: number, mode: number) => `(call $chmod (i32.const 3) (i32.const ${at}) (i32.const ${length}) (i32.const ${mode}))`
const chmod = (at: number, length: number, mode: number) => code(chmodAt(at, length, mode))

it('stages the mode alone of a file that the run did not write', async () => {
  // 0444 is what /ro has; /rw cannot be opened to write (2) while it is 0555
  const wasm = assemble(`${chmod(100, 6, 0o444)} ${chmod(110, 6, 0o555)} ${code(open(110, 6, 0, WRITE))} ${chmod(110, 6, 0o755)} ${code(open(110, 6, 0, WRITE))}`, 'chmod')
  const one = { stdout: '00200', commands: [{ command: 'chmod', arguments: { path: '/rw', mode: 0o755 } }] }
  expect(await bothKinds(wasm)).toEqual([one, one])
})

it('writes a file with the mode it has or gets, and keeps one of /tmp from writing', async () => {
  // /rw gets 0600, is cut and written; /tmp/f, made and set to 0400, is not opened to write; there is no /mnt/r
  const wasm = assemble(`${chmod(110, 6, 0o600)} ${code(open(110, 6, TRUNC, WRITE))} ${code('(call $put)')} ${code('(call $close (i32.load (i32.const 32)))')}
    ${code(open(120, 5, CREAT, WRITE))} ${chmod(120, 5, 0o400)} ${code(open(120, 5, 0, WRITE))}
    (if (i32.ne (call $chmod (i32.const 3) (i32.const 110) (i32.const 5) (i32.const 420)) (i32.const 44)) (then (unreachable)))
    (if (i32.ne (call $chmod (i32.const 3) (i32.const 110) (i32.const 6) (i32.const 512)) (i32.const 28)) (then (unreachable)))`, 'chmod')
  const one = { stdout: '0000002', commands: [{ command: 'writeFile', arguments: { path: '/rw', base64: 'bQ==', mode: 0o600 } }] }
  expect(await bothKinds(wasm)).toEqual([one, one])
})

it('has a file newer than what was built from it before, and the time a program sets', async () => {
  // /rw is read, /tmp/f made, then /rw written: its time is the later one. Then /ro gets 5 s and 7 ns
  const wasm = assemble(`${code(open(110, 6, 0, READ))} ${code(open(120, 5, CREAT, WRITE))}
    ${code(open(110, 6, 0, WRITE))} ${code('(call $put)')} ${code('(call $close (i32.load (i32.const 32)))')}
    ${code(stat(110, 6, 200))} ${code(stat(120, 5, 264))} (call $code (i64.gt_u (i64.load (i32.const 248)) (i64.load (i32.const 312))))
    ${code('(call $times (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 6) (i64.const 0) (i64.const 5000000007) (i32.const 4))')}
    ${code(stat(100, 6, 200))} (call $code (i64.eq (i64.load (i32.const 248)) (i64.const 5000000007)))
    ${code('(i32.eq (call $times (i32.const 3) (i32.const 0) (i32.const 100) (i32.const 6) (i64.const 0) (i64.const 0) (i32.const 12)) (i32.const 28))')}`, 'chmod')
  const [one, job] = await bothKinds(wasm)
  expect(one!.stdout).toBe('000000010011')
  for (const { commands } of [one!, job!]) {
    expect(commands).toMatchObject([
      { command: 'writeFile', arguments: { path: '/rw' } },
      { command: 'utimes', arguments: { times: { '/ro': '5000000007', '/rw': expect.stringMatching(/^50000[0-9]{5}$/u) } } },
    ])
  }
})

it('puts files and directories by the hundred on the drive with their own modes and times, as a program that unpacks an archive does', async () => {
  // /t/f000 to /t/f699 get 0755 and 5 s and as many nanoseconds, /t/d000 to /t/d069 those times
  const digits = [[139, 1], [138, 10], [137, 100]].map(([at, unit]) => `(i32.store8 (i32.const ${at}) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $i) (i32.const ${unit})) (i32.const 10))))`).join(' ')
  const fine = (call: string) => `(if ${call} (then (unreachable)))`, dir = `(call $mkdir (i32.const 3) (i32.const 130) (i32.const 10))`
  const time = '(call $times (i32.const 3) (i32.const 0) (i32.const 130) (i32.const 10) (i64.const 0) (i64.add (i64.const 5000000000) (i64.extend_i32_u (local.get $i))) (i32.const 4))'
  const each = (kind: string, count: number, body: string) => `(i32.store8 (i32.const 136) (i32.const ${kind.charCodeAt(0)})) (local.set $i (i32.const 0))
    (loop $l ${digits} ${body} (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))`
  const wasm = assemble(`(local $i i32) ${fine('(call $mkdir (i32.const 3) (i32.const 130) (i32.const 5))')} ${each('d', 70, fine(dir))}
    ${each('f', 700, `${fine(open(130, 10, CREAT, WRITE))} ${fine('(call $close (i32.load (i32.const 32)))')} ${fine(time)} ${fine(chmodAt(130, 10, 0o755))}`)}
    ${each('d', 70, fine(time))}`, 'chmod', `(import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32))) (data (i32.const 130) "mnt/t/")`)
  // A path, its mode and its time count one each for what a step may change
  const stores: ContentAddressedStore[] = [], runs = await bothKinds(wasm, stores, { paths: 2500 })
  const name = (kind: string, i: number) => kind + String(i).padStart(3, '0'), at = (i: number) => String(5_000_000_000 + i)
  for (const [i, { commands }] of runs.entries()) {
    const cas = stores[i]!, staged = commands as { command: string; arguments: Record<string, string> }[]
    const read = async (ref: unknown) => JSON.parse(decodeUtf8((await readBlobDag(cas, parseCasRef(ref as string), 'public'))!)) as { files: unknown[]; times: unknown[] }
    expect(staged.filter(c => c.command !== 'mkdir').map(c => [c.command, c.arguments.path])).toEqual([['writeTree', '/t'], ['utimes', '/t']])
    const { files } = await read(contentListText((await cas.get(parseCasRef(staged.find(c => c.command === 'writeTree')!.arguments.tree!), 'public'))!))
    expect(files).toEqual(Array.from({ length: 700 }, (_, i) => [name('f', i), expect.any(String), 0, 0o755, at(i)]))
    expect((await read(staged.at(-1)!.arguments.list)).times).toEqual(Array.from({ length: 70 }, (_, i) => [name('d', i), at(i)]))
  }
})

it('keeps the mode and time of a file that is not on the drive yet from step to step, and those of /tmp', async () => {
  const wait = '(local.set $i (i32.const 0)) (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 300))))'
  const time = (at: number, length: number, sec: number) => code(`(call $times (i32.const 3) (i32.const 0) (i32.const ${at}) (i32.const ${length}) (i64.const 0) (i64.const ${sec}) (i32.const 4))`)
  // /rw is cut, gets 0600 and is written after other steps; /tmp/f gets 0400 and a time
  const wasm = assemble(`(local $i i32) ${code(open(120, 5, CREAT, WRITE))} ${chmod(120, 5, 0o400)} ${time(120, 5, 77)}
    ${code(open(110, 6, TRUNC, WRITE))} ${chmod(110, 6, 0o600)} ${wait} ${code('(call $put)')} ${wait} ${code('(call $close (i32.load (i32.const 32)))')}
    ${wait} ${code(open(120, 5, 0, WRITE))} ${code(stat(120, 5, 200))} (call $code (i64.eq (i64.load (i32.const 248)) (i64.const 77)))`, 'chmod')
  const compiled = await compileWasmContinuation(wasm, { allowWasi: true, maxMemoryBytes: 1 << 20, stackMemoryBytes: 64 * 1024 })
  const run = async (quantumFuel: number, cold: boolean) => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), context = await drive(cas), steps: WasiProcV3QuantumOutput[] = []
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: await putWasmContinuationProgram(cas, compiled, 'public'), maxMemoryBytes: 1 << 20, maxFuel: 100_000_000 } as const
    for (let checkpointRoot: string | null = null; steps.length < 500;) {
      if (cold) clearWarmContinuationInstances()
      const { output } = await executeWasiProcV3({ cas, partition: 'public', context, descriptor, inputs: { timeMs: 5, quantum: { entry: '_start', quantumFuel, checkpointRoot } } })
      const step = output as unknown as WasiProcV3QuantumOutput
      steps.push(step)
      if (step.status !== 'suspended') break
      checkpointRoot = step.checkpointRoot!
    }
    return steps
  }
  const [whole] = await run(1_000_000, false), cut = await run(500, false)
  expect(whole).toMatchObject({ exitCode: 0, stdout: '0000000201', commands: [{ command: 'writeFile', arguments: { path: '/rw', base64: 'bQ==', mode: 0o600 } }] })
  expect(cut.length).toBeGreaterThan(3)
  expect([cut.at(-1)!.stdout, cut.at(-1)!.cumulativeFuelUsed, cut.flatMap(({ commands }) => commands ?? [])]).toEqual([whole!.stdout, whole!.cumulativeFuelUsed, whole!.commands])
  expect(await run(500, true)).toEqual(cut)
})

it('says the mode of a file of an earlier step without its content', async () => {
  // A module that exports `_start`, and a file that is none, both in /tmp and written before the steps between
  const module = [0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 3, 2, 1, 0, 7, 10, 1, 6, 95, 115, 116, 97, 114, 116, 0, 0, 10, 4, 1, 2, 0, 11]
  const data = module.map(b => `\\${b.toString(16).padStart(2, '0')}`).join('')
  const wait = '(local.set $i (i32.const 0)) (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 300))))'
  const mode = (length: number) => `${code(`(call $mode (i32.const 3) (i32.const 1) (i32.const 120) (i32.const ${length}) (i32.const 200))`)} ${[6, 3, 0].map(bit => `(call $code (i32.and (i32.shr_u (i32.load (i32.const 264)) (i32.const ${bit})) (i32.const 7)))`).join('')}`
  const wasm = assemble(`(local $i i32) ${code(open(120, 5, CREAT, WRITE))} ${code('(call $put)')} ${code('(call $close (i32.load (i32.const 32)))')}
    ${code(open(120, 6, CREAT, WRITE))} (i32.store (i32.const 16) (i32.const 400)) (i32.store (i32.const 20) (i32.const ${module.length}))
    ${code('(call $write (i32.load (i32.const 32)) (i32.const 16) (i32.const 1) (i32.const 24))')} ${code('(call $close (i32.load (i32.const 32)))')}
    ${wait} ${mode(5)} ${mode(6)}`, 'chmod', `(import "wasi_ext" "path_stat" (func $mode (param i32 i32 i32 i32 i32) (result i32))) (data (i32.const 125) "p") (data (i32.const 400) "${data}")`)
  const compiled = await compileWasmContinuation(wasm, { allowWasi: true, maxMemoryBytes: 1 << 20, stackMemoryBytes: 64 * 1024 })
  const written = await Promise.all([utf8('m'), Uint8Array.from(module)].map(async bytes => (await putBlobDag(new ContentAddressedStore({ store: new MemoryBytesStore() }), bytes, 'public')).hash))
  const store = new MemoryBytesStore(), asked: string[] = []
  const seen = new Proxy(store, { get: (of, name) => name === 'get' ? (key: string) => { asked.push(key); return of.get(key) } : typeof Reflect.get(of, name) === 'function' ? (Reflect.get(of, name) as () => unknown).bind(of) : Reflect.get(of, name) })
  const program = await putWasmContinuationProgram(new ContentAddressedStore({ store }), compiled, 'public'), context = await drive(new ContentAddressedStore({ store }))
  let output!: WasiProcV3QuantumOutput, steps = 0
  for (let checkpointRoot: string | null = null; ; steps++) {
    clearWarmContinuationInstances()
    // Each step on another device, which has nothing in memory
    const result = await executeWasiProcV3({ cas: new ContentAddressedStore({ store: seen }), partition: 'public', context, inputs: { timeMs: 5, quantum: { entry: '_start', quantumFuel: 700, checkpointRoot } },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 1 << 20, maxFuel: 100_000_000 } })
    output = result.output as unknown as WasiProcV3QuantumOutput
    if (output.status !== 'suspended') break
    checkpointRoot = output.checkpointRoot!
  }
  expect(output).toMatchObject({ status: 'exited', exitCode: 0, stdout: '000000' + '0644' + '0755' })
  expect(steps).toBeGreaterThan(2)
  expect(written.filter(hash => asked.some(key => key.includes(hash)))).toEqual([])
})
