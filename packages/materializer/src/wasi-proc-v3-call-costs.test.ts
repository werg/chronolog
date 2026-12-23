// What a file call costs is known from what the program passes, and paid before the call does anything:
// one that asks for more than the fuel left ends the run at once, however long it would have taken.
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { casRef } from '@chronolog/records'
import { utf8 } from '@chronolog/canonical'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

const MiB = 2 ** 20, MEMORY = 32 * MiB, FAULT = 21, FBIG = 22, LIST = 8 * MiB
const call = (name: string, params: string) => `(import "wasi_snapshot_preview1" "${name}" (func $${name} (param ${params}) (result i32)))`
/** Opens `/mnt/f` as descriptor 4, lists `count` buffers of `length` bytes at `base`, and exits with what `body` gives. */
const program = (body: string, [count, length, base]: readonly [number, number, number] = [1, 16, 1024]): Uint8Array => wat(`(module
  ${call('path_open', 'i32 i32 i32 i32 i32 i64 i64 i32 i32')} ${call('fd_read', 'i32 i32 i32 i32')} ${call('fd_pread', 'i32 i32 i32 i64 i32')}
  ${call('fd_write', 'i32 i32 i32 i32')} ${call('fd_pwrite', 'i32 i32 i32 i64 i32')} ${call('fd_tell', 'i32 i32')} ${call('random_get', 'i32 i32')} ${call('poll_oneoff', 'i32 i32 i32 i32')} ${call('fd_filestat_set_size', 'i32 i64')}
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") ${MEMORY / 65536} ${MEMORY / 65536}) (data (i32.const 64) "/mnt/f")
  (func $spin (local $i i32) (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 100)))))
  (func (export "_start") (local $i i32)
    (if (call $path_open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 6) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 8)) (then (call $exit (i32.const 99))))
    (loop $l
      (i32.store (i32.add (i32.const ${LIST}) (i32.mul (local.get $i) (i32.const 8))) (i32.const ${base}))
      (i32.store offset=4 (i32.add (i32.const ${LIST}) (i32.mul (local.get $i) (i32.const 8))) (i32.const ${length}))
      (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))
    (call $exit ${body})))`)

interface Output { readonly rejected?: string; readonly exitCode?: number; readonly stdout?: string; readonly cumulativeFuelUsed?: string }
type Device = Awaited<ReturnType<typeof device>>
/** The program's outcome in a one-shot run and in a resident process's step. */
async function both({ cas }: Device, bytes: Uint8Array, context: JsonValue, maxFuel = 50_000_000) {
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel }
  const resident = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { maxMemoryBytes: MEMORY, stackMemoryBytes: 65536, allowWasi: true }), 'public')
  const once = await executeWasiProcV3({ cas, partition: 'public', context, inputs: { stdin: 'typed' }, descriptor: { ...descriptor, program: casRef(await cas.put(bytes, [], 'public')) } })
  const step = await executeWasiProcV3({ cas, partition: 'public', context, inputs: { quantum: { entry: '_start', stdin: 'typed', maxFuel, quantumFuel: maxFuel } }, descriptor: { ...descriptor, program: resident } })
  return [once.output as Output, step.output as Output] as const
}
const outcomes = async (...args: Parameters<typeof both>) => (await both(...args)).map(({ rejected, exitCode }) => rejected ?? exitCode)
const OUT_OF_FUEL = ['wasi:fuel_exhausted', 'wasi:wasm_continuation_fuel_exhausted']

const list = (count: number) => `(i32.const ${LIST}) (i32.const ${count})`, OUT = '(i32.const 16)'
const CALLS = {
  fd_read: (count: number, fd = 4) => `(call $fd_read (i32.const ${fd}) ${list(count)} ${OUT})`,
  fd_pread: (count: number, fd = 4) => `(call $fd_pread (i32.const ${fd}) ${list(count)} (i64.const 0) ${OUT})`,
  fd_write: (count: number, fd = 4) => `(call $fd_write (i32.const ${fd}) ${list(count)} ${OUT})`,
  fd_pwrite: (count: number, fd = 4) => `(call $fd_pwrite (i32.const ${fd}) ${list(count)} (i64.const 0) ${OUT})`,
} as const
type Call = keyof typeof CALLS

describe.each(Object.keys(CALLS) as Call[])('%s', name => {
  const write = name.endsWith('write')

  it('pays for all it moves first, and moves nothing it cannot pay for', async () => {
    const d = await device(), context = await d.drive({ '/f': { size: 2 ** 52, pageRoot: await zeros(d) } })
    // 100,000 buffers over the same 16 MiB: 1.6 TB, 51,200,000 units
    expect(await outcomes(d, program(CALLS[name](100_000), [100_000, 16 * MiB, 0]), context)).toEqual(write ? [FBIG, FBIG] : OUT_OF_FUEL)
    expect(await outcomes(d, program(CALLS[name](2), [2, 2 * MiB, 0]), context)).toEqual([0, 0])
    if (name === 'fd_write') expect(await outcomes(d, program(CALLS[name](100_000, 1), [100_000, 16 * MiB, 0]), context)).toEqual(OUT_OF_FUEL)
  })

  it('answers FAULT for a buffer that does not lie in memory, and moves nothing', async () => {
    const d = await device(), context = await d.drive({ '/f': new Uint8Array(100) }), at = MEMORY - 10
    // What was read or written shows in the file's position
    const tell = `(if (result i32) (i32.ne ${CALLS[name](2)} (i32.const ${FAULT})) (then (i32.const 98)) (else (call $fd_tell (i32.const 4) (i32.const 32)) (i32.add (i32.load (i32.const 32)))))`
    expect(await outcomes(d, program(tell, [2, 20, at]), context)).toEqual([0, 0])
    expect(await outcomes(d, program(CALLS[name](2), [2, 10, at]), context)).toEqual([0, 0])
    // Nor may the list itself lie elsewhere
    expect(await outcomes(d, program(CALLS[name](-1)), context)).toEqual([FAULT, FAULT])
  })

  it('costs nothing more for up to 16 buffers, and 100 units for each one after them', async () => {
    const d = await device(), context = await d.drive({ '/f': new Uint8Array(100) })
    const cost = async (count: number) => Number((await both(d, program(CALLS[name](count), [1000, 0, 0]), context))[1].cumulativeFuelUsed)
    const one = await cost(1)
    expect([await cost(16), await cost(17), await cost(1000)]).toEqual([one, one + 100, one + 98_400])
    expect(await outcomes(d, program(CALLS[name](1000), [1000, 0, 0]), context, 100_000)).toEqual(OUT_OF_FUEL)
    expect(await outcomes(d, program(CALLS[name](16), [1000, 0, 0]), context, 100_000)).toEqual([0, 0])
  })
})

/** A page tree that is one hole of 4 PiB. */
const zeros = async ({ cas }: Device) => casRef(await cas.put(utf8(JSON.stringify({ byteLength: 2 ** 52, depth: 6, pageSize: 65536, treeRoot: null, v: 1 })), [], 'public'))

it('standard input and output keep to the same rules', async () => {
  const d = await device(), context = await d.drive({ '/f': new Uint8Array(1) })
  for (const body of [CALLS.fd_read(1, 0), CALLS.fd_write(1, 1)]) expect(await outcomes(d, program(body, [1, 20, MEMORY - 4]), context)).toEqual([FAULT, FAULT])
  const echo = `(i32.add ${CALLS.fd_read(1, 0)} (block (result i32) (i32.store (i32.const ${LIST + 4}) (i32.load (i32.const 16))) ${CALLS.fd_write(1, 1)}))`
  for (const output of await both(d, program(echo), context)) expect(output).toMatchObject({ exitCode: 0, stdout: 'typed' })
})

it('random bytes and descriptors to wait for are paid for first', async () => {
  const d = await device(), context = await d.drive({ '/f': new Uint8Array(1) })
  const random = (bytes: number) => program(`(call $random_get (i32.const 0) (i32.const ${bytes}))`)
  expect(await outcomes(d, random(30 * MiB), context)).toEqual(OUT_OF_FUEL)
  expect(await outcomes(d, random(-1), context)).toEqual([FAULT, FAULT])
  expect(await outcomes(d, random(4096), context)).toEqual([0, 0])
  // Subscriptions of a type there is none of: each is answered at once
  const poll = (count: number) => program(`(block (result i32) (memory.fill (i32.const ${LIST}) (i32.const 9) (i32.const 65536)) (call $poll_oneoff ${`(i32.const ${LIST})`} (i32.const 65536) (i32.const ${count}) ${OUT}))`)
  expect(await outcomes(d, poll(16), context, 20_000)).toEqual([0, 0])
  expect(await outcomes(d, poll(1000), context, 20_000)).toEqual(OUT_OF_FUEL)
})

it('a call that costs more than a step of a process is carried out, and the step ends after it', async () => {
  const d = await device(), context = await d.drive({ '/f': new Uint8Array(1000).fill(7) }), maxFuel = 1_000_000
  // 64 KiB of random bytes, a read into 1000 buffers and 2 GiB more of a file: 203,200, 98,400 and 65,536 units
  const bytes = program(`(block (result i32) (drop (call $random_get (i32.const 65536) (i32.const 65536)))
    (call $spin) (drop ${CALLS.fd_read(1000)}) (call $spin) (drop (call $fd_filestat_set_size (i32.const 4) (i64.const 2147483648))) (call $spin)
    (i32.ne (i32.load (i32.const 16)) (i32.const 1000)))`, [1000, 1, 1024])
  const root = await putWasmContinuationProgram(d.cas, await compileWasmContinuation(bytes, { maxMemoryBytes: MEMORY, stackMemoryBytes: 65536, allowWasi: true }), 'public')
  const costs: number[] = []
  let checkpointRoot: string | undefined, used = 0
  for (let step = 0; step < 30; step++) {
    const { output } = await executeWasiProcV3({ cas: d.cas, partition: 'public', context, inputs: { quantum: { entry: '_start', maxFuel, quantumFuel: 50_000, ...(checkpointRoot !== undefined ? { checkpointRoot } : {}) } },
      descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: MEMORY, maxFuel, program: root } })
    const { status, exitCode, cumulativeFuelUsed, checkpointRoot: next } = output as Output & { status?: string; checkpointRoot?: string }
    costs.push(Number(cumulativeFuelUsed) - used)
    used = Number(cumulativeFuelUsed)
    checkpointRoot = next
    if (status === 'exited') { expect(exitCode).toBe(0); break }
  }
  // Each of the three is all of its step's work, counted in full
  for (const cost of [203_200, 98_400, 65_536]) expect(costs.filter(units => units >= cost && units < cost + 30_000)).toHaveLength(1)
}, 60_000)
