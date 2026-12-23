// A run that reads more drive paths than a read set holds names the drive instead, and is recorded
// like any other: `grep -r` over a project of a thousand files is everyday use, and up to 0.3.5 it had
// no outcome, which stopped the domain. Listings, output and writes past a limit have an outcome too.
import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { JSON_VALUE_LIMITS, type JsonValue } from '@chronolog/protocol'
import { DerivationTable } from './derivation-table.js'
import type { DeriveView } from './derive-bridge.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { putWasiProcV3Descriptor, storedWasiProcV3Reads, validateWasiProcV3Reads, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

/** The file names the programs count through: aaa, baa, … */
const name = (i: number): string => String.fromCharCode(97 + i % 26, 97 + Math.floor(i / 26) % 26, 97 + Math.floor(i / 676))
const WASI = `(import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_readdir" (func $readdir (param i32 i32 i32 i64 i32) (result i32)))`
const QUERY = '(import "chronolog_proc" "log_query" (func $query (param i32 i32 i32 i32 i32 i32) (result i32)))'
const program = (body: string, imports = WASI): Uint8Array => wat(`(module ${imports} (memory (export "memory") 4 64)
  (data (i32.const 160) "meta") (data (i32.const 192) "null") (data (i32.const 2048) "/mnt/a/b/c/")
  (func $name (param $i i32)
    (i32.store8 (i32.const 2059) (i32.add (i32.const 97) (i32.rem_u (local.get $i) (i32.const 26))))
    (i32.store8 (i32.const 2060) (i32.add (i32.const 97) (i32.rem_u (i32.div_u (local.get $i) (i32.const 26)) (i32.const 26))))
    (i32.store8 (i32.const 2061) (i32.add (i32.const 97) (i32.div_u (local.get $i) (i32.const 676)))))
  (func (export "_start") (local $i i32) ${body}))`)
const times = (n: number, body: string): string =>
  `(loop $l (call $name (local.get $i)) ${body} (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${n}))))`
const must = (call: string): string => `(if ${call} (then (unreachable)))`
const open = (length: number, flags: number, rights: number): string =>
  `(call $open (i32.const 3) (i32.const 0) (i32.const 2048) (i32.const ${length}) (i32.const ${flags}) (i64.const ${rights}) (i64.const 0) (i32.const 0) (i32.const 8))`
const print = (n: number, bytes: number): string =>
  `(i32.store (i32.const 0) (i32.const 4096)) (i32.store (i32.const 4) (i32.const ${bytes})) ${times(n, must('(call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12))'))}`

const READ_1000 = times(1000, `${must(open(14, 0, 2))} (drop (call $close (i32.load (i32.const 8))))`)
const files = (n: number, changed?: number): Record<string, Uint8Array> =>
  Object.fromEntries(Array.from({ length: n }, (_, i) => [`/a/b/c/${name(i)}`, utf8(i === changed ? 'y' : 'x')]))

it.each([['succeeds', READ_1000, 0], ['crashes', `${READ_1000} (unreachable)`, 'wasi:trapped']] as const)(
  'a run that reads a thousand files and %s is recorded, and taken where the drive is the same', async (_name, body, outcome) => {
    const d = await device()
    const fn = await d.describeProgram(program(body))
    const drive = await d.drive(files(1000)), changed = await d.drive(files(1000, 500))
    // The same drive, asked in another context
    const again = { ...drive as object, accounts: [] } as JsonValue

    const cold = await d.table(fn)(changed)
    expect(cold).toMatchObject({ outcome, ran: true })
    const warm = d.table(fn)
    const first = await warm(drive)
    expect(first).toMatchObject({ outcome, ran: true })
    const { treeRoot } = (drive as { drive: { treeRoot: string } }).drive
    expect(first.known.reads).toEqual({ drive: treeRoot.slice('cas:sha256-'.length), log: [], pure: false })
    if (outcome === 0) expect(first.described).toBe(null)
    expect(await warm(again)).toMatchObject({ outcome, ran: false })
    expect(await warm(changed)).toMatchObject({ outcome, ran: true })

    const claims = [await d.claim(first.known.output, first.known.reads)]
    expect(await d.table(fn, claims)(again)).toMatchObject({ outcome, ran: false, known: { basis: 'claimed' } })
    expect(await d.table(fn, claims)(changed)).toMatchObject({ outcome, ran: true })
  })

it('the queries and accounts of such a run still have to answer the same', async () => {
  const d = await device()
  const fn = await d.describeProgram(program(`${READ_1000} (drop (call $query (i32.const 160) (i32.const 4) (i32.const 192) (i32.const 4) (i32.const 4096) (i32.const 64)))`, WASI + QUERY), undefined, true)
  const drive = await d.drive(files(1000))
  const view = (meta: JsonValue): DeriveView => ({ topics: { meta }, imports: {} })
  const warm = d.table(fn)
  const first = await warm(drive, view(1))
  expect(first).toMatchObject({ outcome: 0, ran: true, known: { reads: { drive: expect.any(String) as string, log: [{ topic: 'meta' }] } } })
  expect(await warm(drive, view(1))).toMatchObject({ ran: false })
  expect(await warm(drive, view(2))).toMatchObject({ ran: true })
  const claims = [await d.claim(first.known.output, first.known.reads)]
  expect(await d.table(fn, claims)(drive, view(1))).toMatchObject({ ran: false })
  expect(await d.table(fn, claims)(drive, view(2))).toMatchObject({ ran: true })
})

it('a read set keeps its form while it fits; queries alone past the limit hold for no other context', async () => {
  const d = await device()
  const context = await d.drive({})
  const small = { entries: { '/a': null }, dirs: {}, log: [], pure: false }
  expect(storedWasiProcV3Reads(small, context)).toBe(small)
  const log = Array.from({ length: 250 }, (_, i) => ({ topic: 't', query: `${i}${'q'.repeat(400)}`, answer: '0'.repeat(64) }))
  const stored = storedWasiProcV3Reads({ ...small, log }, context)
  expect(stored).toEqual({ pure: false })
  expect(await validateWasiProcV3Reads(d.cas, 'public', context, stored)).toBe(false)
  // Never both forms: 0.3.5 would check the entries alone
  const { treeRoot } = (context as { drive: { treeRoot: string } }).drive
  const drive = treeRoot.slice('cas:sha256-'.length)
  expect(await validateWasiProcV3Reads(d.cas, 'public', context, { drive, log: [], pure: false })).toBe(true)
  expect(await validateWasiProcV3Reads(d.cas, 'public', context, { ...small, drive })).toBe(false)
  expect(await validateWasiProcV3Reads(d.cas, 'public', {}, { drive, log: [], pure: false })).toBe(false)
  expect(await validateWasiProcV3Reads(d.cas, 'public', {}, { drive: null, log: [], pure: false })).toBe(true)
})

it.each([
  ['a listing of 10,000 names', `${must(open(10, 2, 16384))} ${must('(call $readdir (i32.load (i32.const 8)) (i32.const 4096) (i32.const 65536) (i64.const 0) (i32.const 12))')}`, 0, 0],
  ['3 MB of output', print(30, 100_000), 0, 0],
  ['9 MB of output', print(90, 100_000), 'wasi:output_too_large', 0],
  ['1,000 new files', `(i32.store (i32.const 0) (i32.const 2048)) (i32.store (i32.const 4) (i32.const 1)) ${times(1000, `(i32.store8 (i32.const 2061) (i32.add (i32.const 65) (i32.div_u (local.get $i) (i32.const 676))))
    ${must(open(14, 1, 66))} ${must('(call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12))')} (drop (call $close (i32.load (i32.const 8))))`)}`, 'wasi:output_too_large', 0],
] as const)('%s has an outcome, in a one-shot run and in a resident process', async (_name, body, oneShot, resident) => {
  const d = await device()
  const bytes = program(body), context = await d.drive({ ...files(10_000), '/a/b/c': null })
  expect(await d.table(await d.describeProgram(bytes))(context)).toMatchObject({ outcome: oneShot })
  const compiled = await compileWasmContinuation(bytes, { maxMemoryBytes: 8 << 20, stackMemoryBytes: 64 * 1024, allowWasi: true })
  const fn = await putWasiProcV3Descriptor(d.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: await putWasmContinuationProgram(d.cas, compiled, 'public'), maxFuel: 50_000_000, maxMemoryBytes: 8 << 20 })
  const table = new DerivationTable({ cas: d.cas, allowed: new Set([fn]), policy: { mode: 'execute' }, sandbox: { invoke: () => Promise.reject(new Error('no reducer runs here')) } })
  const request = { fn, inputs: { quantum: { entry: '_start' } }, context }
  await table.resolve(request)
  const output = table.known(request)!.output as { rejected?: string; exitCode?: number }
  expect(output.rejected ?? output.exitCode).toBe(resident)
})

it('a query answered with as large a value as a topic may hold is recorded', async () => {
  const d = await device()
  const fn = await d.describeProgram(program('(drop (call $query (i32.const 160) (i32.const 4) (i32.const 192) (i32.const 4) (i32.const 4096) (i32.const 64)))', QUERY), undefined, true)
  const meta = new Array<JsonValue>(JSON_VALUE_LIMITS.maxNodes - 1).fill(0)
  expect(await d.table(fn)({}, { topics: { meta }, imports: {} })).toMatchObject({ outcome: 0 })
})

it('a query of 100,000 characters is recorded, for its own context', async () => {
  const d = await device()
  const fn = await d.describeProgram(program(`(memory.fill (i32.const 4096) (i32.const 97) (i32.const 100000)) (i32.store8 (i32.const 4096) (i32.const 34)) (i32.store8 (i32.const 104095) (i32.const 34))
    (drop (call $query (i32.const 160) (i32.const 4) (i32.const 4096) (i32.const 100000) (i32.const 110000) (i32.const 64)))`, QUERY), undefined, true)
  expect(await d.table(fn)({}, { topics: { meta: 1 }, imports: {} })).toMatchObject({ outcome: 0, known: { reads: { pure: false } } })
})
