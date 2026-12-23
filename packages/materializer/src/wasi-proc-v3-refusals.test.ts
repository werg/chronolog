// What a program passes wrongly is answered or refused, and never stops the log it runs in.
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, ContentAddressedStore, MemoryBytesStore, parseCasRef, putBlobDag, readBlobDagSync, contentListText } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, putWasiImage, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_EXCEPTIONS_V1, WASI_PROC_V3_PROFILE, type ExecuteWasiProcV3Options } from './wasi-proc-v3.js'
import { MissingContentNodesError } from './sandbox-errors.js'
import { RepeatedQueries, TooManyQueriesError } from './repeated-queries.js'

const limits = { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 * 1024 }

function wat(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  const bytes = module.emitBinary()
  module.dispose()
  return bytes
}

const imports: Record<string, string> = {
  exit: '(import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))',
  write: '(import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))',
  open: '(import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))',
  close: '(import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))',
  random: '(import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))',
  query: '(import "chronolog_proc" "log_query" (func $query (param i32 i32 i32 i32 i32 i32) (result i32)))',
  sql: '(import "chronolog_proc" "sql_query" (func $sql (param i32 i32 i32 i32 i32 i32) (result i32)))',
  spawn: '(import "chronolog_proc" "spawn" (func $spawn (param i32 i32 i32 i32) (result i32)))',
  sha: '(import "chronolog_proc" "sha256" (func $sha (param i32 i32 i32) (result i32)))',
  posix: '(import "wasi_ext" "posix_spawn" (func $posix (param i32 i32 i32 i32 i32 i32 i32) (result i32)))',
  wait: '(import "wasi_ext" "waitpid" (func $wait (param i32 i32 i32) (result i32)))',
}
/** A program that makes `body`, with `data` at 64; the calls named in `body` are imported. */
const program = (body: string, data = '', memory = '(memory (export "memory") 1 64)'): Uint8Array =>
  wat(`(module ${Object.entries(imports).filter(([name]) => body.includes(`$${name} `)).map(([, text]) => text).join(' ')}
    ${memory} (data (i32.const 64) "${data.replaceAll('"', '\\22')}") (func (export "_start") ${body}))`)
/** A program whose exit code is what the call answers. */
const answer = (call: string, data = ''): Uint8Array => program(`(call $exit ${call})`, data)

/** Runs `/pkg/p` as a child, and exits as it did. */
const SPAWN = program(`(drop (call $spawn (i32.const 64) (i32.const 15) (i32.const 1024) (i32.const 4096)))
  (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 24)) (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))`, '{"package":"p"}')
const POSIX = program(`(call $exit (if (result i32) (call $posix (i32.const 64) (i32.const 6) (i32.const 71) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1024))
  (then (i32.const 99)) (else (drop (call $wait (i32.load (i32.const 1024)) (i32.const 1028) (i32.const 0))) (i32.shr_u (i32.load (i32.const 1028)) (i32.const 8)))))`, '/pkg/p\\00p\\00')

interface Way { readonly exceptions?: boolean; readonly resident?: boolean; readonly child?: boolean }
interface Output { readonly rejected?: string; readonly exitCode?: number; readonly stdout?: string; readonly commands?: { command: string; arguments: Record<string, JsonValue> }[] }

async function run(bytes: Uint8Array, way: Way = {}, options: Partial<ExecuteWasiProcV3Options> & { readonly maxFuel?: number } = {}) {
  const { maxFuel, ...given } = options
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const put = async (b: Uint8Array) => casRef((await putBlobDag(cas, b, 'public')).hash)
  const p = await put(bytes)
  const root = way.child === true ? (way.resident === true ? POSIX : SPAWN) : bytes
  const { output, reads } = await executeWasiProcV3({
    cas, partition: 'public', context: {}, inputs: way.resident === true ? { quantum: { entry: '_start' } } : {}, queryTopic: () => Promise.resolve({ value: null }),
    descriptor: {
      format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: maxFuel ?? 100_000_000, queriesLog: true, packages: { p },
      ...(way.exceptions === true ? { exceptions: WASI_PROC_V3_EXCEPTIONS_V1 } : {}),
      program: way.resident === true ? await putWasmContinuationProgram(cas, await compileWasmContinuation(root, { ...limits, allowWasi: true }), 'public') : root === bytes ? p : await put(root),
    }, ...given,
  })
  return { output: output as Output, reads, cas }
}

/** How a run ended, in a word: its code or refusal. */
async function ended(bytes: Uint8Array, way: Way): Promise<string | number> {
  const { output } = await run(bytes, way)
  if (output.rejected !== undefined) return output.rejected
  if (way.child !== true || way.resident === true) return output.exitCode!
  return Number(/"exitCode":(-?\d+)/u.exec(output.stdout!)![1])
}

type Ended = string | number
/** [what, program, how a one-shot run of it ends, and one that is a child, a resident process, a child of one] */
const cases: [string, () => Uint8Array, Ended, Ended, Ended][] = [
  ['a call that is right', () => answer('(call $random (i32.const 8) (i32.const 8))'), 0, 0, 0],
  ['a path that is no UTF-8', () => answer('(call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 6) (i32.const 1) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 8))', 'tmp/\\ff\\fe'), 25, 'wasi:run_failed', 'wasi:run_failed'],
  ['a result outside memory', () => answer('(call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 5) (i32.const 1) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const -2))', 'tmp/a'), 21, 'wasi:run_failed', 'wasi:run_failed'],
  ['a list of buffers outside memory', () => answer('(call $write (i32.const 1) (i32.const -4) (i32.const 1) (i32.const 8))'), 21, 'wasi:run_failed', 'wasi:run_failed'],
  ['a buffer outside memory', () => answer('(block (result i32) (i32.store (i32.const 0) (i32.const -8)) (i32.store (i32.const 4) (i32.const 4)) (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))'), 21, 0, 0],
  ['a query that is no JSON', () => answer('(call $query (i32.const 64) (i32.const 3) (i32.const 67) (i32.const 3) (i32.const 1024) (i32.const 64))', 'vfs{x}'), -2, 'wasi:module_rejected', 'wasi:module_rejected'],
  ['a query no log can record', () => answer(`(call $query (i32.const 64) (i32.const 3) (i32.const 67) (i32.const 80) (i32.const 1024) (i32.const 64))`, `vfs${'['.repeat(40)}${']'.repeat(40)}`), -2, 'wasi:module_rejected', 'wasi:module_rejected'],
  ['a query of 100,000 levels', () => program(`(memory.fill (i32.const 4096) (i32.const 91) (i32.const 100000)) (memory.fill (i32.const 104096) (i32.const 93) (i32.const 100000))
    (call $exit (call $query (i32.const 64) (i32.const 3) (i32.const 4096) (i32.const 200000) (i32.const 1024) (i32.const 64)))`, 'vfs', '(memory (export "memory") 8 64)'), -2, 'wasi:module_rejected', 'wasi:module_rejected'],
  ['SQL that is no text', () => answer('(call $sql (i32.const 0) (i32.const 0) (i32.const 64) (i32.const 22) (i32.const 1024) (i32.const 64))', '{"sql":{"toString":1}}'), -2, 'wasi:module_rejected', 'wasi:module_rejected'],
  ['a child asked for with null', () => answer('(call $spawn (i32.const 64) (i32.const 4) (i32.const 1024) (i32.const 64))', 'null'), -2, 'wasi:module_rejected', 'wasi:module_rejected'],
  ['a child whose input is no base64', () => answer('(call $spawn (i32.const 64) (i32.const 36) (i32.const 1024) (i32.const 64))', '{"package":"p","stdinBase64":"!!!!"}'), -2, 'wasi:module_rejected', 'wasi:module_rejected'],
  ['half a character to a child', () => answer('(call $spawn (i32.const 64) (i32.const 34) (i32.const 1024) (i32.const 64))', '{"package":"p","args":["\\5cud800"]}'), -2, 'wasi:module_rejected', 'wasi:module_rejected'],
  ['a segment outside memory', () => wat('(module (memory (export "memory") 1 1) (data (i32.const 65535) "abc") (func (export "_start")))'), 'wasi:trapped', 'wasi:wasm_continuation_guest_trap', 'wasi:wasm_continuation_guest_trap'],
  ['a call nobody has', () => wat('(module (import "wasi_snapshot_preview1" "nothing" (func $n)) (memory (export "memory") 1 1) (func (export "_start")))'), 'wasi:module_rejected', 'wasi:module_rejected', 'wasi:module_rejected'],
  ['a call of another type, made', () => wat('(module (import "wasi_snapshot_preview1" "fd_close" (func $c (param i64) (result i32))) (memory (export "memory") 1 1) (func (export "_start") (drop (call $c (i64.const 9)))))'), 'wasi:module_rejected', 'wasi:module_rejected', 'wasi:module_rejected'],
  ['a call of another type, never made', () => wat('(module (import "wasi_snapshot_preview1" "fd_close" (func $c (param i64) (result i32))) (memory (export "memory") 1 1) (func (export "_start")))'), 'wasi:module_rejected', 'wasi:module_rejected', 'wasi:module_rejected'],
  ['a call that leaves out its answer', () => wat('(module (import "wasi_snapshot_preview1" "fd_close" (func $c (param i32))) (memory (export "memory") 1 1) (func (export "_start")))'), 'wasi:module_rejected', 'wasi:module_rejected', 'wasi:module_rejected'],
  ['no memory to answer into', () => program('(drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))', '', '(memory 1 64)'), 'wasi:module_rejected', 0, 'wasi:run_failed'],
  ['a start function that takes an i64', () => wat('(module (memory (export "memory") 1 1) (func (export "_start") (param i64)))'), 'wasi:module_rejected', 'wasi:run_failed', 'wasi:module_rejected'],
]

describe('what a program passes wrongly', () => {
  it.each(cases)('%s', async (_what, make, oneShot, resident, residentChild) => {
    const bytes = make()
    for (const exceptions of [false, true]) {
      expect([await ended(bytes, { exceptions }), await ended(bytes, { exceptions, child: true })]).toEqual([oneShot, oneShot])
    }
    expect([await ended(bytes, { resident: true }), await ended(bytes, { resident: true, child: true })]).toEqual([resident, residentChild])
  })

  it('refuses a program with a start section, which would run before it is metered', async () => {
    const bytes = wat('(module (func $s) (start $s) (memory (export "memory") 1 1) (func (export "_start")))')
    for (const way of [{}, { exceptions: true }]) {
      expect([await ended(bytes, way), await ended(bytes, { ...way, child: true })]).toEqual(['wasi:module_rejected', 'wasi:module_rejected'])
    }
  })

  it('refuses inputs that have no bytes', async () => {
    const nothing = program('')
    for (const inputs of [{ args: ['\ud800'] }, { stdinBase64: '!!!!' }, { env: { A: '\udc00' } }]) {
      expect((await run(nothing, {}, { inputs })).output).toEqual({ rejected: 'wasi:invalid_input' })
    }
    expect((await run(nothing, {}, { inputs: { args: ['\u{1f600}'], stdinBase64: 'AAAA' } })).output).toMatchObject({ exitCode: 0 })
  })

  it('refuses a run whose image is none', async () => {
    const nothing = program(''), cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const put = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
    const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: limits.maxMemoryBytes, maxFuel: 1_000_000, program: await put(nothing) } as const
    const resident = await putWasmContinuationProgram(cas, await compileWasmContinuation(nothing, { ...limits, allowWasi: true }), 'public')
    for (const [program, inputs] of [[descriptor.program, {}], [resident, { quantum: { entry: '_start' } }]] as const) {
      const execute = (image: string) => executeWasiProcV3({ cas, partition: 'public', context: {}, inputs, descriptor: { ...descriptor, program, image } })
      for (const image of [await put(nothing), await put(new TextEncoder().encode('{"format":"chronolog-wasi-image/v1"}'))]) {
        expect((await execute(image)).output).toEqual({ rejected: 'wasi:module_rejected' })
      }
      // An image this device does not hold is fetched, not refused
      await expect(execute(casRef('0'.repeat(64)))).rejects.toThrow(MissingContentNodesError)
      expect((await execute(await putWasiImage(cas, {}, 'public'))).output).toMatchObject({ exitCode: 0 })
    }
  })

  it('never makes an outcome of a device that fails', async () => {
    const asks = answer('(call $query (i32.const 64) (i32.const 3) (i32.const 0) (i32.const 0) (i32.const 1024) (i32.const 64))', 'vfs')
    await expect(run(asks, {}, { queryTopic: () => Promise.reject(new TypeError('the store failed')) })).rejects.toThrow('the store failed')
  })
})

/** Asks `sql_query` for row 0, 1, … `count - 1` and exits with how many answers had 9 bytes or more; `next` is the row asked after row `$i`. */
const rows = (count: number, next = '(i32.add (local.get $i) (i32.const 1))'): Uint8Array => program(`(local $i i32) (local $n i32) (local $left i32)
  (local.set $left (i32.const ${count}))
  (loop $l
    ${[0, 1, 2, 3].map(d => `(i32.store8 (i32.const ${64 + 14 - d}) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $i) (i32.const ${10 ** d})) (i32.const 10))))`).join(' ')}
    (local.set $n (i32.add (local.get $n) (i32.ge_s (call $sql (i32.const 0) (i32.const 0) (i32.const 64) (i32.const 17) (i32.const 1024) (i32.const 256)) (i32.const 9))))
    (local.set $i ${next})
    (br_if $l (local.tee $left (i32.sub (local.get $left) (i32.const 1)))))
  (call $exit (local.get $n))`, '{"sql":"row0000"}')

const rowOf = (query: JsonValue): string => (query as { arguments: { sql: string } }).arguments.sql

describe('a program that asks the log often', () => {
  it('starts again a few times, not once for each question, and records the same', async () => {
    const asked: string[] = []
    const queryTopic = (_topic: string, query: JsonValue) => { asked.push(rowOf(query)); return Promise.resolve({ value: `answer ${rowOf(query)}` }) }
    const ahead = await run(rows(250), {}, { queryTopic })
    expect(ahead.output.exitCode).toBe(250)
    expect(asked).toEqual([...new Set(asked)])
    // An observed run goes on past no question: one start for each
    const plain = await run(rows(250), {}, { queryTopic, observer: {} })
    expect({ output: ahead.output, reads: ahead.reads }).toEqual({ output: plain.output, reads: plain.reads })
  })

  it('may ask for more than 255 rows', async () => {
    const queryTopic = (_topic: string, query: JsonValue) => Promise.resolve({ value: rowOf(query) })
    const { output, reads } = await run(rows(600), {}, { queryTopic })
    expect(output.exitCode).toBe(600)
    expect(reads.log).toHaveLength(600)
  })

  it('reads only what it asked, where each question depends on the answer before', async () => {
    // The answer names the next row: {"ok":true,"value":"NNNN"} has its digits at 1024 + 20
    const next = [0, 1, 2, 3].map(d => `(i32.mul (i32.const ${10 ** (3 - d)}) (i32.sub (i32.load8_u (i32.const ${1024 + 20 + d})) (i32.const 48)))`)
      .reduce((a, b) => `(i32.add ${a} ${b})`)
    const queryTopic = (_topic: string, query: JsonValue) => {
      const row = Number(rowOf(query).slice(3))
      // Rows the run never comes to: asked ahead of it, and nobody's failure
      if (row % 7 !== 0) return Promise.reject(new Error(`no row ${row}`))
      return Promise.resolve({ value: String(row + 7).padStart(4, '0') })
    }
    const { output, reads } = await run(rows(40, next), {}, { queryTopic })
    expect(output.exitCode).toBe(40)
    expect(reads.log.map(r => rowOf(r.query))).toEqual(Array.from({ length: 40 }, (_, i) => `row${String(i * 7).padStart(4, '0')}`))
  })

  /** Asks one row; whatever its answer is not `{"ok":true,"value":"yes"…` leads to `otherwise`. */
  const unlessYes = (otherwise: string): Uint8Array => program(`(local $i i32) (drop (call $sql (i32.const 0) (i32.const 0) (i32.const 64) (i32.const 17) (i32.const 1024) (i32.const 256)))
    (if (i32.ne (i32.load8_u (i32.const 1044)) (i32.const 121)) (then ${otherwise})) (call $exit (i32.const 7))`, '{"sql":"row0000"}')
  const yes = (_topic: string, _query: JsonValue) => Promise.resolve({ value: 'yes' })
  const other = '(i32.store8 (i32.const 78) (i32.const 57)) (drop (call $sql (i32.const 0) (i32.const 0) (i32.const 64) (i32.const 17) (i32.const 1024) (i32.const 256)))'

  it.each([
    ['loops for ever', '(loop $f (br $f))'],
    ['traps', '(unreachable)'],
    ['writes a file', '(drop (call $open (i32.const 3) (i32.const 0) (i32.const 90) (i32.const 5) (i32.const 1) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 8)))'],
    ['starts another program', '(drop (call $spawn (i32.const 64) (i32.const 15) (i32.const 1024) (i32.const 4096)))'],
    ['asks what fails', other],
  ])('keeps nothing of an attempt that %s on an answer it made up', async (_what, otherwise) => {
    const queryTopic = (_topic: string, query: JsonValue) => rowOf(query) === 'row0000' ? yes('', null) : Promise.reject(new Error('not for you'))
    const bytes = unlessYes(otherwise)
    const started = performance.now()
    // As much fuel as takes minutes to use up
    const ahead = await run(bytes, {}, { queryTopic, maxFuel: 100_000_000_000 })
    expect(performance.now() - started).toBeLessThan(20_000)
    const plain = await run(bytes, {}, { queryTopic, maxFuel: 100_000_000_000, observer: {} })
    expect(ahead.output).toMatchObject({ exitCode: 7, commands: [] })
    expect({ output: ahead.output, reads: ahead.reads }).toEqual({ output: plain.output, reads: plain.reads })
    expect(ahead.reads.log).toHaveLength(1)
  })

  it('asks at most 32 questions in vain beside as many as it needs, and waits a second for them', async () => {
    // Every row is asked for where the first answer is not `yes`
    const many = unlessYes(`(loop $l
      (i32.store8 (i32.const 76) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $i) (i32.const 100)) (i32.const 10))))
      (i32.store8 (i32.const 77) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $i) (i32.const 10)) (i32.const 10))))
      (i32.store8 (i32.const 78) (i32.add (i32.const 48) (i32.rem_u (local.get $i) (i32.const 10))))
      (drop (call $sql (i32.const 0) (i32.const 0) (i32.const 64) (i32.const 17) (i32.const 1024) (i32.const 256)))
      (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 900))))`)
    const count = async (ms: number) => {
      const asked: string[] = []
      const queryTopic = async (_topic: string, query: JsonValue) => { asked.push(rowOf(query)); if (ms > 0) await new Promise(r => setTimeout(r, ms)); return { value: 'yes' } }
      expect((await run(many, {}, { queryTopic })).output).toMatchObject({ exitCode: 7 })
      return asked.length
    }
    expect(await count(0)).toBe(33)
    expect(await count(400)).toBeLessThanOrEqual(5)
  })

  it('counts the work its questions repeat, after 255 that are free', () => {
    const late = new RepeatedQueries({ limit: 1_000_000_000, used: 900_000_000 })
    for (let i = 0; i < 255; i++) late.ask(`q${i}`)
    late.ask('q0')
    expect(() => { late.ask('one more') }).toThrow(TooManyQueriesError)
    const early = new RepeatedQueries({ limit: 1_000_000_000, used: 1_000_000 })
    for (let i = 0; i < 1000; i++) early.ask(`q${i}`)
  })

  it('is refused by name when it asks without end', async () => {
    const queryTopic = () => Promise.resolve({ value: 'x' })
    expect((await run(rows(9999), {}, { queryTopic, maxFuel: 60_000_000 })).output).toEqual({ rejected: 'wasi:too_many_queries' })
  }, 60_000)
})

/** Writes `count` empty files `/mnt/<dir>f0000` … */
const files = (count: number, dir = ''): Uint8Array => program(`(local $i i32)
  (loop $l
    ${[0, 1, 2, 3].map(d => `(i32.store8 (i32.const ${64 + 4 + dir.length + 4 - d}) (i32.add (i32.const 48) (i32.rem_u (i32.div_u (local.get $i) (i32.const ${10 ** d})) (i32.const 10))))`).join(' ')}
    (if (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const ${4 + dir.length + 5}) (i32.const 1) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 8)) (then (unreachable)))
    (drop (call $close (i32.load (i32.const 8))))
    (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))`, `mnt/${dir}f0000`)

describe('a run that writes many small files', () => {
  it.each([{}, { resident: true }])('stages them as one tree at the root of the drive (%o)', async way => {
    const many = files(3000)
    const { output, cas } = await run(many, way)
    expect(output.commands).toEqual([{ command: 'writeTree', arguments: { path: '/', tree: expect.stringMatching(/^cas:sha256-/u) as unknown } }])
    const text = contentListText((await cas.get(parseCasRef(output.commands![0]!.arguments.tree as string), 'public'))!) as string
    const list = JSON.parse(new TextDecoder().decode(readBlobDagSync(cas, parseCasRef(text), 'public', hash => { throw new Error(hash) }))) as { files: [string, string, number][] }
    expect(list.files).toHaveLength(3000)
    expect(list.files[2999]).toEqual(['f2999', casRef(computeBlobDagHash(new Uint8Array(0))), 0])
  })

  it.each([{}, { resident: true }])('stages each in the output while they fit (%o)', async way => {
    const few = files(20)
    const { output } = await run(few, way)
    expect(output.commands).toHaveLength(20)
  })
})
