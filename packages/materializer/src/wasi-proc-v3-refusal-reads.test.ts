// A one-shot run that is refused, or crashes, is recorded with what it had read by then: files that
// were not there, listings, log queries, accounts, and what its children read. So its refusal is
// taken for another drive only where all of that reads the same, on every device alike.
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import type { DeriveView } from './derive-bridge.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

const IMPORTS = `(import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "log_query" (func $query (param i32 i32 i32 i32 i32 i32) (result i32)))`
const program = (body: string, data = ''): Uint8Array => wat(`(module ${IMPORTS} (memory (export "memory") 2 64)
  (data (i32.const 64) "/mnt/ok") (data (i32.const 96) "/pkg/child") (data (i32.const 128) "child\\00")
  (data (i32.const 160) "meta") (data (i32.const 192) "null") (data (i32.const 224) "/mnt/tool") ${data}
  (func $missing (result i32) (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 7) (i32.const 0) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 8)))
  (func $deep (call $deep)) (func (export "_start") ${body}))`)
const spawn = (path: number, length: number): string =>
  `(call $spawn (i32.const ${path}) (i32.const ${length}) (i32.const 128) (i32.const 6) (i32.const 0) (i32.const 0) (i32.const 1024))`

const CRASH_IF_MISSING = program('(if (call $missing) (then (unreachable)))')
const EXIT = program('')
const REFUSED = Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 0xff)

const UNNAMED_READS = { entries: {}, dirs: {}, log: [], pure: false }

describe('what a refused one-shot run read', () => {
  it.each([
    ['a crash', 'wasi:trapped', CRASH_IF_MISSING, EXIT, 0],
    ['a crash of a child', 'wasi:trapped', program(`(drop ${spawn(96, 10)})`), CRASH_IF_MISSING, 0],
    ['fuel', 'wasi:fuel_exhausted', program('(if (call $missing) (then (loop $l (br $l))))'), EXIT, 0],
    ['the stack', 'wasi:stack_exhausted', program('(if (call $missing) (then (call $deep)))'), EXIT, 0],
    ['output past the limit', 'wasi:output_too_large', program(`(local $i i32) (if (call $missing) (then
      (i32.store (i32.const 0) (i32.const 0)) (i32.store (i32.const 4) (i32.const 131072))
      (loop $l (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 1000))))))`), EXIT, 0],
  ] as const)('%s after a file was missing holds only where that file is missing', async (_name, code, root, child, otherwise) => {
    const d = await device()
    const fn = await d.describeProgram(root, child)
    const [without, alsoWithout, withFile] = [await d.drive({}), await d.drive({ '/other': utf8('x') }), await d.drive({ '/ok': utf8('x') })]

    const cold = await d.table(fn)(withFile)
    expect(cold).toMatchObject({ outcome: otherwise, ran: true })

    const warm = d.table(fn)
    const refused = await warm(without)
    expect(refused).toMatchObject({ outcome: code, ran: true, known: { reads: { entries: { '/ok': null }, pure: false } } })
    expect(await warm(withFile)).toMatchObject({ outcome: otherwise, ran: true })
    expect(await warm(alsoWithout)).toMatchObject({ outcome: code, ran: false })

    const claims = [await d.claim(refused.known.output, refused.known.reads)]
    expect(await d.table(fn, claims)(withFile)).toMatchObject({ outcome: otherwise, ran: true })
    expect(await d.table(fn, claims)(alsoWithout)).toMatchObject({ outcome: code, ran: false, known: { basis: 'claimed' } })
  })

  it('a refused module read from the drive holds only where the drive has that module', async () => {
    const d = await device()
    const fn = await d.describeProgram(program(`(drop ${spawn(224, 9)})`))
    const [bad, good] = [await d.drive({ '/tool': REFUSED }), await d.drive({ '/tool': EXIT })]
    const warm = d.table(fn)
    const refused = await warm(bad)
    expect(refused).toMatchObject({ outcome: 'wasi:module_rejected', ran: true })
    expect(await warm(good)).toMatchObject({ outcome: 0, ran: true })
    expect(await d.table(fn, [await d.claim(refused.known.output, refused.known.reads)])(good)).toMatchObject({ outcome: 0, ran: true })
  })

  it('a crash after a log query holds only where the query answers the same', async () => {
    const d = await device()
    const fn = await d.describeProgram(program(`(if (i32.gt_s (call $query (i32.const 160) (i32.const 4) (i32.const 192) (i32.const 4) (i32.const 1024) (i32.const 4096)) (i32.const 40)) (then (unreachable)))`), EXIT, true)
    const context = await d.drive({})
    const view = (meta: JsonValue): DeriveView => ({ topics: { meta }, imports: {} })
    const [long, sameLong, short] = [view('x'.repeat(100)), view('x'.repeat(100)), view('x')]

    expect(await d.table(fn)(context, short)).toMatchObject({ outcome: 0, ran: true })
    const warm = d.table(fn)
    const crashed = await warm(context, long)
    expect(crashed).toMatchObject({ outcome: 'wasi:trapped', ran: true, known: { reads: { log: [{ topic: 'meta' }] } } })
    expect(await warm(context, sameLong)).toMatchObject({ outcome: 'wasi:trapped', ran: false })
    expect(await warm(context, short)).toMatchObject({ outcome: 0, ran: true })
    const claims = [await d.claim(crashed.known.output, crashed.known.reads)]
    expect(await d.table(fn, claims)(context, sameLong)).toMatchObject({ outcome: 'wasi:trapped', ran: false })
    expect(await d.table(fn, claims)(context, short)).toMatchObject({ outcome: 0, ran: true })
  })

  it.each([
    ['a program refused before it ran', 'wasi:module_rejected', REFUSED],
    ['a crash before anything was read', 'wasi:trapped', program('(unreachable)')],
  ] as const)('%s holds on every drive, and says that nothing was read', async (_name, code, root) => {
    const d = await device()
    const fn = await d.describeProgram(root)
    const [one, other] = [await d.drive({}), await d.drive({ '/ok': utf8('x') })]
    const warm = d.table(fn)
    const refused = await warm(one)
    expect(refused).toMatchObject({ outcome: code, ran: true, known: { reads: { entries: {}, dirs: {}, log: [], pure: true } } })
    expect(await warm(other)).toMatchObject({ outcome: code, ran: false })
    expect(await d.table(fn, [await d.claim(refused.known.output, refused.known.reads)])(other)).toMatchObject({ outcome: code, ran: false })
  })

  it('a claimed refusal that names nothing it read, and does not say that it read nothing, is run again', async () => {
    const d = await device()
    const fn = await d.describeProgram(CRASH_IF_MISSING)
    const [without, withFile] = [await d.drive({}), await d.drive({ '/ok': utf8('x') })]
    const claims = [await d.claim({ rejected: 'wasi:trapped' }, UNNAMED_READS)]
    expect(await d.table(fn, claims)(withFile)).toMatchObject({ outcome: 0, ran: true })
    expect(await d.table(fn, claims)(without)).toMatchObject({ outcome: 'wasi:trapped', ran: true })
    // Beside a new claim it makes no dispute: the new one is taken
    const honest = await d.table(fn)(without)
    const both = [...claims, { ...await d.claim(honest.known.output, honest.known.reads), signerHex: '2'.repeat(64) }]
    expect(await d.table(fn, both)(without)).toMatchObject({ outcome: 'wasi:trapped', ran: false })
  })

  it('a reducer that asks what a run read is told so of a refusal too', async () => {
    const d = await device()
    const fn = await d.describeProgram(CRASH_IF_MISSING)
    expect((await d.table(fn)(await d.drive({}))).described).toEqual({ entries: { '/ok': null }, pure: false })
  })
})
