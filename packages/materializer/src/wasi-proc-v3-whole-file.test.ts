// A file's size is only what its author says: a hundred bytes can say 4 PiB. What would hold such a
// file whole is refused before room is made for it, the same on every device, and the run goes on.
import { readFileSync } from 'node:fs'
import { expect, it } from 'vitest'
import { encodeCanonicalCbor, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { CAS_BLOB_CHUNK_BYTES, casRef, parseCasRef } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

const FBIG = 22, NOEXEC = 45
type Device = Awaited<ReturnType<typeof device>>

/** Exits with the result of `call`; `$fd` opens `/mnt/f` first, and its failure is the exit then. */
const program = (call: string, opens = true): Uint8Array => wat(`(module
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (import "wasi_ext" "posix_spawn" (func $spawn (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 2)
  (data (i32.const 16) "\\40\\00\\00\\00\\05\\00\\00\\00") (data (i32.const 64) "/mnt/f") (data (i32.const 80) "/mnt/g") (data (i32.const 96) "x\\00")
  (func $fd (result i32) (i32.load (i32.const 8)))
  (func (export "_start") (local $e i32)
    ${opens ? '(if (local.tee $e (call $open (i32.const 3) (i32.const 0) (i32.const 64) (i32.const 6) (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 8))) (then (call $exit (local.get $e))))' : ''}
    (call $exit ${call})))`)
const WRITE = '(call $write (call $fd) (i32.const 16) (i32.const 1) (i32.const 24))'
const SPAWN = '(call $spawn (i32.const 64) (i32.const 6) (i32.const 96) (i32.const 2) (i32.const 0) (i32.const 0) (i32.const 1024))'
const RENAME = '(call $rename (i32.const 3) (i32.const 64) (i32.const 6) (i32.const 3) (i32.const 80) (i32.const 6))'

/** A file of a hundred bytes that says it holds `bytes`, with a drive entry that says the same. */
async function claimed({ cas }: Device, bytes: number): Promise<{ readonly ref: string; readonly size: number }> {
  const chunk = await cas.put(new Uint8Array(CAS_BLOB_CHUNK_BYTES), [], 'public')
  const node = encodeCanonicalCbor(new Map<string, string | bigint | [string, bigint][]>([['bytes', BigInt(bytes)], ['children', [[chunk, BigInt(bytes)]]], ['format', 'chronolog-blob/v1']]))
  return { ref: casRef(await cas.put(node, [chunk], 'public')), size: bytes }
}
const LIMITS = { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 * 1024 }
/** The outcome of the program as a one-shot run and as a resident process's step. */
async function both({ cas }: Device, bytes: Uint8Array, context: JsonValue, env: Record<string, string> = {}, stdin = '') {
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: LIMITS.maxMemoryBytes, maxFuel: 20_000_000 } as const
  const resident = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { ...LIMITS, allowWasi: true }), 'public')
  const once = await executeWasiProcV3({ cas, partition: 'public', context, inputs: { env, stdin }, descriptor: { ...descriptor, program: casRef(await cas.put(bytes, [], 'public')) } })
  const step = await executeWasiProcV3({ cas, partition: 'public', context, inputs: { quantum: { entry: '_start', env, stdin } }, descriptor: { ...descriptor, program: resident } })
  return [once, step].map(({ output }) => output as { exitCode?: number; stdout?: string; commands?: JsonValue })
}
const codes = async (...args: Parameters<typeof both>) => (await both(...args)).map(output => output.exitCode)

it('a file that says it holds more than memory is not started, written to or loaded, and can be renamed', async () => {
  const bytes = 2 ** 52
  const d = await device(), forged = await d.drive({ '/f': await claimed(d, bytes), '/liba.so': await claimed(d, bytes) })
  const small = await d.drive({ '/f': utf8('0123456789') })
  expect(await codes(d, program(SPAWN, false), forged)).toEqual([NOEXEC, NOEXEC])
  expect(await codes(d, program(WRITE), forged)).toEqual([FBIG, FBIG])
  expect(await codes(d, program(WRITE), small)).toEqual([0, 0])
  // It moves by reference, unread. A one-shot run says the time that it keeps
  const move = { command: 'move', arguments: { from: '/f', to: '/g' } }, [once, step] = await both(d, program(RENAME, false), forged)
  expect(once).toMatchObject({ exitCode: 0, commands: [move, { command: 'utimes', arguments: { times: { '/g': '0' } } }] })
  expect(step).toMatchObject({ exitCode: 0, commands: [move] })
  const main = new Uint8Array(readFileSync(new URL('./fixtures/dynamic-linking/main.wasm', import.meta.url)))
  for (const output of await both(d, main, forged, { LD_LIBRARY_PATH: '/mnt' }, 'aq')) {
    expect(output).toMatchObject({ exitCode: 0, stdout: 'start\ndlopen liba.so: /mnt/liba.so: file too large\n' })
  }
})

it('a file linked in the same step moves unread, whatever it says it holds', async () => {
  const d = await device(), context = await d.drive({})
  const request = `${JSON.stringify({ call: 'link', request: { from: '/pkg/t/d', to: '/mnt/d' } })}\n`
  const at = (ptr: number, length: number, flags: number) => `(call $open (i32.const 3) (i32.const 0) (i32.const ${ptr}) (i32.const ${length}) (i32.const ${flags}) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 8))`
  const guest = wat(`(module
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
    (memory (export "memory") 1 2) (data (i32.const 64) "/dev/chronolog") (data (i32.const 96) "/mnt/d/f") (data (i32.const 112) "/mnt/d/g") (data (i32.const 256) "${request.replace(/["\n]/gu, c => c === '"' ? '\\22' : '\\0a')}")
    (func (export "_start")
      (if ${at(64, 14, 0)} (then (unreachable)))
      (i32.store (i32.const 16) (i32.const 256)) (i32.store (i32.const 20) (i32.const ${request.length}))
      (if (call $write (i32.load (i32.const 8)) (i32.const 16) (i32.const 1) (i32.const 24)) (then (unreachable)))
      (call $exit (call $rename (i32.const 3) (i32.const 96) (i32.const 8) (i32.const 3) (i32.const 112) (i32.const 8)))))`)
  const program = await putWasmContinuationProgram(d.cas, await compileWasmContinuation(guest, { ...LIMITS, allowWasi: true }), 'public')
  const tree = async (entries: ReadonlyMap<string, string>) => casRef(await d.cas.put(encodeCanonicalCbor(new Map<string, string | ReadonlyMap<string, string>>([['entries', entries], ['format', 'chronolog-tree/v1']])), [...entries.values()].map(parseCasRef), 'public'))
  const moved = async (file: string) => (await executeWasiProcV3({ cas: d.cas, partition: 'public', context, inputs: { quantum: { entry: '_start' } }, descriptor: {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, maxMemoryBytes: LIMITS.maxMemoryBytes, maxFuel: 20_000_000, program,
    packages: { t: await tree(new Map([['d/f', file]])) } } })).output
  const { ref } = await claimed(d, 2 ** 52)
  expect(await moved(ref)).toMatchObject({ exitCode: 0, commands: [{ command: 'writeFile', arguments: { path: '/d/g', casRef: ref } }] })
})

it('what is refused costs the call, not the bytes the file says it has', async () => {
  const d = await device(), entry = await claimed(d, 2 ** 52)
  const fuel = async (size: JsonValue | Uint8Array) => {
    const [once] = await both(d, program(WRITE), await d.drive({ '/f': size as Uint8Array }))
    return (once as { usage?: { wasmOps: number } }).usage!.wasmOps
  }
  expect(await fuel(entry)).toBe(await fuel(utf8('0123456789')))
})
