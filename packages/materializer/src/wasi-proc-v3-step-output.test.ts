// A resident process goes on past the output limit (a notebook cell with a plot at once, a server
// after a while): the text in its output is then the last part, and the step's bytes are a blob.
import { expect, it } from 'vitest'
import { sha256Sync, bytesToHex, utf8, decodeUtf8, base64ToBytes } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { contentListText, parseCasRef, readBlobDag } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { device, wat } from './wasi-proc-v3-test-fixture.js'

interface Output {
  status?: string; rejected?: string; stdout: string; stdoutDelta: string; stderr: string; checkpointRoot?: string
  stdoutBytes?: number; stdoutDeltaBytes?: number; stderrBytes?: number; stdoutDeltaRef?: string
  commands?: { command: string; arguments: Record<string, JsonValue> }[]
}
const IMPORTS = `(import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))`

type Device = Awaited<ReturnType<typeof device>>

/** A process that writes the drive file each input names to descriptor `fd`: a step takes the text to write. */
async function cat(d: Device, options: { fd?: 1 | 2 } = {}) {
  const step = await start(d, wat(`(module ${IMPORTS} (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 16 64) (func (export "_start") (local $fd i32)
    (loop $l
      (if (i32.eqz (call $wait (i32.const -1))) (then (br $l)))
      (i32.store (i32.const 0) (i32.const 2048)) (i32.store (i32.const 4) (i32.const 64))
      (if (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)) (then (unreachable)))
      (if (call $open (i32.const 3) (i32.const 0) (i32.const 2048) (i32.load (i32.const 8)) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 16)) (then (unreachable)))
      (local.set $fd (i32.load (i32.const 16)))
      (i32.store (i32.const 0) (i32.const 4096)) (i32.store (i32.const 4) (i32.const 900000))
      (if (call $read (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)) (then (unreachable)))
      (drop (call $close (local.get $fd)))
      (i32.store (i32.const 4) (i32.load (i32.const 8)))
      (if (call $write (i32.const ${options.fd ?? 1}) (i32.const 0) (i32.const 1) (i32.const 12)) (then (unreachable)))
      (br $l))))`))
  return async (text?: string | Uint8Array): Promise<Output> => text === undefined ? step() : step('/mnt/text', await d.drive({ '/text': typeof text === 'string' ? utf8(text) : text }))
}

let started = 0
async function start(d: Device, bytes: Uint8Array, partition: 'public' | 'private' = 'public', context: JsonValue = {}) {
  const compiled = await compileWasmContinuation(bytes, { maxMemoryBytes: 8 << 20, stackMemoryBytes: 64 * 1024, allowWasi: true })
  const fn = await putWasiProcV3Descriptor(d.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program: await putWasmContinuationProgram(d.cas, compiled, 'public'), maxFuel: 50_000_000, maxMemoryBytes: 8 << 20 })
  let checkpointRoot: string | undefined
  // A pure step's answer is remembered in this process: each test's process is another one
  const argv = [`run-${++started}`]
  return async (data?: string, drive: JsonValue = context): Promise<Output> => {
    // A new table each step: what goes on is in the checkpoint
    const table = new DerivationTable({ cas: d.cas, allowed: new Set([fn]), partition, policy: { mode: 'execute' }, sandbox: { invoke: () => Promise.reject(new Error('no reducer runs here')) } })
    const request = { fn, context: drive, inputs: { quantum: { entry: '_start', argv, ...(checkpointRoot !== undefined ? { checkpointRoot } : {}),
      ...(data !== undefined ? { deliveries: [{ kind: 'stdin', data }] } : {}) } } }
    await table.resolve(request)
    const output = table.known(request)!.output as unknown as Output
    checkpointRoot = output.checkpointRoot
    return output
  }
}

const line = (i: number, length: number): string => `${i}`.padEnd(length - 1, 'x') + '\n'

it('a process that prints more in all than an output holds goes on, and each step tells what it added', async () => {
  const d = await device()
  const step = await cat(d)
  await step()
  let all = ''
  for (let i = 0; i < 14; i++) {
    const added = line(i, 9_000)
    all += added
    const out = await step(added)
    expect(out).toMatchObject({ status: 'suspended', stdoutDelta: added, stderr: '' })
    expect(out.stdoutDeltaRef ?? out.stdoutDeltaBytes ?? out.stderrBytes).toBeUndefined()
    if (all.length + added.length < 65_000) {
      expect(out.stdout).toBe(all)
      expect(out.stdoutBytes).toBeUndefined()
    } else {
      expect(out.stdout).toBe(all.slice(-32_768))
      expect(out.stdoutBytes).toBe(all.length)
    }
  }
  expect(all.length).toBeGreaterThan(65_544)
})

it('the checkpoint of such a process keeps the last 64 KiB, from the start of a character', async () => {
  const d = await device()
  const step = await cat(d)
  await step()
  let out: Output | undefined
  // Three bytes a character, so that the part kept begins inside one
  for (let i = 0; i < 5; i++) out = await step('\u20ac'.repeat(7_001) + 'y'.repeat(i))
  const checkpoint = JSON.parse(decodeUtf8((await d.cas.get(parseCasRef(out!.checkpointRoot!), 'public'))!.bytes)) as { wasiStateRoot: string }
  const state = JSON.parse(decodeUtf8((await readBlobDag(d.cas, parseCasRef(checkpoint.wasiStateRoot), 'public', { canonical: true, maxBytes: 1 << 20 }))!)) as { stdoutBase64: string; stdoutDropped: number }
  const kept = base64ToBytes(state.stdoutBase64)
  expect(kept.byteLength).toBeLessThanOrEqual(65_536)
  expect(kept.byteLength).toBeGreaterThan(65_532)
  expect(kept.byteLength + state.stdoutDropped).toBe(5 * 21_003 + 10)
  expect(decodeUtf8(kept).startsWith('\u20ac')).toBe(true)
})

it.each([['only escape characters', '\x1b'.repeat(40_000)], ['only pairs', '\u{1f600}'.repeat(30_000) + 'a']])(
  'a step that prints %s records its last part, and all of it as a blob', async (_name, text) => {
    const d = await device()
    const step = await cat(d)
    await step()
    const out = await step(text)
    const bytes = utf8(text)
    expect(out.status).toBe('suspended')
    expect(out).toMatchObject({ stdoutBytes: bytes.byteLength, stdoutDeltaBytes: bytes.byteLength })
    for (const part of [out.stdout, out.stdoutDelta]) {
      expect(part.length).toBeGreaterThan(1_000)
      expect(text.endsWith(part)).toBe(true)
      expect(part).not.toMatch(/\p{Surrogate}/u)
    }
    expect(utf8(canonicalJson(out as unknown as JsonValue)).byteLength).toBeLessThanOrEqual(65_536)
    const blob = await readBlobDag(d.cas, parseCasRef(out.stdoutDeltaRef!), 'public', { canonical: true, maxBytes: 1 << 20 })
    expect(bytesToHex(sha256Sync(blob!))).toBe(bytesToHex(sha256Sync(bytes)))
    const next = await step('next\n')
    expect(next).toMatchObject({ status: 'suspended', stdoutDelta: 'next\n' })
    expect(next.stdout.endsWith(text.slice(-100) + 'next\n')).toBe(true)
    expect(next.stdoutDeltaRef).toBeUndefined()
  })

it('a character two steps write is whole in the later one, wherever the cut falls', async () => {
  const d = await device()
  const bytes = utf8('a\u00e9\u20ac\u{1f600}\ufeffb')
  for (let cut = 1; cut < bytes.length; cut++) {
    const step = await cat(d)
    await step()
    const first = await step(bytes.slice(0, cut)), second = await step(bytes.slice(cut))
    // `stdout` shows one U+FFFD for what is missing
    const whole = decodeUtf8(bytes)
    const complete = [...whole].filter((_c, i, all) => utf8(all.slice(0, i + 1).join('')).length <= cut).join('')
    const split = utf8(complete).length < cut
    expect([cut, first.stdout, first.stdoutDelta]).toEqual([cut, complete + (split ? '\ufffd' : ''), complete])
    expect([cut, second.stdout, second.stdoutDelta]).toEqual([cut, whole, whole.slice(complete.length)])
  }
})

it('a byte order mark is a character like any other: at the start, before bytes that are no text, and where a long output is cut', async () => {
  const d = await device()
  const step = await cat(d)
  await step()
  expect(await step('\ufeffa')).toMatchObject({ stdout: '\ufeffa', stdoutDelta: '\ufeffa' })
  const mixed = await cat(d)
  await mixed()
  expect(await mixed(new Uint8Array([0xef, 0xbb, 0xbf, 0x61, 0xff]))).toMatchObject({ stdout: '\ufeffa\ufffd', stdoutDelta: '\ufeffa\ufffd' })
  const long = await cat(d)
  await long()
  const { stdout } = await long('\ufeff'.repeat(50_000))
  expect(stdout).toMatch(/^\ufeff{1000,}$/u)
})

it('a step whose output just fits is recorded whole, and one character more is cut', async () => {
  const d = await device()
  const printed = async (length: number) => { const step = await cat(d); await step(); return step('p'.repeat(length)) }
  const size = (out: Output) => utf8(canonicalJson(out as unknown as JsonValue)).byteLength
  const some = await printed(30_000)
  // Both `stdout` and `stdoutDelta` hold the text
  const most = 30_000 + Math.floor((65_536 - size(some)) / 2)
  const out = await printed(most)
  expect(out).toMatchObject({ stdout: 'p'.repeat(most), stdoutDelta: 'p'.repeat(most) })
  expect(size(out)).toBeGreaterThan(65_536 - 2)
  expect(out.stdoutBytes ?? out.stdoutDeltaRef).toBeUndefined()
  expect(await printed(most + 1)).toMatchObject({ status: 'suspended', stdoutBytes: most + 1 })
})

it('standard error is cut the same way, without a blob', async () => {
  const d = await device()
  const step = await cat(d, { fd: 2 })
  await step()
  const out = await step('e'.repeat(100_000))
  expect(out).toMatchObject({ status: 'suspended', stdout: '', stdoutDelta: '', stderr: 'e'.repeat(32_768), stderrBytes: 100_000 })
  expect(out.stdoutDeltaRef).toBeUndefined()
  expect(await step('f')).toMatchObject({ status: 'suspended', stderrBytes: 100_001 })
})

it('each member of a private domain runs such a step, comes to the same output and holds the blob', async () => {
  const bytes = wat(`(module ${IMPORTS} (memory (export "memory") 8 64) (func (export "_start")
    (memory.fill (i32.const 4096) (i32.const 116) (i32.const 100000)) (i32.store (i32.const 0) (i32.const 4096)) (i32.store (i32.const 4) (i32.const 100000))
    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))))`)
  const member = async () => {
    const { cas } = await device()
    const compiled = await compileWasmContinuation(bytes, { maxMemoryBytes: 8 << 20, stackMemoryBytes: 64 * 1024, allowWasi: true })
    const fn = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program: await putWasmContinuationProgram(cas, compiled, 'public'), maxFuel: 50_000_000, maxMemoryBytes: 8 << 20 })
    const table = new DerivationTable({ cas, allowed: new Set([fn]), partition: 'private', memoScope: 'team', policy: { mode: 'trust', trustedSigners: '*', threshold: 1 },
      sandbox: { invoke: () => Promise.reject(new Error('no reducer runs here')) } })
    const request = { fn, context: {}, inputs: { quantum: { entry: '_start' } } }
    await table.resolve(request)
    return { cas, answer: table.known(request)! }
  }
  const [first, second] = [await member(), await member()]
  expect(second.answer.outputRoot).toBe(first.answer.outputRoot)
  for (const { cas, answer } of [first, second]) {
    expect(answer.basis).toBe('executed')
    const hash = parseCasRef((answer.output as unknown as Output).stdoutDeltaRef!)
    expect(await cas.get(hash, 'public')).toBeNull()
    expect((await readBlobDag(cas, hash, 'private', { canonical: true, maxBytes: 1 << 20 }))?.byteLength).toBe(100_000)
  }
})

it('a step that writes five hundred small files, which is less than ends it, names them as one tree, also those before a rename', async () => {
  const d = await device()
  const context = await d.drive({ '/a': null })
  // Files /mnt/a/aaa …, each one byte; half-way a rename ends the first phase
  const out = await (await start(d, wat(`(module ${IMPORTS} (memory (export "memory") 1 64) (data (i32.const 2048) "/mnt/a/") (data (i32.const 3072) "/mnt/a/aaa") (data (i32.const 3088) "/mnt/a/zzz")
    (func (export "_start") (local $i i32)
      (i32.store (i32.const 0) (i32.const 2048)) (i32.store (i32.const 4) (i32.const 1))
      (loop $l
        (i32.store8 (i32.const 2055) (i32.add (i32.const 97) (i32.rem_u (local.get $i) (i32.const 26))))
        (i32.store8 (i32.const 2056) (i32.add (i32.const 97) (i32.rem_u (i32.div_u (local.get $i) (i32.const 26)) (i32.const 26))))
        (i32.store8 (i32.const 2057) (i32.add (i32.const 97) (i32.div_u (local.get $i) (i32.const 676))))
        (if (call $open (i32.const 3) (i32.const 0) (i32.const 2048) (i32.const 10) (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 8)) (then (unreachable)))
        (if (call $write (i32.load (i32.const 8)) (i32.const 0) (i32.const 1) (i32.const 12)) (then (unreachable)))
        (drop (call $close (i32.load (i32.const 8))))
        (if (i32.eq (local.get $i) (i32.const 249)) (then
          (if (call $rename (i32.const 3) (i32.const 3072) (i32.const 10) (i32.const 3) (i32.const 3088) (i32.const 10)) (then (unreachable)))))
        (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 500))))))`), 'public', context))()
  expect(out).toMatchObject({ status: 'exited' })
  expect(out.commands!.some(c => c.arguments.base64 !== undefined)).toBe(false)
  let files = 0
  for (const { command, arguments: args } of out.commands!) {
    if (command !== 'writeTree') continue
    const ref = Object.values(args).find((v): v is string => typeof v === 'string' && v.startsWith('cas:'))!
    const list = JSON.parse(decodeUtf8((await readBlobDag(d.cas, parseCasRef(contentListText((await d.cas.get(parseCasRef(ref), 'public'))!) as string), 'public', { canonical: true, maxBytes: 1 << 20 }))!)) as { files: [string, string, number][] }
    files += list.files.length
    for (const [, file] of list.files) expect(await d.cas.get(parseCasRef(file), 'public')).not.toBeNull()
  }
  expect(files).toBeGreaterThanOrEqual(499)
})

it('a step that removes more files than its output can name names their list', async () => {
  const d = await device(), dir = `/a/${'long-name-'.repeat(20)}`, count = 500
  const name = (i: number) => String.fromCharCode(97 + i % 26) + String.fromCharCode(97 + Math.floor(i / 26) % 26)
  const names = Array.from({ length: count }, (_, i) => name(i))
  const context = await d.drive({ '/a': null, [dir]: null, ...Object.fromEntries(names.map(n => [`${dir}/${n}`, utf8('x')])), '/kept': utf8('k') })
  const out = await (await start(d, wat(`(module ${IMPORTS} (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
    (memory (export "memory") 1 64) (data (i32.const 2048) "/mnt${dir}/aa")
    (func (export "_start") (local $i i32)
      (loop $l
        (i32.store8 (i32.const ${2048 + 5 + dir.length}) (i32.add (i32.const 97) (i32.rem_u (local.get $i) (i32.const 26))))
        (i32.store8 (i32.const ${2048 + 6 + dir.length}) (i32.add (i32.const 97) (i32.div_u (local.get $i) (i32.const 26))))
        (if (call $unlink (i32.const 3) (i32.const 2048) (i32.const ${dir.length + 7})) (then (unreachable)))
        (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const ${count}))))))`), 'public', context))()
  expect(out).toMatchObject({ status: 'exited', commands: [{ command: 'delete', arguments: { path: dir, paths: expect.any(String) } }] })
  const list = JSON.parse(decodeUtf8((await readBlobDag(d.cas, parseCasRef(out.commands![0]!.arguments.paths as string), 'public'))!)) as { paths: string[] }
  expect(list.paths).toEqual([...names].sort())
})
