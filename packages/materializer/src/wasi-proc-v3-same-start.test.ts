import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { createEmptyProllyTreeSync, mutateProllyTreeSync } from '@chronolog/prolly/sync'
import { casRef, ContentAddressedStore, MemoryBytesStore, MerklePageFile, putBlobDag } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { jobsOnlySandbox } from './sandbox.fixture.js'

// Two starts of a program differ in their time and id. The second takes the first one's answer unless the
// program looked at what differs. If the runtime looks in its place while it sets a step up, every result stays
// right and every start runs again, which nobody notices: these tests are there to notice.

const ok = (call: string) => `(if ${call} (then (unreachable)))`
/** Prints `value` (an i64) as one letter: that of its remainder by 26. */
const letter = (value: string) => `(i32.store8 (i32.const 512) (i32.add (i32.const 97) (i32.wrap_i64 (i64.rem_u ${value} (i64.const 26)))))
  (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 1)) ${ok('(call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))')}`
const ms = (at: number) => letter(`(i64.div_u (i64.load (i32.const ${at})) (i64.const 1000000))`)
/** Reads the terminal, which has nothing yet. */
const PROMPT = `${letter('(i64.const 0)')} (i32.store (i32.const 8) (i32.const 520)) (i32.store (i32.const 12) (i32.const 1)) (drop (call $read (i32.const 0) (i32.const 8) (i32.const 1) (i32.const 16)))`
/** Asks poll_oneoff to wait for the terminal, for `timeoutMs` at most. */
const poll = (timeoutMs: number) => `(i32.store8 (i32.const 1032) (i32.const 1)) (i32.store (i32.const 1040) (i32.const 0))
  (i32.store (i32.const 1088) (i32.const 1)) (i64.store (i32.const 1096) (i64.const ${timeoutMs * 1_000_000}))
  ${ok(`(call $poll (i32.const 1024) (i32.const 2048) (i32.const 2) (i32.const 16))`)}`
const stat = (at: number, length: number) => ok(`(call $stat (i32.const 3) (i32.const 0) (i32.const ${at}) (i32.const ${length}) (i32.const 256))`)
const mkdir = ok('(call $mkdir (i32.const 3) (i32.const 80) (i32.const 6))')

/** Opens the file whose path is at `at`, and prints up to 256 bytes of it. */
const print = (at: number, length: number) => `${ok(`(call $open (i32.const 3) (i32.const 0) (i32.const ${at}) (i32.const ${length}) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 0))`)}
  (i32.store (i32.const 8) (i32.const 512)) (i32.store (i32.const 12) (i32.const 256)) ${ok('(call $read (i32.load (i32.const 0)) (i32.const 8) (i32.const 1) (i32.const 16))')}
  (i32.store (i32.const 12) (i32.load (i32.const 16))) ${ok('(call $write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 16))')}`

/** `start(id, timeMs, files)` starts the program in a session; `runs()` is how often one ran. */
async function session(body: string, noted = false) {
  const m = binaryen.parseText(`(module
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
    (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
    (memory (export "memory") 1)
    (data (i32.const 64) "/mnt/a") (data (i32.const 80) "/tmp/d") (data (i32.const 96) "/sys/info.json")
    (func (export "_start") ${body}))`)
  const bytes = m.emitBinary()
  m.dispose()
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(bytes, { allowWasi: true, maxMemoryBytes: 256 * 1024, stackMemoryBytes: 64 * 1024, ...(noted ? { residency: true } : {}) }), 'public')
  // As the OS makes them: a program that may ask the log has /dev/chronolog, /src, /proc and the like
  const fn = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 256 * 1024, maxFuel: 1_000_000, queriesLog: true }, 'public')
  const drive = (files: Record<string, string>) => {
    const entries: { path: string; [key: string]: JsonValue }[] = [{ path: '/', kind: 'dir' }]
    for (const [path, text] of Object.entries(files)) {
      const file = new MerklePageFile({ dbRoot: null, cas, partition: 'public', pageSize: 4096, onMissingCas: hash => { throw new Error(hash) } })
      file.writeFrom(0, utf8(text))
      entries.push({ path, kind: 'file', size: text.length, pageRoot: casRef(file.commit()) })
    }
    const treeRoot = mutateProllyTreeSync(cas, createEmptyProllyTreeSync(cas, { partition: 'public', keyMode: 'order-keyed' }),
      entries.map(entry => ({ type: 'set' as const, key: utf8(entry.path), value: utf8(JSON.stringify(entry)) })), { partition: 'public' })
    return { drive: { treeRoot: casRef(treeRoot) } }
  }
  let ran = 0
  const table = () => new DerivationTable({ cas, sandbox: jobsOnlySandbox('unexpected reducer'), allowed: new Set([fn]), policy: { mode: 'execute' }, onRun: () => { ran++ } })
  const one = table(), topics = {}
  const ask = async (t: DerivationTable, id: string, timeMs: number, files: Record<string, string>) => {
    const request = { fn, inputs: { intentId: id.repeat(64), timeMs, quantum: { entry: '_start', tty: {}, ...(noted ? { noted: true, quantumFuel: 400 } : {}) } }, context: drive(files) }
    await t.resolve(request, { topics, topicBindings: {}, imports: {} })
    return t.known(request)!
  }
  return {
    runs: () => ran,
    /** What a device that runs nothing takes from a claim of the start, with these reads in place of its own. */
    claimed: async (id: string, timeMs: number, readsOf: (reads: Record<string, JsonValue>) => JsonValue) => {
      const answer = await ask(one, id, timeMs, {}), signer = 'a'.repeat(64)
      const readsRoot = casRef((await putBlobDag(cas, utf8(JSON.stringify(readsOf(answer.reads as Record<string, JsonValue>))), 'public')).hash)
      const t = new DerivationTable({
        cas, sandbox: jobsOnlySandbox('unexpected reducer'), allowed: new Set([fn]), policy: { mode: 'claims-only', trustedSigners: new Set([signer]), threshold: 1 },
        claims: () => [{ runtime: WASI_PROC_V3_PROFILE, signerHex: signer, outputRoot: answer.outputRoot, readsRoot, factId: 'f'.repeat(64) }],
      })
      return (await ask(t, id, timeMs, {})).basis
    },
    /** The answer, which another device that starts it once and knows of no other must find too. */
    start: async (id: string, timeMs: number, files: Record<string, string> = {}) => {
      const answer = await ask(one, id, timeMs, files), before = ran
      expect((await ask(table(), id, timeMs, files)).outputRoot).toBe(answer.outputRoot)
      ran = before
      return answer.output as { status?: string; stdout?: string; checkpointRoot?: string }
    },
  }
}

describe('a program started twice runs once, unless it looked at the time or its random numbers (nothing else shows when the runtime looks in its place)', () => {
  it('once: one that reads its terminal', async () => {
    const { start, runs } = await session(PROMPT)
    const first = await start('a', 10)
    expect(first).toMatchObject({ status: 'suspended', stdout: 'a' })
    expect(await start('b', 20)).toEqual(first)
    expect(runs()).toBe(1)
  })

  it.each([
    ['reads the clock', ok('(call $clock (i32.const 0) (i64.const 0) (i32.const 96))') + ms(96)],
    ['looks at the time of a directory it made', mkdir + stat(80, 6) + ms(256 + 48)],
  ])('twice, each with its own time: one that %s', async (_, body) => {
    const { start, runs } = await session(body + PROMPT)
    expect((await start('a', 10)).stdout).toBe('ka')
    expect((await start('a', 20)).stdout).toBe('ua')
    expect(runs()).toBe(2)
    // The id is none of the time: another one alone is the same run
    expect((await start('b', 20)).stdout).toBe('ua')
    expect(runs()).toBe(2)
  })

  it('twice, each with its own time: one that reads a file whose text shows it', async () => {
    const { start, runs } = await session(print(96, 14) + PROMPT)
    expect((await start('a', 10)).stdout).toContain('"timeMs": 10')
    expect((await start('b', 20)).stdout).toContain('"timeMs": 20')
    expect(runs()).toBe(2)
  })

  it.each([
    ['polls with a timeout, which counts from its start', poll(1000)],
    ['reads the monotonic clock', ok('(call $clock (i32.const 1) (i64.const 0) (i32.const 96))') + ms(96) + PROMPT],
  ])('once: one that %s', async (_, body) => {
    const { start, runs } = await session(body)
    const first = await start('a', 10)
    expect(first.status).toBe('suspended')
    expect(await start('b', 20)).toEqual(first)
    expect(runs()).toBe(1)
  })

  it('twice: one that reads random numbers, once it has another id, and not for another time', async () => {
    const { start, runs } = await session(ok('(call $random (i32.const 96) (i32.const 32))') + PROMPT)
    const first = await start('a', 10)
    expect(await start('a', 20)).toEqual(first)
    expect(runs()).toBe(1)
    expect((await start('b', 20)).checkpointRoot).not.toBe(first.checkpointRoot)
    expect(runs()).toBe(2)
  })
})

it('a program started again after somebody saved a file runs again only if it had looked at that file', async () => {
  const { start, runs } = await session(print(64, 6) + PROMPT)
  expect((await start('a', 10, { '/a': 'x' })).stdout).toBe('xa')
  expect((await start('b', 20, { '/a': 'x', '/other': '1' })).stdout).toBe('xa')
  expect(runs()).toBe(1)
  expect((await start('c', 30, { '/a': 'y', '/other': '1' })).stdout).toBe('ya')
  expect(runs()).toBe(2)
})

it('a step that is noted is no other start\'s: its checkpoint names the time, the id and the drive that it was given', async () => {
  const { start, runs } = await session('(loop $on (br $on))', true)
  const first = await start('a', 10, { '/a': 'x' })
  expect(first).toMatchObject({ status: 'suspended', waitReason: 'quantum' })
  expect(first).not.toHaveProperty('memoryRoot')
  const others = [await start('a', 20, { '/a': 'x' }), await start('b', 10, { '/a': 'x' }), await start('a', 10, { '/a': 'y' })]
  expect(new Set([first, ...others].map(({ checkpointRoot }) => checkpointRoot)).size).toBe(4)
  expect(runs()).toBe(4)
  // The same one again is not run again
  expect(await start('a', 10, { '/a': 'x' })).toEqual(first)
  expect(runs()).toBe(4)
})

it.each([['that is noted', '(loop $on (br $on))', true], ['that is not', PROMPT, false]])('a claim of a step %s has to say whether the step is of one context alone', async (_, body, noted) => {
  const { claimed } = await session(body, noted)
  expect(await claimed('a', 10, reads => { expect(reads).toHaveProperty('context', noted ? expect.stringMatching(/^[a-f0-9]{64}$/u) : null); return reads })).toBe('claimed')
  await expect(claimed('a', 10, ({ context: _context, ...reads }) => reads)).rejects.toThrow('DERIVATION_AWAITING_ATTESTATION')
})
