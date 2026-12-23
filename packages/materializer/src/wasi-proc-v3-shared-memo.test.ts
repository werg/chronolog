// A pure run's answer is remembered in the process and serves another log's store too. The content it
// names (a checkpoint, the blob of a long stream) then has to be in that store: nobody could send it.
import { beforeEach, expect, it } from 'vitest'
import { decodeUtf8, perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, readBlobDag } from '@chronolog/records'
import { DerivationTable } from './derivation-table.js'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { clearPureWasiProcV3Memo, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'
import { wat } from './wasi-proc-v3-test-fixture.js'

type Output = { status?: string; stdout: string; stdoutRef?: string; checkpointRoot?: string }
/**
 * A log's own store, as a session opens it; `maxCacheBytes` is what a session keeps of it in memory.
 * `sameSession`: one session asks throughout, not a new one each time.
 */
function log(maxCacheBytes?: number, sameSession = false) {
  const store = new MemoryBytesStore()
  const open = () => new ContentAddressedStore({ store, ...(maxCacheBytes === undefined ? {} : { maxCacheBytes }) })
  const cas = open()
  const describe = async (program: string) => putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
    program, maxFuel: 50_000_000, maxMemoryBytes: 8 << 20 })
  /** The answer, and what the run counted: a table each time, over the store as it is on disk. */
  const ask = async (fn: string, inputs: JsonValue) => {
    resetPerfCounters()
    const store = sameSession ? cas : open()
    // A new session's fold looks once at what was deleted before it
    if (!sameSession) await store.observeSweeps()
    const table = new DerivationTable({ cas: store, allowed: new Set([fn]), partition: 'public', policy: { mode: 'execute' },
      sandbox: { invoke: () => Promise.reject(new Error('no reducer runs here')) } })
    const request = { fn, context: {}, inputs }
    await table.resolve(request)
    const counted = perfCounters()
    return { output: table.known(request)!.output as unknown as Output, remembered: counted['wasi-proc-v3.memo-hit'] ?? 0, copied: counted['wasi-proc-v3.memo-copied'] ?? 0 }
  }
  const has = async (ref: string) => await open().get(parseCasRef(ref), 'public') !== null
  return { cas, store, describe, ask, has }
}
beforeEach(() => clearPureWasiProcV3Memo())

/** A process that counts the inputs it got, in memory: a step prints the count. */
async function counter(l: ReturnType<typeof log>) {
  const compiled = await compileWasmContinuation(wat(`(module
    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
    (import "chronolog_proc" "await_input" (func $wait (param i32) (result i32)))
    (memory (export "memory") 4 64) (data (i32.const 200000) "0")
    (func (export "_start") (loop $l
      (i32.store (i32.const 0) (i32.const 200000)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))
      (loop $w (br_if $w (i32.eqz (call $wait (i32.const -1)))))
      (i32.store (i32.const 0) (i32.const 2048)) (i32.store (i32.const 4) (i32.const 64))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (i32.store8 (i32.const 200000) (i32.add (i32.load8_u (i32.const 200000)) (i32.const 1)))
      (br $l))))`), { maxMemoryBytes: 4 << 20, stackMemoryBytes: 64 * 1024, allowWasi: true })
  const fn = await l.describe(await putWasmContinuationProgram(l.cas, compiled, 'public'))
  return (checkpointRoot?: string, data?: string) => l.ask(fn, { quantum: { entry: '_start', argv: ['counter'],
    ...(checkpointRoot === undefined ? {} : { checkpointRoot }), ...(data === undefined ? {} : { deliveries: [{ kind: 'stdin', data }] }) } })
}

it('a second log goes on from a step it did not run', async () => {
  const a = log(), b = log()
  const stepA = await counter(a), stepB = await counter(b)
  const first = await stepA()
  expect(first).toMatchObject({ output: { status: 'suspended', stdout: '0' }, remembered: 0 })
  const same = await stepB()
  expect(same).toMatchObject({ output: first.output, remembered: 1 })
  expect(same.copied).toBeGreaterThan(1)
  // Its own next step reads the memory the first left.
  const second = await stepB(same.output.checkpointRoot, 'x\n')
  expect(second).toMatchObject({ output: { stdout: '01' }, remembered: 0 })
  // The other way too, and only what the step changed is copied.
  const back = await stepA(first.output.checkpointRoot, 'x\n')
  expect(back).toMatchObject({ output: second.output, remembered: 1 })
  expect(back.copied).toBeLessThan(same.copied)
  expect(await stepA(back.output.checkpointRoot, 'y\n')).toMatchObject({ output: { stdout: '012' }, remembered: 0 })
})

it('a remembered answer whose content is gone is run again', async () => {
  const a = log(0)
  const step = await counter(a)
  const first = await step()
  expect(await step()).toMatchObject({ remembered: 1, copied: 0 })
  await a.cas.deleteNodes([parseCasRef(first.output.checkpointRoot!)], 'public')
  expect(await a.has(first.output.checkpointRoot!)).toBe(false)
  expect(await step()).toMatchObject({ output: first.output, remembered: 0 })
  expect(await a.has(first.output.checkpointRoot!)).toBe(true)
})

it.each(['itself', 'through a view of the store'])('a session whose store deleted a page of an answer it remembers, %s, has the page again with the answer', async by => {
  const a = log(0, true)
  const collector = by === 'itself' ? a.cas : new ContentAddressedStore({ store: a.store, scope: 'a'.repeat(64) })
  const step = await counter(a)
  const { output: { checkpointRoot } } = await step()
  expect(await step()).toMatchObject({ remembered: 1, copied: 0 })
  const { memoryRoot } = JSON.parse(decodeUtf8((await a.cas.get(parseCasRef(checkpointRoot!), 'public'))!.bytes)) as { memoryRoot: string }
  const tree = (await a.cas.get(parseCasRef(memoryRoot), 'public'))!.links[0]!
  await collector.deleteNodes([tree], 'public')
  expect([await a.has(checkpointRoot!), await a.has('cas:sha256-' + tree)]).toEqual([true, false])
  await step()
  expect(await a.has('cas:sha256-' + tree)).toBe(true)
  expect(await step(checkpointRoot, 'x\n')).toMatchObject({ output: { stdout: '01' } })
})

it('a store that holds the checkpoint and lacks a page below it gets the page', async () => {
  const a = log(0), b = log(0)
  const stepA = await counter(a), stepB = await counter(b)
  const { output: { checkpointRoot } } = await stepA()
  await stepB()
  // The memory page the run wrote: the only leaf below the checkpoint's memory.
  const { memoryRoot } = JSON.parse(decodeUtf8((await b.cas.get(parseCasRef(checkpointRoot!), 'public'))!.bytes)) as { memoryRoot: string }
  const leaves: string[] = []
  const walk = async (hash: string): Promise<void> => {
    const { links } = (await b.cas.get(hash, 'public'))!
    if (links.length === 0) leaves.push(hash)
    for (const link of links) await walk(link)
  }
  await walk(parseCasRef(memoryRoot))
  const page = leaves.at(-1)!
  const tree = (await b.cas.get(parseCasRef(memoryRoot), 'public'))!.links[0]!
  await b.cas.deleteNodes([page], 'public')
  expect([await b.has(checkpointRoot!), await b.has(memoryRoot), await b.has('cas:sha256-' + page)]).toEqual([true, true, false])
  expect(await stepB()).toMatchObject({ remembered: 1, copied: 1 })
  expect(await b.has('cas:sha256-' + page)).toBe(true)
  expect(await stepB(checkpointRoot, 'x\n')).toMatchObject({ output: { stdout: '01' }, remembered: 0 })
  // Gone from the run's store as well (which keeps the node it read last in memory): the program runs again.
  for (const l of [a, b]) await l.cas.deleteNodes([page, tree], 'public')
  expect(await stepB()).toMatchObject({ remembered: 0, copied: 0 })
  expect(await b.has('cas:sha256-' + page)).toBe(true)
})

it('a second log has the blob of a one-shot run\'s long stdout', async () => {
  const program = wat(`(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 8) (func (export "_start")
      (memory.fill (i32.const 1024) (i32.const 97) (i32.const 300000))
      (i32.store (i32.const 0) (i32.const 1024)) (i32.store (i32.const 4) (i32.const 300000))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
  const run = async (l: ReturnType<typeof log>) => l.ask(await l.describe('cas:sha256-' + await l.cas.put(program, [], 'public')), { args: ['long'] })
  const a = log(), b = log()
  const first = await run(a), second = await run(b)
  expect(first.remembered).toBe(0)
  expect(second).toMatchObject({ output: first.output, remembered: 1 })
  expect(await readBlobDag(new ContentAddressedStore({ store: b.store }), parseCasRef(second.output.stdoutRef!), 'public')).toEqual(utf8('a'.repeat(300_000)))
})
