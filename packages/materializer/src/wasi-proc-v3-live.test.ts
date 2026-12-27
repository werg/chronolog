import binaryen from 'binaryen'
import { afterEach, describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { utf8 } from '@chronolog/canonical'
import { computeCasHash, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import { openLiveProcess } from './wasi-proc-v3-live.js'
import { clearWarmContinuationInstances, LiveProcessRefusedError, putWasmContinuationProgram } from './wasi-proc-v3-quantum.js'
import { executeWasiProcV3, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

// A live process takes the steps of an ordinary one and writes nothing down (`wasi-proc-v3-live.ts`): both come to the same checkpoint.

const PAGE = 4096
/**
 * Of each byte typed: a letter adds one on a page of its own and prints the sum over all pages, `!` traps after it has written,
 * `+` grows the memory and writes there, `#` writes a file on the drive, `*` shows a frame, `.` ends the program. The memory from page 256 on is never touched.
 */
const WAT = `(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "chronolog_proc" "present_frame" (func $show (param i32 i32) (result i32)))
  (memory (export "memory") 32 40)
  (global $count (mut i32) (i32.const 0))
  (data (i32.const 200) "mnt/file") (data (i32.const 300) "{\\"shown\\":7}")
  (data (i32.const ${300 * PAGE}) "large")
  (func $bump (param $at i32) (i32.store (local.get $at) (i32.add (i32.load (local.get $at)) (i32.const 1))))
  (func (export "_start") (local $c i32) (local $i i32) (local $sum i32)
    (loop $again
      (i32.store (i32.const 0) (i32.const 100)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (local.set $c (i32.load8_u (i32.const 100)))
      (if (i32.eq (local.get $c) (i32.const 46)) (then (return)))
      (global.set $count (i32.add (global.get $count) (i32.const 1)))
      (call $bump (i32.mul (local.get $c) (i32.const ${PAGE})))
      (if (i32.eq (local.get $c) (i32.const 33)) (then (unreachable)))
      (if (i32.eq (local.get $c) (i32.const 43)) (then (i32.store (i32.mul (memory.grow (i32.const 1)) (i32.const 65536)) (i32.const 100))))
      (if (i32.eq (local.get $c) (i32.const 42)) (then (drop (call $show (i32.const 300) (i32.const 11)))))
      (if (i32.eq (local.get $c) (i32.const 35)) (then
        (drop (call $open (i32.const 3) (i32.const 0) (i32.const 200) (i32.const 8) (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 12)))
        (drop (call $write (i32.load (i32.const 12)) (i32.const 0) (i32.const 1) (i32.const 8))) (drop (call $close (i32.load (i32.const 12))))))
      (local.set $sum (global.get $count)) (local.set $i (i32.const ${40 * PAGE}))
      (loop $l (local.set $sum (i32.add (local.get $sum) (i32.load (local.get $i))))
        (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const ${PAGE}))) (i32.const ${128 * PAGE}))))
      (i32.store8 (i32.const 102) (i32.const 10))
      (i32.store8 (i32.const 101) (i32.add (i32.const 48) (i32.rem_u (local.get $sum) (i32.const 10))))
      (i32.store8 (i32.const 100) (i32.add (i32.const 48) (i32.div_u (local.get $sum) (i32.const 10))))
      (i32.store (i32.const 0) (i32.const 100)) (i32.store (i32.const 4) (i32.const 3))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
      (br $again))))`

const MADE = computeCasHash(utf8('made'))
/** Of each byte typed: `p` stores a node, `g` reads it, `l` makes a symbolic link in /tmp, `r` reads that, `d` makes one on the drive, `u` removes the first. It prints how the call ended. */
const KNOWS = `(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_symlink" (func $link (param i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_readlink" (func $readlink (param i32 i32 i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
  (import "chronolog_proc" "cas_put" (func $put (param i32 i32 i32 i32 i32) (result i32)))
  (import "chronolog_proc" "cas_get" (func $get (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 2)
  (data (i32.const 200) "made") (data (i32.const 300) "${MADE}") (data (i32.const 400) "tmp/l") (data (i32.const 410) "mnt/l")
  (func $does (param $c i32) (result i32)
    (if (i32.eq (local.get $c) (i32.const 112)) (then (return (call $put (i32.const 200) (i32.const 4) (i32.const 0) (i32.const 0) (i32.const 500)))))
    (if (i32.eq (local.get $c) (i32.const 103)) (then (return (call $get (i32.const 300) (i32.const 64) (i32.const 600) (i32.const 64)))))
    (if (i32.eq (local.get $c) (i32.const 108)) (then (return (call $link (i32.const 200) (i32.const 4) (i32.const 3) (i32.const 400) (i32.const 5)))))
    (if (i32.eq (local.get $c) (i32.const 114)) (then (return (call $readlink (i32.const 3) (i32.const 400) (i32.const 5) (i32.const 600) (i32.const 64) (i32.const 700)))))
    (if (i32.eq (local.get $c) (i32.const 117)) (then (return (call $unlink (i32.const 3) (i32.const 400) (i32.const 5)))))
    (call $link (i32.const 200) (i32.const 4) (i32.const 3) (i32.const 410) (i32.const 5)))
  (func (export "_start") (local $n i32)
    (loop $again
      (i32.store (i32.const 0) (i32.const 100)) (i32.store (i32.const 4) (i32.const 1))
      (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
      (local.set $n (i32.add (call $does (i32.load8_u (i32.const 100))) (i32.const 10)))
      (i32.store8 (i32.const 100) (i32.add (i32.const 48) (i32.div_u (local.get $n) (i32.const 10))))
      (i32.store8 (i32.const 101) (i32.add (i32.const 48) (i32.rem_u (local.get $n) (i32.const 10))))
      (i32.store (i32.const 4) (i32.const 2))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
      (br $again))))`
/** What it prints of each: 10 more than the call answered. */
const STORED = '74', READ = '14', UNKNOWN = '07', OK = '10', MISSING = '54', THERE = '30'

afterEach(() => { clearWarmContinuationInstances() })

type Output = Record<string, JsonValue>
async function setup(partition: 'public' | 'private', wat = WAT) {
  const module = binaryen.parseText(wat), store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const program = await putWasmContinuationProgram(cas, await compileWasmContinuation(module.emitBinary(), { allowWasi: true, maxMemoryBytes: 4 << 20, polls: 'io+fuel', residency: true }), partition)
  module.dispose()
  const context = {}
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxMemoryBytes: 4 << 20, maxFuel: 2 ** 40 } as const
  const quantum = { entry: '_start', tty: { cols: 80, rows: 24, raw: true }, quantumFuel: 1_000_000_000 }
  const given = (more: Output = {}) => ({ cas: new ContentAddressedStore({ store }), descriptor, partition, context, inputs: { timeMs: 5, quantum: { ...quantum, ...more } } })
  const step = async (more: Output) => (await executeWasiProcV3(given(more))).output as Output
  const typed = (data: string) => [{ kind: 'stdin' as const, data }]
  /** Ordinary steps from `from` on, of which the last saves its memory. */
  const ordinary = async (texts: readonly string[], from?: string) => {
    const outputs: Output[] = []
    let ref = from ?? (await step({})).checkpointRoot as string
    for (const [i, data] of texts.entries()) {
      const output = await step({ checkpointRoot: ref, deliveries: typed(data), ...(i === texts.length - 1 ? { save: true } : {}) })
      outputs.push(output)
      ref = output.checkpointRoot as string
    }
    return { outputs, ref }
  }
  const open = (checkpointRoot?: string) => openLiveProcess(given(checkpointRoot === undefined ? {} : { checkpointRoot }))
  return { step, ordinary, open, typed }
}

describe.each(['public', 'private'] as const)('a live process (%s)', partition => {
  const texts = ['a', 'b', 'a', '+', 'c', 'b', '+', 'a']

  it('comes to the checkpoint of the same ordinary steps, from a saved one, a noted one and its start, and goes on as an ordinary one', async () => {
    const s = await setup(partition), all = await s.ordinary(texts)
    const seen = (outputs: readonly Output[]) => outputs.map(o => [o.stdoutDelta, o.quantumFuelUsed])
    const began = (await s.step({})).checkpointRoot as string
    const noted = (await s.step({ checkpointRoot: began, deliveries: s.typed('a') })), saved = await s.ordinary(['a'], began)
    expect([noted.memoryRoot === undefined, saved.outputs[0]!.memoryRoot === undefined]).toEqual([true, false])
    for (const [from, done] of [[undefined, 0], [began, 0], [noted.checkpointRoot as string, 1], [saved.ref, 1]] as const) {
      const live = await s.open(from), said: Output[] = []
      if (from === undefined) await live.step([])
      for (const text of texts.slice(done)) {
        const out = await live.step(s.typed(text))
        expect(out).toMatchObject({ status: 'suspended', waitReason: 'stdin' })
        said.push({ stdoutDelta: out.stdoutDelta, quantumFuelUsed: out.fuelUsed })
      }
      expect(seen(said)).toEqual(seen(all.outputs.slice(done)))
      expect(await live.checkpoint()).toBe(all.ref)
      live.close()
    }
    // Live, ordinary and live again
    const live = await s.open(began)
    for (const text of texts.slice(0, 3)) await live.step(s.typed(text))
    const middle = await s.ordinary(texts.slice(3, 5), await live.checkpoint()), again = await s.open(middle.ref)
    for (const text of texts.slice(5)) await again.step(s.typed(text))
    expect(await again.checkpoint()).toBe(all.ref)
    // Between two checkpoints of one process only what changed is written, and going back below one is no hindrance
    for (const text of texts.slice(3)) { await live.step(s.typed(text)); await live.checkpoint() }
    expect(await live.checkpoint()).toBe(all.ref)
  })

  it('goes back to a save and comes to the same again, also after the memory has grown', async () => {
    const s = await setup(partition), live = await s.open((await s.step({})).checkpointRoot as string)
    await live.step(s.typed('a'))
    const save = live.save(), at = await live.digest(), held = live.held
    for (const seven of [['a', 'b', 'c', 'd', 'a', 'b', 'e'], ['a', '+', 'c', 'd', '+', 'b', 'e']]) {
      const run = async () => { const said: string[] = []; for (const text of seven) said.push((await live.step(s.typed(text))).stdoutDelta); return { said, digest: await live.digest() } }
      const first = await run()
      live.restore(save)
      expect(await live.digest()).toBe(at)
      // Once without asking for the digest in between, which reads the memory
      const second = await run()
      live.restore(save)
      const third = await run()
      expect(second).toEqual(first)
      expect(third).toEqual(first)
      expect(first.digest).not.toBe(at)
      expect(first.digest).toBe((await s.ordinary(['a', ...seven])).ref.slice(-64))
      live.restore(save)
    }
    live.drop(save)
    expect(live.held).toBe(held)
    // The part of its memory that it does not change is in no save
    expect(held).toBeLessThanOrEqual(8 * PAGE)
    expect(() => { live.restore(save) }).toThrow('LIVE_PROCESS_SAVE_GONE')
  })

  it('knows the content it made and has the link it made in a later step, and neither after going back to before them', async () => {
    const s = await setup(partition, KNOWS), began = (await s.step({})).checkpointRoot as string, live = await s.open(began)
    const type = async (texts: string) => { const said: string[] = []; for (const text of texts) said.push((await live.step(s.typed(text))).stdoutDelta); return said }
    expect(await type('gr')).toEqual([UNKNOWN, MISSING])
    const before = live.save(), at = await live.digest()
    for (const [texts, says] of [['pglr', [STORED, READ, OK, OK]], ['lrpg', [OK, OK, STORED, READ]]] as const) {
      expect(await type(texts)).toEqual(says)
      const { ref, outputs } = await s.ordinary([...'gr', ...texts], began)
      expect(outputs.slice(2).map(o => o.stdoutDelta)).toEqual(says)
      expect(await live.checkpoint()).toBe(ref)
      // A save has both, and an ordinary process that goes on from the checkpoint
      const after = live.save()
      expect(await type('lug')).toEqual([THERE, OK, READ])
      live.restore(after)
      expect(await type('rg')).toEqual([OK, READ])
      expect((await s.ordinary([...'rg'], ref)).outputs.map(o => o.stdoutDelta)).toEqual([OK, READ])
      // The node is in the store by now, but this process has not heard of it
      live.restore(before)
      expect(await live.digest()).toBe(at)
      expect(await type('gr')).toEqual([UNKNOWN, MISSING])
      live.restore(before)
    }
    await expect(live.step(s.typed('d'))).rejects.toThrow('LIVE_PROCESS_REFUSED:writes')
    expect(await live.digest()).toBe(at)
  })

  it('gives a frame in the step that shows it, unless none is asked for, and comes to the same either way', async () => {
    const s = await setup(partition), began = (await s.step({})).checkpointRoot as string, { ref, outputs } = await s.ordinary(['a', '*', 'b'], began)
    expect(outputs.map(({ frame }) => frame)).toEqual([undefined, { shown: 7 }, { shown: 7 }])
    for (const render of [true, false]) {
      const live = await s.open(began), frames: unknown[] = []
      for (const text of ['a', '*', 'b']) frames.push((await live.step(s.typed(text), { render })).frame)
      expect(frames).toEqual([undefined, render ? { shown: 7 } : undefined, undefined])
      expect(await live.checkpoint()).toBe(ref)
    }
  })

  it('stands where it stood after a step that traps, writes outside or ends it', async () => {
    const s = await setup(partition), began = (await s.step({})).checkpointRoot as string, live = await s.open(began)
    await live.step(s.typed('a'))
    const save = live.save(), at = await live.digest()
    await expect(live.step(s.typed('!'))).rejects.toThrow('LIVE_PROCESS_FAILED:wasi:wasm_continuation_guest_trap')
    expect(await live.digest()).toBe(at)
    await expect(live.step(s.typed('#'))).rejects.toThrow(LiveProcessRefusedError)
    expect(await live.step(s.typed('.'))).toMatchObject({ status: 'exited', exitCode: 0 })
    expect(await live.digest()).toBe(at)
    // Without going back, and after it
    const { ref, outputs } = await s.ordinary(['a', 'b'], began)
    expect((await live.step(s.typed('b'))).stdoutDelta).toBe(outputs[1]!.stdoutDelta)
    expect(await live.checkpoint()).toBe(ref)
    await expect(live.step(s.typed('!'))).rejects.toThrow('guest_trap')
    live.restore(save)
    await live.step(s.typed('b'))
    expect(await live.checkpoint()).toBe(ref)
    // One call at a time
    const running = live.step(s.typed('c'))
    expect(() => live.save()).toThrow('LIVE_PROCESS_BUSY')
    await running
    live.close()
    expect(() => live.save()).toThrow('LIVE_PROCESS_CLOSED')
  })
})
