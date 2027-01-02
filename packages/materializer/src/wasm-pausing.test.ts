/** The program of `compilePausing` against the canonical one: from start to end, at every fuel, and stopped anywhere. */
import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { setImmediate as breathe } from 'node:timers/promises'
import { describe, expect, it } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'
import { instrumentWasmModule, WASM_FUEL_GLOBAL_EXPORT } from './wasm-instrumentation.js'
import { assemble, PROGRAM, randomProgram } from './wasm-deep-calls-test-programs.js'
import { compareCall, compareFrames, compareFuels, comparePages, compareStops, compareTight, Host, MOST, ofRun, OPTIONS, reference, TINY } from './wasm-pausing-compare.fixture.js'
import { CALL_STOPS, compilePausing } from './wasm-pausing.js'
import { tightenWasmModule } from './wasm-tight.js'
import { manyStopsWat, nestedModule, randomModule } from './wasm-pausing-programs.fixture.js'
import { PausingRunner, type PausingOutcome } from './wasm-pausing-run.fixture.js'

/** Compares this many random programs, and lets the worker answer between them. `bench/pausing/search.ts` does the same with any number. */
async function programs<T>(count: number, compare: (seed: number) => T): Promise<T[]> {
  const out: T[] = []
  for (let seed = 0; seed < count; seed++) { out.push(compare(seed)); await breathe() }
  return out
}
const total = (list: readonly number[]): number => list.reduce((a, b) => a + b, 0)

describe('the tight form of the canonical module', () => {
  it('ends random programs as the canonical one does, at any fuel, with the same counters', async () => {
    const ends = (await programs(120, compareTight)).flat()
    for (const status of ['returned', 'trapped', 'fuel_exhausted']) expect(ends, status).toContain(status)
  }, 60_000)

  it('makes a NaN canonical where its bits are read, and not between two sums', () => {
    const bytes = assemble(`(module (memory (export "memory") 1 1)
      (func (export "run") (param f64 f64) (result i64) (local $s v128) (local $i i32)
        (loop $l
          (local.set $s (f64x2.add (f64x2.mul (local.get $s) (local.get $s)) (f64x2.sub (f64x2.mul (f64x2.splat (local.get 0)) (f64x2.splat (local.get 1))) (local.get $s))))
          (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 4))))
        (v128.store (i32.const 0) (local.get $s))
        (i64.reinterpret_f64 (f64.sub (f64x2.extract_lane 1 (local.get $s)) (local.get 0)))))`)
    // How often a canonical NaN of two lanes is in the code: for each vector operation, or once for the store and once for the lane
    const often = (code: Uint8Array): number => Buffer.from(code).toString('hex').split('fd0c000000000000f87f000000000000f87f').length - 1
    expect(often(instrumentWasmModule(bytes, OPTIONS).bytes)).toBe(4)
    expect(often(tightenWasmModule(bytes, OPTIONS).bytes)).toBe(2)
    for (const args of [[Infinity, 0], [NaN, 1], [2, 3]]) {
      for (const fuel of [1000n, 40n]) expect(reference(bytes, 'run', args, fuel, tightenWasmModule)).toEqual(reference(bytes, 'run', args, fuel))
    }
    expect(reference(bytes, 'run', [Infinity, 0], 1000n, tightenWasmModule).value).toContain(String(0x7ff8000000000000n))
  })

  it('tells the values apart that one local holds: loaded bits stay, results become canonical where they are read', () => {
    // $x is a loaded NaN with bits of its own, then the result of 0 * infinity, on each way; the loop hands one of the two on
    const bytes = assemble(`(module (memory (export "memory") 1 1) (data (i32.const 64) "\\ef\\be\\ad\\de\\00\\00\\f8\\7f")
      (func (export "run") (param i32 f64) (result i64) (local $x f64) (local $i i32)
        (local.set $x (f64.load (i32.const 64)))
        (f64.store (i32.const 0) (local.get $x))
        (local.set $x (f64.mul (local.get 1) (f64.const 0)))
        (loop $l
          (local.set $x (f64.add (local.get $x) (f64.const 1)))
          (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 3))))
        (f64.store (i32.const 8) (local.get $x))
        (if (i32.eq (local.get 0) (i32.const 1)) (then (local.set $x (f64.load (i32.const 64)))))
        (block $b
          (br_if $b (i32.ne (local.get 0) (i32.const 2)))
          (local.set $x (f64.load (i32.const 64)))
          (local.set $x (f64.sub (local.get $x) (local.get 1))))
        (i64.reinterpret_f64 (local.get $x))))`)
    const loaded = 0x7ff80000deadbeefn, canonical = 0x7ff8000000000000n
    for (const [way, want] of [[0, canonical], [1, loaded], [2, canonical]] as const) {
      const seen = reference(bytes, 'run', [way, Infinity], 1000n, tightenWasmModule)
      expect(seen).toEqual(reference(bytes, 'run', [way, Infinity], 1000n))
      expect(seen.value).toContain(String(want))
      expect(compareCall(bytes, 'run', [way, Infinity], 1000n)).toBe('returned')
    }
  })
})

describe('the pausing pass', () => {
  it('runs random programs as the canonical module does, at any fuel', async () => {
    const ends = (await programs(40, compareFuels)).flat()
    for (const status of ['returned', 'trapped', 'fuel_exhausted']) expect(ends, status).toContain(status)
  }, 60_000)

  it('ends the same when it is stopped wherever it can be, each time in a fresh instance', async () => {
    expect(total(await programs(25, compareStops))).toBeGreaterThan(100)
  }, 60_000)

  it('asks for every page before it reaches it, also where it has left a check out', async () => {
    const all = await programs(15, comparePages)
    expect(total(all.map(p => p.misses))).toBeGreaterThan(100)
    expect(total(all.map(p => p.leftOut))).toBeGreaterThan(100)
  }, 60_000)

  it('checks an address again once it is another one, or on a way where it was not checked', () => {
    const PAGES_WAT: Record<string, string> = {
      'a pointer that a loop moves': `(local.set $s (i32.load (local.get $p)))
        (loop $l (local.set $s (i32.add (local.get $s) (i32.load (local.get $p)))) (local.set $p (i32.add (local.get $p) (i32.const 12288)))
          (br_if $l (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 5))))`,
      'a pointer that moves while its old value waits': `(i32.store (local.get $p) (block (result i32) (local.set $p (i32.add (local.get $p) (i32.const 20000))) (i32.const 7)))
        (local.set $s (i32.load (local.get $p)))`,
      'a check moved down only where nothing has left': `(block $out (block $left (local.set $s (i32.load (i32.add (local.get $p) (i32.const 100)))) (br_if $left (i32.and (local.get $q) (i32.const 1)))
        (local.set $s (i32.add (i32.load (local.get $p)) (i32.load offset=8 (local.get $p)))) (br $out)) (local.set $s (i32.add (local.get $s) (i32.load8_u offset=4196 (local.get $p)))))`,
      'one arm checks': `(if (i32.and (local.get $q) (i32.const 1)) (then (local.set $s (i32.load offset=9000 (local.get $p)))) (else (nop))) (local.set $s (i32.add (local.get $s) (i32.load offset=9000 (local.get $p))))`,
      'both arms check their own': `(local.set $r (local.get $p)) (if (i32.and (local.get $q) (i32.const 1)) (then (local.set $s (i32.load (local.get $r)))) (else (local.set $r (i32.add (local.get $p) (i32.const 30000))) (local.set $s (i32.load offset=200 (local.get $r)))))
        (local.set $s (i32.add (local.get $s) (i32.load offset=4 (local.get $r)))) (local.set $s (i32.add (local.get $s) (i32.load8_u offset=4100 (local.get $r)))) (i32.store offset=300 (local.get $r) (local.get $s))`,
      'sizes that are known': `(memory.fill (local.get $p) (i32.const 3) (i32.const 9000)) (local.set $s (i32.load offset=8996 (local.get $p))) (memory.copy (i32.add (local.get $p) (i32.const 40000)) (local.get $p) (i32.const 9001))
        (local.set $s (i32.add (local.get $s) (i32.load offset=48998 (local.get $p))))`,
      'an address that wraps round': `(local.set $p (i32.sub (i32.and (local.get $p) (i32.const 4095)) (i32.const 6144))) (local.set $s (i32.load (i32.add (local.get $p) (i32.const 10000)))) (i32.store (i32.const 65536) (local.get $s)) (local.set $s (i32.load (local.get $p)))`,
    }
    for (const [name, body] of Object.entries(PAGES_WAT)) {
      const bytes = assemble(`(module (memory (export "memory") 4 4) (func (export "run") (param $p i32) (param $q i32) (result i32) (local $s i32) (local $r i32) (local $n i32)
        (i32.store (i32.const 0) (i32.const 77)) ${body} (local.get $s)))`)
      for (const p of [65_536, 65_636, 68_136, 69_532, 69_536, 69_628]) for (const q of [0, 1]) {
        const expected = reference(bytes, 'run', [p, q], MOST)
        expect(expected.status, name).toBe(name === 'an address that wraps round' ? 'trapped' : 'returned')
        for (const pages of ['checked', 'proved'] as const) {
          const host = new Host(), runner = new PausingRunner(compilePausing(bytes, { ...OPTIONS, pages }), host.imports)
          expect(ofRun(runner.start('run', [p, q], MOST), MOST, host), `${name}, ${p}, ${q}, ${pages}`).toEqual(expected)
        }
      }
    }
  })

  it('writes the same frames at a stop whether it was stopped before or not', async () => {
    expect(total(await programs(15, compareFrames))).toBeGreaterThan(15)
  }, 60_000)

  describe('where it waits', () => {
    // Adds up what it reads, byte by byte, until there is nothing left; `yields` and awaits input between
    const READS = (call: string): string => `(module (type $read (func (param i32 i32 i32 i32) (result i32)))
      (import "wasi_snapshot_preview1" "fd_read" (func $read (type $read))) (import "wasi_snapshot_preview1" "sched_yield" (func $yield (result i32)))
      (import "chronolog_proc" "await_input" (func $await (param i32) (result i32)))
      (memory (export "memory") 1 1) (table 1 1 funcref) (elem (i32.const 0) $read) (data (i32.const 8) "\\20\\00\\00\\00\\01")
      (func (export "run") (param $x i64) (result i64) (local $s i64) (local $e i32)
        (loop $l (local.set $e ${call})
          (if (i32.eqz (local.get $e)) (then (if (i32.load (i32.const 16)) (then
            (local.set $s (i64.add (i64.mul (local.get $s) (local.get $x)) (i64.load8_u (i32.const 32)))) (drop (call $yield)) (local.set $s (i64.add (local.get $s) (i64.extend_i32_u (call $await (i32.const 5))))) (br $l)))))
          (if (local.get $e) (then (local.set $s (i64.add (local.get $s) (i64.const 1000000))))))
        (local.get $s)))`
    /** Hands out `bytes`, each only when it has been asked for `blocked` times before. */
    const input = (memory: () => WebAssembly.Memory, bytes: readonly number[], blocked: number): { readonly imports: WebAssembly.Imports; readonly asked: () => number } => {
      let next = 0, refused = 0, awaited = 0, asked = 0
      return { asked: () => asked, imports: {
        wasi_snapshot_preview1: { sched_yield: () => 0, fd_read: (_fd: number, _iovs: number, _n: number, size: number) => {
          asked++
          if (refused < blocked) { refused++; return CALL_STOPS }
          refused = 0
          const view = new DataView(memory().buffer), byte = bytes[next++]
          view.setUint32(size, byte === undefined ? 0 : 1, true)
          if (byte !== undefined) view.setUint8(32, byte)
          return 0
        } },
        chronolog_proc: { await_input: () => { if (awaited < blocked) { awaited++; return 0 } awaited = 0; return 3 } },
      } }
    }
    const WAITING = { ...OPTIONS, allowProcImports: true, memoryMaxBytes: 1 << 16 }

    it.each([['called', '(call $read (i32.const 0) (i32.const 8) (i32.const 1) (i32.const 16))'], ['called through the table', '(call_indirect (type $read) (i32.const 0) (i32.const 8) (i32.const 1) (i32.const 16) (i32.const 0))']])('stops and asks again: %s', (_, call) => {
      const bytes = assemble(READS(call)), text = [3, 1, 4, 1, 5]
      let memory!: WebAssembly.Memory
      const direct = input(() => memory, text, 0), e = new WebAssembly.Instance(new WebAssembly.Module(instrumentWasmModule(bytes, WAITING).bytes), direct.imports).exports as Record<string, WebAssembly.ExportValue>
      memory = e['memory'] as WebAssembly.Memory
      const fuel = e[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
      fuel.value = 10_000n
      const value = (e['run'] as (x: bigint) => bigint)(7n), used = 10_000n - (fuel.value as bigint)
      // By hand: s = 7s + byte + 3
      expect(value).toBe(text.reduce((s, b) => 7n * s + BigInt(b) + 3n, 0n))
      for (const pages of [undefined, 'checked', 'proved'] as const) {
        const program = compilePausing(bytes, pages === undefined ? WAITING : { ...WAITING, pages })
        const host = input(() => memory, text, 1), runner: PausingRunner = new PausingRunner(program, { ...host.imports, wasi_snapshot_preview1: { ...host.imports['wasi_snapshot_preview1'], fd_read: (...a: number[]) => runner.host(() => (host.imports['wasi_snapshot_preview1']!['fd_read'] as (...a: number[]) => number)(...a)) } }, () => true)
        const take = (exports: Record<string, WebAssembly.ExportValue>): void => { memory = exports['memory'] as WebAssembly.Memory }
        let outcome = runner.start('run', [7n], 10_000n, -1n, take), stops = 0
        for (; outcome.status === 'stopped'; stops++) outcome = runner.resume(outcome.state, -1n, take)
        expect(outcome).toMatchObject({ status: 'returned', value })
        expect(10_000n - ((outcome.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint)).toBe(used)
        // Six reads, of which five bring something: a yield and a wait for input follow
        expect(stops).toBe(6 + 5 + 5)
        expect(host.asked()).toBe(12)
      }
    })

    it('goes on with the wait alone on the stack in a program none of whose functions returns such a value', () => {
      const bytes = assemble(`(module (import "chronolog_proc" "await_input" (func $await (param i32) (result i32))) (memory (export "memory") 1 1)
        (func (export "run") (local ${'i32 '.repeat(30)}) (i32.store (i32.const 0) (call $await (i32.const 5)))))`)
      // The caller weighs more than half of the stack, so its frame does not come back with that of the wait
      let ready = false
      const runner = new PausingRunner(compilePausing(bytes, WAITING), { chronolog_proc: { await_input: () => ready ? 3 : 0 } }, () => true, [], TINY), stopped = runner.start('run', [], 10_000n)
      if (stopped.status !== 'stopped') throw new Error(stopped.status)
      ready = true
      const ended = runner.resume(stopped.state)
      expect(ended).toMatchObject({ status: 'returned', value: undefined })
      expect(new DataView((ended.exports['memory'] as WebAssembly.Memory).buffer).getUint32(0, true)).toBe(3)
    })

    it('asks as often as it takes, and hands on an answer that no wait is for', () => {
      const bytes = assemble(READS('(call $read (i32.const 0) (i32.const 8) (i32.const 1) (i32.const 16))'))
      let memory!: WebAssembly.Memory
      const take = (e: Record<string, WebAssembly.ExportValue>): void => { memory = e['memory'] as WebAssembly.Memory }
      const host = input(() => memory, [], 3), runner = new PausingRunner(compilePausing(bytes, WAITING), host.imports, () => true)
      let outcome = runner.start('run', [7n], 10_000n, -1n, take), stops = 0
      for (; outcome.status === 'stopped'; stops++) outcome = runner.resume(outcome.state, -1n, take)
      expect(outcome).toMatchObject({ status: 'returned', value: 0n })
      expect([stops, host.asked()]).toEqual([3, 4])
      // EAGAIN of a descriptor that does not block
      const refusing = new PausingRunner(compilePausing(bytes, WAITING), { wasi_snapshot_preview1: { sched_yield: () => 0, fd_read: () => 6 }, chronolog_proc: { await_input: () => 3 } }, () => true)
      expect(refusing.start('run', [7n], 10_000n)).toMatchObject({ status: 'returned', value: 1_000_000n })
    })
  })

  describe('signals', () => {
    // The handler takes a while and writes down which signal came, and at which round of the loop
    const HANDLED = `(module (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32))) (memory (export "memory") 1 1) (global $at (mut i32) (i32.const 0)) (global $round (mut i32) (i32.const 0))
      (func (export "raise") (param $n i32) (result i32) (local $i i32)
        (loop $l (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 20))))
        (i32.store (global.get $at) (i32.add (i32.mul (global.get $round) (i32.const 100)) (local.get $n))) (global.set $at (i32.add (global.get $at) (i32.const 4))) (i32.const 0))
      (func (export "run") (param $rounds i32) (result i32) (local $s i32)
        (loop $l (global.set $round (i32.add (global.get $round) (i32.const 1))) (local.set $s (i32.add (i32.mul (local.get $s) (i32.const 3)) (global.get $round))) (br_if $l (i32.lt_u (global.get $round) (local.get $rounds)))) (local.get $s))
      (func (export "wait") (result i32) (call $read (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))))`
    const bytes = assemble(HANDLED), program = compilePausing(bytes, OPTIONS), blocked = { wasi_snapshot_preview1: { fd_read: () => CALL_STOPS } }
    const log = (outcome: PausingOutcome & { readonly exports: Record<string, WebAssembly.ExportValue> }): number[] => {
      const words = new Uint32Array((outcome.exports['memory'] as WebAssembly.Memory).buffer, 0, 8)
      return [...words.subarray(0, words.indexOf(0))]
    }

    it('are raised where the program goes on after a stop, also when the handler is stopped itself', () => {
      const plain = new PausingRunner(program, blocked).start('run', [9], 100_000n)
      expect(plain).toMatchObject({ status: 'returned', value: Array.from({ length: 9 }, (_, i) => i + 1).reduce((s, i) => 3 * s + i, 0) })
      for (const inHandler of [false, true]) {
        const signals: number[] = []
        let polls = 0
        const runner = new PausingRunner(program, blocked, () => inHandler || polls++ === 4, signals)
        let outcome = runner.start('run', [9], 100_000n, 100_000n), stops = 0
        for (; outcome.status === 'stopped'; stops++) {
          if (stops === (inHandler ? 4 : 0)) signals.push(2, 15)
          outcome = runner.resume(outcome.state, 100_000n)
        }
        // At the head of the fifth round, which has not begun. A signal still queued when a handler is stopped interrupts the handler
        expect(outcome).toMatchObject({ status: 'returned', value: plain.status === 'returned' ? plain.value : null })
        expect(log(outcome)).toEqual(inHandler ? [415, 402] : [402, 415])
        // Nine rounds, and twenty in each of two handlers
        expect(stops).toBe(inHandler ? 9 + 2 * 20 : 1)
      }
    })

    it('end a wait, whether they came before or during it', () => {
      const before = new PausingRunner(program, blocked, () => true, [2]).start('wait', [], 10_000n)
      expect(before).toMatchObject({ status: 'returned', value: 27 })
      expect(log(before)).toEqual([2])
      const signals: number[] = [], runner = new PausingRunner(program, blocked, () => true, signals), stopped = runner.start('wait', [], 10_000n)
      if (stopped.status !== 'stopped') throw new Error(stopped.status)
      // It raises them by itself there: nothing is put on top, and frames with something on top are none of its own
      expect(program.withSignals(stopped.state.frames)).toBe(stopped.state.frames)
      const between = new PausingRunner(program, blocked, () => true).start('run', [9], 10_000n, 10_000n)
      if (between.status !== 'stopped') throw new Error(between.status)
      const top = program.withSignals(between.state.frames).subarray(0, 8)
      expect(program.unpackFrames(program.withSignals(between.state.frames), 'run')).not.toBeNull()
      expect(program.unpackFrames(new Uint8Array([...top, ...stopped.state.frames]), 'wait')).toBeNull()
      expect(program.unpackFrames(new Uint8Array([...top, ...top, ...between.state.frames]), 'run')).toBeNull()
      signals.push(15)
      const after = runner.resume(stopped.state)
      expect(after).toMatchObject({ status: 'returned', value: 27 })
      expect(log(after)).toEqual([15])
    })

    it('are left to a program that does not export how to raise them', () => {
      const other = compilePausing(assemble(HANDLED.replace('"raise"', '"other"')), OPTIONS), stopped = new PausingRunner(other, blocked, () => true).start('run', [9], 10_000n, 10_000n)
      if (stopped.status !== 'stopped') throw new Error(stopped.status)
      expect(other.withSignals(stopped.state.frames)).toBe(stopped.state.frames)
      expect([program.entries.has('raise'), other.entries.has('other')]).toEqual([false, true])
    })
  })

  it('refuses frames that are none of its own', () => {
    for (let seed = 0, seen = 0; seen < 5; seed++) {
      const { bytes, entry, args } = randomModule(seed), program = compilePausing(bytes, OPTIONS)
      let polls = 0
      const host = new Host(), runner = new PausingRunner(program, host.imports, () => polls++ >= 4)
      let outcome = runner.start(entry, args, MOST, MOST)
      if (outcome.status !== 'stopped') continue
      seen++
      const { state } = outcome, { frames } = state
      const changed = (at: number, value: number): Uint8Array => { const copy = frames.slice(); new DataView(copy.buffer).setUint32(copy.length - at, value, true); return copy }
      const words = new Uint8Array(12)
      for (const [name, bad] of Object.entries({
        'no such function': changed(4, 1000), 'no such place': changed(8, 100_000), 'a frame too many': new Uint8Array([...words, ...frames]),
        'cut off': frames.slice(4), 'nothing': new Uint8Array(0), 'of another function': changed(4, (new DataView(frames.buffer).getUint32(frames.length - 4, true) + 1) % program.functions),
      })) expect(() => runner.resume({ ...state, frames: bad }, MOST), `program ${seed}: ${name}`).toThrow('PAUSING_FRAMES_INVALID')
      while (outcome.status === 'stopped') outcome = runner.resume(outcome.state, MOST)
      expect(ofRun(outcome, MOST, host), `program ${seed}, with its own`).toEqual(reference(bytes, entry, args, MOST))
    }
  })

  it('goes on under thousands of blocks in a function no engine would take with a table in each', async () => {
    const N = 4000, bytes = nestedModule(N)
    const { bytes: resumed } = compilePausing(bytes, OPTIONS).resumeModule()
    expect(resumed.length).toBeLessThan(200 * N)
    for (const x of [0, N - 5]) {
      await breathe()
      expect(compareCall(bytes, 'run', [x], 500_000n, 4)).toBe('returned')
    }
  }, 60_000)

  it('writes the frames of a function with many stops in several places, each as the canonical module goes on', () => {
    const bytes = assemble(manyStopsWat(7, 12))
    for (const x of [0, 3, 1001]) expect(compareCall(bytes, 'run', [x], 1_000_000n, 40)).toBe('returned')
  }, 60_000)

  it('goes on in functions that call others, wherever those lie among a thousand', () => {
    // Each calls the next one and two far off, every one of which gives another number; an import and the table's functions come before them
    const N = 1000, far = (i: number, by: number) => `(call $leaf${(i * by + 13) % N})`
    const bytes = assemble(`(module (import "wasi_snapshot_preview1" "host" (func $host (param i32) (result i32))) (memory (export "memory") 1 1) (table 2 2 funcref) (elem (i32.const 0) $leaf0 $leaf999)
      ${Array.from({ length: N }, (_, i) => `(func $leaf${i} (result i32) (local $n i32) (loop $l (br_if $l (i32.lt_u (local.tee $n (i32.add (local.get $n) (i32.const 1))) (i32.const 3)))) (i32.const ${i * i + 1}))`).join('\n')}
      ${Array.from({ length: 60 }, (_, i) => `(func $chain${i} (result i32) (i32.add (i32.mul ${far(i, 271)} (i32.const 31)) (i32.xor ${i < 59 ? `(call $chain${i + 1})` : '(call_indirect (result i32) (i32.const 1))'} ${far(i, 613)})))`).join('\n')}
      (func (export "run") (param i32) (result i32) (i32.add (call $chain0) (local.get 0))))`)
    expect(compareCall(bytes, 'run', [5], 1_000_000n, 60)).toBe('returned')
  }, 60_000)

  it('is a program that V8 optimizes where a function has thousands of stops', () => {
    const at = join(ownedTempDir('pausing-many-stops-'), 'program.wasm')
    writeFileSync(at, compilePausing(assemble(manyStopsWat(48, 60)), OPTIONS).bytes)
    // V8 ends the process when its optimizer has used up its memory
    const { status, signal } = spawnSync(process.execPath, ['--no-liftoff', '--no-wasm-lazy-compilation', '-e', 'new WebAssembly.Module(require("node:fs").readFileSync(process.argv[1]))', at])
    expect([status, signal]).toEqual([0, null])
  }, 60_000)

  it('refuses a program one of whose functions no engine would take in the form that begins at a frame', () => {
    const deep = (operands: number): Uint8Array => assemble(`(module (func $work (loop $l (br_if $l (i32.const 0)))) (func (export "run") (result i32)
      ${'(i32.const 1) '.repeat(operands)} ${'(call $work) '.repeat(4000)} ${'(i32.add) '.repeat(operands - 1)}))`)
    expect(() => compilePausing(deep(20), OPTIONS)).not.toThrow()
    expect(() => compilePausing(deep(900), OPTIONS)).toThrow('WASM_MODULE_REJECTED:wasm_limit_function_size')
  }, 60_000)

  it('counts the depth of calls as the canonical module does, also where the program is resumed', () => {
    const bytes = assemble(PROGRAM)
    for (const [entry, args, end] of [
      ['sum', [1000], 'returned'], ['sum', [1023], 'returned'], ['sum', [1024], 'stack_exhausted'], ['sum', [100_000], 'stack_exhausted'], ['fib', [12], 'returned'],
      ['even', [901n], 'returned'], ['even', [5000n], 'stack_exhausted'], ['table', [2], 'returned'], ['table', [3], 'trapped'], ['ping', [300, 1.5, 0.25], 'returned'],
      ['edge', [40, 9], 'returned'], ['mark', [500], 'returned'], ['crash', [700], 'trapped'], ['size', [], 'returned'], ['grow', [], 'returned'],
    ] as const) expect(compareCall(bytes, entry, args, 200_000n, 8), `${entry}(${args.join()})`).toBe(end)
  }, 60_000)

  it('nests calls deeper than the engine\'s stack holds, and ends them at the same one however much of it there is', () => {
    const bytes = assemble(PROGRAM), plain = new WebAssembly.Instance(new WebAssembly.Module(bytes as BufferSource)).exports as Record<string, (...args: (number | bigint)[]) => number | bigint>
    const deep = compilePausing(bytes, { ...OPTIONS, maxDepth: 6000 }), shallow = compilePausing(bytes, OPTIONS), fuel = 10_000_000n
    const run = (program: typeof deep, entry: string, args: readonly (number | bigint)[], stack?: number, stopAt = -1) => {
      let polls = 0, longest = 0
      const runner = new PausingRunner(program, {}, () => polls++ === stopAt, [], stack)
      let outcome = runner.start(entry, args, fuel, fuel)
      while (outcome.status === 'stopped') { longest = Math.max(longest, outcome.state.frames.length); outcome = runner.resume(outcome.state, fuel) }
      return { status: outcome.status, value: outcome.status === 'returned' ? outcome.value : null, fuel: fuel - ((outcome.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint), moves: runner.moves, polls, longest }
    }
    for (const [entry, args] of [['sum', [5000]], ['even', [5000n]], ['ping', [2500, 1.5, 0.5]], ['mark', [5000]], ['edge', [5000, 9]]] as const) {
      const whole = run(deep, entry, args)
      expect(whole, entry).toMatchObject({ status: 'returned', value: plain[entry]!(...args) })
      expect(whole.moves, entry).toBeGreaterThan(3)
      expect(whole.moves, entry).toBeLessThan(20)
      expect(run(shallow, entry, args), entry).toMatchObject({ status: 'stack_exhausted' })
      const { status, value, fuel, polls } = whole, half = Math.floor(polls / 2)
      for (const [stack, stopAt] of [[100, -1], [undefined, half], [100, half]] as const) expect(run(deep, entry, args, stack, stopAt), `${entry}, ${stack}, ${stopAt}`).toMatchObject({ status, value, fuel })
    }
    expect(run(deep, 'sum', [5000], undefined, 5000).longest).toBeGreaterThan(5000 * 12)
    // `sum(n)` is n + 1 calls, each a unit of depth
    for (const stack of [undefined, 100]) expect([5999, 6000].map(n => run(deep, 'sum', [n], stack).status)).toEqual(['returned', 'stack_exhausted'])
    // A trap far down is a trap
    expect(run(deep, 'crash', [5000]).status).toBe('trapped')
  }, 60_000)

  it('nests functions with thousands of locals deeper than the engine\'s stack holds, with and without small ones between', () => {
    // 9,000 and 16,000 locals: 563 and 1,001 units of depth of the 1,024 the canonical program has
    const of = (locals: number): Uint8Array => assemble(`(module (memory (export "memory") 1 1)
      (func $small (param i32) (result i64) (if (result i64) (local.get 0) (then (i64.add (i64.const 1) (call $small (i32.sub (local.get 0) (i32.const 1))))) (else (i64.const 0))))
      (func $heavy (export "heavy") (param i32 i32) (result i64) (local i64 ${'i64 '.repeat(locals)})
        (local.set 2 (i64.extend_i32_u (local.get 0))) (local.set ${locals} (i64.mul (local.get 2) (i64.const 3)))
        (if (local.get 1) (then (local.set 2 (i64.add (local.get 2) (call $small (local.get 1))))))
        (if (local.get 0) (then (local.set 2 (i64.add (local.get 2) (call $heavy (i32.sub (local.get 0) (i32.const 1)) (local.get 1))))))
        (i64.add (local.get 2) (local.get ${locals}))))`)
    for (const locals of [9000, 16_000]) {
      const bytes = of(locals), deep = compilePausing(bytes, { ...OPTIONS, maxDepth: 100_000 }), shallow = compilePausing(bytes, OPTIONS), fuel = 100_000_000n
      const run = (program: typeof deep, args: readonly number[], stopAt = -1) => {
        let polls = 0
        const runner = new PausingRunner(program, {}, () => polls++ === stopAt, [])
        let outcome = runner.start('heavy', args, fuel, fuel)
        while (outcome.status === 'stopped') outcome = runner.resume(outcome.state, fuel)
        return { status: outcome.status, value: outcome.status === 'returned' ? outcome.value : null, fuel: (outcome.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global).value as bigint, polls }
      }
      // Each level gives four times its number, and what the small ones count
      const sum = (n: number, small: number): bigint => BigInt(4 * n * (n + 1) / 2 + small * (n + 1))
      for (const [n, small] of [[40, 0], [20, 2000]] as const) {
        const { polls, ...whole } = run(deep, [n, small])
        expect(whole, `${locals}, ${n}, ${small}`).toMatchObject({ status: 'returned', value: sum(n, small) })
        expect(run(deep, [n, small], Math.floor(polls / 2))).toMatchObject(whole)
      }
      // The canonical program ends at the second
      expect(run(shallow, [0, 0]).value).toBe(0n)
      expect(run(shallow, [1, 0]).status).toBe('stack_exhausted')
    }
    // More than the canonical program has for all: it runs nowhere
    expect(new PausingRunner(compilePausing(of(17_000), { ...OPTIONS, maxDepth: 100_000 }), {}, () => false, []).start('heavy', [0, 0], 1_000_000n, 1_000_000n).status).toBe('stack_exhausted')
  }, 60_000)

  it('runs programs that nest calls at random as the canonical module does', () => {
    for (let seed = 1; seed <= 25; seed++) {
      const { text, call } = randomProgram(seed), bytes = assemble(text)
      for (const depth of [3, 40]) { const { name, args } = call(depth); compareCall(bytes, name, args, 30_000n, 6) }
    }
  }, 60_000)
})

describe('a loop whose rounds are known on entry', () => {
  const COMPARE = ['ne', 'lt_s', 'lt_u', 'gt_s', 'gt_u', 'le_s', 'le_u', 'ge_s', 'ge_u'], STEPS = [1, 4, 16, -1, -8]
  const VALUES = [[0, 64], [64, 0], [0, 0], [5, 64], [-32, 32], [2147483632, -2147483600], [-16, 16], [16, -16], [2147483600, 2147483647], [-2147483600, -2147483648]] as const
  /** `mark` is in the loop alone, so it is in the code as often as the loop's own code is. */
  const mark = 77_777_777, often = (code: Uint8Array): number => Buffer.from(code).toString('hex').split('41f1968b25').length - 1
  const program = (step: number, on: string, extra = ''): Uint8Array => assemble(`(module (memory (export "memory") 1 1)
    (func (export "run") (param $i i32) (param $to i32) (result i32) (local $n i32) (local $s i32)
      (loop $l ${extra}
        (local.set $s (i32.add (i32.mul (local.get $s) (i32.const ${mark})) (local.get $i)))
        (local.set $n (i32.add (local.get $n) (i32.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const ${step})))
        (br_if $l ${on}))
      (i32.store (i32.const 0) (local.get $s)) (local.get $n)))`)
  /** Runs both to the end, out of fuel and at the last unit of it. */
  const agree = (bytes: Uint8Array, args: readonly number[], label: string): void => {
    const paused = compilePausing(bytes, OPTIONS), most = 2000n, used = reference(bytes, 'run', args, most).fuel ?? most
    for (const fuel of [most, used, used - 1n, used / 2n]) {
      const host = new Host()
      expect(ofRun(new PausingRunner(paused, host.imports).start('run', args, fuel), fuel, host), `${label}, fuel ${fuel}`).toEqual(reference(bytes, 'run', args, fuel))
    }
  }

  it('ends as the canonical one does, whatever is compared, also when it comes round zero', async () => {
    let atOnce = 0
    for (const op of COMPARE) for (const step of STEPS) {
      await breathe()
      for (const on of [`(i32.${op} (local.get $i) (local.get $to))`, `(i32.${op} (local.get $to) (local.get $i))`]) {
        const bytes = program(step, on)
        if (often(compilePausing(bytes, OPTIONS).bytes) === 2) atOnce++
        for (const args of VALUES) agree(bytes, args, `${step} ${on} ${args.join()}`)
      }
      for (const to of [0, 48, -1, 2147483647, -2147483648]) agree(program(step, `(i32.${op} (local.get $i) (i32.const ${to}))`), [16, 0], `${step} ${op} constant ${to}`)
    }
    // `!=` for each step and either way round; of the eight others half fit a step up, half a step down
    expect(atOnce).toBe(5 * 2 + 8 * 5)
  }, 120_000)

  it('counts down to zero', () => {
    const bytes = program(-4, '(local.get $i)')
    expect(often(compilePausing(bytes, OPTIONS).bytes)).toBe(2)
    for (const from of [64, 4, 0, 6, -4]) agree(bytes, [from, 0], `from ${from}`)
  })

  it('is asked as before when it may stop, and traps with the fuel it has used', () => {
    const load = program(4, '(i32.ne (local.get $i) (local.get $to))', '(drop (i32.load (local.get $i)))')
    expect(often(compilePausing(load, OPTIONS).bytes)).toBe(2)
    expect(compareCall(load, 'run', [0, 400], 5000n)).toBe('returned')
    // Where pages may be missing, each round may ask the host, so none is paid for ahead
    expect(often(compilePausing(load, { ...OPTIONS, pages: 'checked' }).bytes)).toBe(1)
    expect(often(compilePausing(load, { ...OPTIONS, exactTrap: true }).bytes)).toBe(1)
  })

  it('is no such loop when a round changes what it is compared with, or by how much it counts', () => {
    const on = '(i32.ne (local.get $i) (local.get $to))'
    for (const extra of [
      '(local.set $to (i32.sub (local.get $to) (i32.const 1)))', '(local.set $i (i32.shl (local.get $i) (i32.const 1)))',
      '(if (local.get $s) (then (local.set $i (i32.add (local.get $i) (i32.const 4)))))', '(br_if $l (i32.eq (local.get $n) (i32.const 3)))',
    ]) {
      const bytes = program(4, on, extra)
      expect(often(compilePausing(bytes, OPTIONS).bytes), extra).toBe(1)
      agree(bytes, [0, 64], extra)
    }
    expect(often(compilePausing(program(12, on), OPTIONS).bytes)).toBe(1)
  })
})
