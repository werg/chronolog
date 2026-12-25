import type { CborValue } from '@chronolog/canonical'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { afterEach, describe, expect, it } from 'vitest'
import { compileWasmContinuation } from './wasm-continuation-compiler.js'
import {
  clearWarmContinuationInstances, runContinuationParts, WASM_CONTINUATION_RESIDENT_PAGE as RESIDENT, type HeldContinuation, type WasmContinuationQuantumOptions,
} from './wasm-continuation-prototype.js'
import { assemble } from './wasm-deep-calls-test-programs.js'

const PAGE = 65_536
/** Adds up a word of each of 16 pages over and over, from calls of its own, and grows on the way. */
const PROGRAM = assemble(`(module
  (memory (export "memory") 2 4) (global $g (mut i32) (i32.const 1))
  (data (i32.const 0) "\\2a\\00\\00\\00")
  (func $add (param $i i32) (result i32)
    (if (i32.eq (local.get $i) (i32.const 150)) (then (drop (memory.grow (i32.const 1))) (i32.store (i32.const 131072) (i32.const 7))))
    (global.set $g (i32.add (global.get $g) (i32.const 3)))
    (i32.store (i32.add (i32.const 8) (i32.mul (i32.and (local.get $i) (i32.const 15)) (i32.const ${RESIDENT}))) (local.get $i))
    (i32.load (i32.mul (i32.and (local.get $i) (i32.const 15)) (i32.const ${RESIDENT}))))
  (func (export "run") (result i32) (local $i i32) (local $s i32)
    (loop $l
      (local.set $s (i32.add (local.get $s) (call $add (local.get $i))))
      (br_if $l (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (i32.const 400))))
    (i32.add (local.get $s) (global.get $g))))`)

describe('a process between two turns of a step', () => {
  afterEach(() => { clearWarmContinuationInstances(); resetPerfCounters() })

  const program = compileWasmContinuation(PROGRAM, { maxMemoryBytes: 4 * PAGE, residency: true })
  const options: WasmContinuationQuantumOptions = { entry: 'run', fuelPolicy: 'lifetime', maxFuel: 1_000_000, quantumFuel: 900, borrowMemory: true }
  type Row = readonly CborValue[]
  const bare = (row: Row): Row => [...row.slice(0, 9), new Uint8Array(0), ...row.slice(10)]

  /** Every state it stops in, saved and loaded each time. */
  const saved = async (): Promise<{ readonly rows: Row[]; readonly end: { readonly value: unknown; readonly fuel: number; readonly memory: Uint8Array } }> => {
    const rows: Row[] = []
    for (;;) {
      const step = await runContinuationParts(await program, options, rows.at(-1))
      if (step.status === 'returned') return { rows, end: { value: step.value, fuel: step.fuelUsed, memory: step.memory.slice() } }
      rows.push([...step.row.slice(0, 9), step.memory.slice(), ...step.row.slice(10)])
    }
  }

  it('goes on in its instance as it would from a checkpoint', async () => {
    const { rows, end } = await saved()
    expect(rows.length).toBeGreaterThan(8)
    let row: Row | undefined, held: HeldContinuation | undefined
    for (const expected of rows) {
      const turn = await runContinuationParts(await program, { ...options, ...(held === undefined ? {} : { held }) }, row)
      if (turn.status !== 'suspended') throw new Error('ended early')
      expect(bare(turn.row)).toEqual(bare(expected))
      expect(Buffer.compare(turn.memory, expected[9] as Uint8Array)).toBe(0)
      row = bare(turn.row)
      held = turn.hold!()
    }
    const last = await runContinuationParts(await program, { ...options, held: held! }, row)
    expect(last).toMatchObject({ status: 'returned', value: end.value, fuelUsed: end.fuel })
    expect(Buffer.compare(last.memory, end.memory)).toBe(0)
  })

  it('counts the pages that all its turns touched, and fills each once', async () => {
    const { rows, end } = await saved(), from = rows[0]!, image = from[9] as Uint8Array, read: number[] = []
    const lazyMemory = { byteLength: image.length, read: (page: number, out: Uint8Array) => { read.push(page); out.set(image.subarray(page * RESIDENT, (page + 1) * RESIDENT)); return true } }
    let row: Row = bare(from), held: HeldContinuation | undefined, touched = 0
    for (const expected of rows.slice(1)) {
      const turn = await runContinuationParts(await program, { ...options, lazyMemory, ...(held === undefined ? {} : { held }) }, row)
      if (turn.status !== 'suspended') throw new Error('ended early')
      expect([turn.row.slice(6, 9), turn.row.slice(10)]).toEqual([expected.slice(6, 9), expected.slice(10)])
      const now = turn.absent!.filter(flag => flag === 0).length
      expect(now).toBeGreaterThanOrEqual(touched)
      touched = now
      row = bare(turn.row)
      held = turn.hold!()
    }
    expect(read.sort((a, b) => a - b)).toEqual([...Array(17).keys()])
    expect(touched).toBe(17)
    expect(await runContinuationParts(await program, { ...options, lazyMemory, held: held! }, row)).toMatchObject({ status: 'returned', value: end.value, fuelUsed: end.fuel })
  })

  it('goes over to the form without page checks between turns, and says the same', async () => {
    const { rows, end } = await saved(), from = rows[0]!, image = from[9] as Uint8Array
    const lazyMemory = { byteLength: image.length, read: (page: number, out: Uint8Array) => { out.set(image.subarray(page * RESIDENT, (page + 1) * RESIDENT)); return true } }
    let row: Row = bare(from), held: HeldContinuation | undefined
    for (const expected of rows.slice(1)) {
      const turn = await runContinuationParts(await program, { ...options, lazyMemory, preferUnguardedWarm: true, ...(held === undefined ? {} : { held }) }, row)
      if (turn.status !== 'suspended') throw new Error('ended early')
      expect([turn.row.slice(6, 9), turn.row.slice(10)]).toEqual([expected.slice(6, 9), expected.slice(10)])
      row = bare(turn.row)
      held = turn.hold!()
      // All of its pages, as a program that touches them would have
      if (held.at.residentPages.length > 0) held.at.residentPages.fill(1)
      new Uint8Array(held.at.memory.buffer).set((expected[9] as Uint8Array))
      await new Promise(resolve => setTimeout(resolve, 5))
    }
    expect(perfCounters()['wasm-continuation.zero-copy-promote'] ?? 0).toBeGreaterThan(0)
    expect(held!.at.unguarded).toBe(true)
    expect(await runContinuationParts(await program, { ...options, lazyMemory, preferUnguardedWarm: true, held: held! }, row)).toMatchObject({ status: 'returned', value: end.value, fuelUsed: end.fuel })
  })
})
