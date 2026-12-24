import binaryen from 'binaryen'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { compilePinnedWasm } from './pinned-wasm-compile.js'
import { callPinnedWasm, pinnedWasmCounters, PinnedWasmRejectedError, resetPinnedWasmCounters } from './pinned-wasm.js'

function wat(text: string): Uint8Array {
  const module = binaryen.parseText(text)
  try { return new Uint8Array(module.emitBinary()) } finally { module.dispose() }
}

// A bump allocator, an i32 entry summing the input bytes, a bytes entry echoing the input reversed,
// a call counter that would leak between calls if instances were reused, a loop and a trap.
const PROGRAM = wat(`(module
  (memory (export "memory") 1 4)
  (global $top (mut i32) (i32.const 1024))
  (global $calls (mut i32) (i32.const 0))
  (func (export "alloc") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $top))
    (global.set $top (i32.add (global.get $top) (local.get $n)))
    (local.get $p))
  (func (export "sum") (param $p i32) (param $n i32) (result i32)
    (local $i i32) (local $s i32)
    (block $done (loop $next
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (local.set $s (i32.add (local.get $s) (i32.load8_u (i32.add (local.get $p) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $next)))
    (local.get $s))
  (func (export "calls") (param $p i32) (param $n i32) (result i32)
    (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
    (global.get $calls))
  (func (export "reverse") (param $p i32) (param $n i32) (result i64)
    (local $out i32) (local $i i32)
    (local.set $out (i32.add (local.get $p) (local.get $n)))
    (block $done (loop $next
      (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
      (i32.store8 (i32.add (local.get $out) (local.get $i))
        (i32.load8_u (i32.sub (i32.add (local.get $p) (i32.sub (local.get $n) (i32.const 1))) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br $next)))
    (i64.or (i64.shl (i64.extend_i32_u (local.get $out)) (i64.const 32)) (i64.extend_i32_u (local.get $n))))
  (func (export "spin") (param $p i32) (param $n i32) (result i32)
    (loop $forever (br $forever))
    (i32.const 0))
  (func (export "boom") (param $p i32) (param $n i32) (result i32)
    unreachable))`)

const EXPORTS = ['sum', 'calls', 'reverse', 'spin', 'boom']
const OPTIONS = { memoryMaxBytes: 4 * 65536, exports: EXPORTS, forbidFloats: true }
const ref = (n: number) => `cas:sha256-${n.toString(16).padStart(64, '0')}`

describe('pinned WASM programs (authority hooks and finality verifiers)', () => {
  beforeEach(() => resetPinnedWasmCounters())

  it('runs an i32 entry and a bytes entry deterministically in a fresh instance per call, counting instructions', () => {
    const program = compilePinnedWasm(ref(1), PROGRAM, OPTIONS)
    const input = new Uint8Array([1, 2, 3, 250])
    const a = callPinnedWasm(program, 'sum', input, { kind: 'hook', maxInstructions: 100_000, result: 'i32' })
    const b = callPinnedWasm(program, 'sum', input, { kind: 'hook', maxInstructions: 100_000, result: 'i32' })
    expect(a).toEqual(b)
    expect(a.ok && a.result).toBe(256)
    expect(a.instructions).toBeGreaterThan(0)
    // No state survives a call
    expect(callPinnedWasm(program, 'calls', input, { kind: 'hook', maxInstructions: 1000, result: 'i32' })).toMatchObject({ ok: true, result: 1 })
    expect(callPinnedWasm(program, 'calls', input, { kind: 'hook', maxInstructions: 1000, result: 'i32' })).toMatchObject({ ok: true, result: 1 })
    const out = callPinnedWasm(program, 'reverse', input, { kind: 'verifier', maxInstructions: 100_000, result: 'bytes', maxOutputBytes: 16 })
    expect(out.ok && [...(out.result as Uint8Array)]).toEqual([250, 3, 2, 1])
  })

  it('compiles a ref once while cached, and loads nothing until asked', () => {
    expect(pinnedWasmCounters.loads).toBe(0)
    compilePinnedWasm(ref(2), PROGRAM, OPTIONS)
    compilePinnedWasm(ref(2), PROGRAM, OPTIONS)
    expect(pinnedWasmCounters.loads).toBe(1)
  })

  it('gives no answer when the budget runs out, the program traps, or its output is oversized', () => {
    const program = compilePinnedWasm(ref(3), PROGRAM, OPTIONS)
    expect(callPinnedWasm(program, 'spin', new Uint8Array(), { kind: 'hook', maxInstructions: 10_000, result: 'i32' })).toMatchObject({ ok: false, reason: 'fuel', instructions: 10_000 })
    expect(callPinnedWasm(program, 'boom', new Uint8Array(), { kind: 'hook', maxInstructions: 10_000, result: 'i32' })).toMatchObject({ ok: false, reason: 'trap' })
    expect(callPinnedWasm(program, 'sum', new Uint8Array(4000), { kind: 'hook', maxInstructions: 50, result: 'i32' })).toMatchObject({ ok: false, reason: 'fuel' })
    expect(callPinnedWasm(program, 'reverse', new Uint8Array(8), { kind: 'verifier', maxInstructions: 100_000, result: 'bytes', maxOutputBytes: 4 })).toMatchObject({ ok: false, reason: 'output' })
    // An i32 entry read as bytes is a malformed result
    expect(callPinnedWasm(program, 'sum', new Uint8Array(2), { kind: 'verifier', maxInstructions: 100_000, result: 'bytes', maxOutputBytes: 4 })).toMatchObject({ ok: false, reason: 'output' })
  })

  it('refuses a module that imports anything, lacks its exports, or uses floats', () => {
    const importing = wat(`(module (import "chronolog" "sha256" (func $h (param i32 i32 i32)))
      (memory (export "memory") 1 1)
      (func (export "alloc") (param i32) (result i32) (i32.const 0))
      (func (export "sum") (param i32 i32) (result i32) (i32.const 0)))`)
    expect(() => compilePinnedWasm(ref(4), importing, { ...OPTIONS, exports: ['sum'] })).toThrow(PinnedWasmRejectedError)
    expect(() => compilePinnedWasm(ref(5), PROGRAM, { ...OPTIONS, exports: ['authorize'] })).toThrow(/missing function export authorize/u)
    const floats = wat(`(module (memory (export "memory") 1 1)
      (func (export "alloc") (param i32) (result i32) (i32.const 0))
      (func (export "sum") (param i32 i32) (result i32) (i32.trunc_f64_s (f64.const 1.5))))`)
    expect(() => compilePinnedWasm(ref(6), floats, { ...OPTIONS, exports: ['sum'] })).toThrow(PinnedWasmRejectedError)
    // A body that is no program, in our words; and one with more locals than engines take
    const body = (...code: number[]): Uint8Array => {
      const section = (id: number, bytes: number[]) => [id, bytes.length, ...bytes]
      return new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, ...section(1, [2, 0x60, 1, 0x7f, 1, 0x7f, 0x60, 2, 0x7f, 0x7f, 1, 0x7f]), ...section(3, [2, 0, 1]), ...section(5, [1, 1, 1, 1]),
        ...section(7, [3, 6, ...Buffer.from('memory'), 2, 0, 5, ...Buffer.from('alloc'), 0, 0, 3, ...Buffer.from('sum'), 0, 1]),
        ...section(10, [2, 4, 0, 0x41, 0, 0x0b, code.length, ...code])])
    }
    expect(() => compilePinnedWasm(ref(7), body(0, 0x42, 0, 0x0b), { ...OPTIONS, exports: ['sum'] })).toThrow(`PINNED_WASM_REJECTED: ${ref(7)}: WASM_MODULE_REJECTED:invalid_module`)
    expect(() => compilePinnedWasm(ref(8), body(1, 0xd0, 0x86, 0x03, 0x7f, 0x41, 0, 0x0b), { ...OPTIONS, exports: ['sum'] })).toThrow(/PINNED_WASM_REJECTED.*WASM_MODULE_REJECTED/u)
    expect(pinnedWasmCounters.loads).toBe(0)
  })
  it('without the compiler fails as the host, never as the program', async () => {
    vi.resetModules()
    const device = await import('./pinned-wasm.js')
    const asks = () => device.compiledPinnedWasm(ref(9), PROGRAM, { ...OPTIONS, exports: ['sum'] })
    expect(asks).toThrow('HOST_FAULT')
    const [a, b] = await Promise.all([
      device.compilePinnedWasmAsync(ref(10), PROGRAM, { ...OPTIONS, exports: ['sum'] }),
      device.compilePinnedWasmAsync(ref(11), PROGRAM, { ...OPTIONS, exports: ['sum'] }),
    ])
    expect([a.ref, b.ref]).toEqual([ref(10), ref(11)])
    expect(asks()).toMatchObject({ ref: ref(9) })
  })
})
