import { describe, expect, it } from 'vitest'
import { HostFaultError } from '@chronolog/canonical'
import { shippedExports, shippedFault } from './shipped-exports.js'

// (module (memory (export "m") 1) (func (export "bad") unreachable) (func (export "good") (result i32) i32.const 7))
const MODULE = Uint8Array.of(
  0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
  1, 8, 2, 0x60, 0, 0, 0x60, 0, 1, 0x7f,
  3, 3, 2, 0, 1,
  5, 3, 1, 0, 1,
  7, 18, 3, 1, 0x6d, 2, 0, 3, 0x62, 0x61, 0x64, 0, 0, 4, 0x67, 0x6f, 0x6f, 0x64, 0, 1,
  10, 10, 2, 3, 0, 0, 0x0b, 4, 0, 0x41, 7, 0x0b,
)

describe('modules that come with Chronolog', () => {
  it('are at fault for their own traps, never the program that runs', () => {
    const calls = shippedExports<{ readonly m: WebAssembly.Memory; bad(): void; good(): number }>('parts', new WebAssembly.Instance(new WebAssembly.Module(MODULE)))
    expect(calls.good()).toBe(7)
    expect(calls.m.buffer.byteLength).toBe(65_536)
    expect(() => { calls.bad() }).toThrow(HostFaultError)
  })

  it('leave other errors as they are', () => {
    expect(shippedFault('parts', new Error('refused'))).toBeNull()
    expect(shippedFault('parts', new RangeError('Maximum call stack size exceeded'))).toBeInstanceOf(HostFaultError)
  })
})
