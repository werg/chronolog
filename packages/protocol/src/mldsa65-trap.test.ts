import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/** Unsigned LEB128 (section and vector sizes). */
const uleb = (n: number): number[] => {
  const out: number[] = []
  do {
    let byte = n & 0x7f
    n >>>= 7
    if (n !== 0) byte |= 0x80
    out.push(byte)
  } while (n !== 0)
  return out
}
const section = (id: number, body: number[]): number[] => [id, ...uleb(body.length), ...body]
const name = (s: string): number[] => [...uleb(s.length), ...new TextEncoder().encode(s)]

const TRAP = [0x00]
/** Accept, and trap ever after: what an instance does that a call before this one has damaged. */
const ONCE = [0x23, 0x00, 0x04, 0x40, 0x00, 0x0b, 0x41, 0x01, 0x24, 0x00, 0x41, 0x01]
/** Call yourself for ever. */
const DEEP = (self: number): number[] => [0x10, self]

/**
 * A stand-in for mldsa65.wasm with the verifier ABI and this code for `verify_end` and `verify_mu`. io at 0, chunk at 16384, `pages` of memory.
 */
function standIn(code: (self: number) => number[], pages = 2): WebAssembly.Module {
  const functions: [string, 0 | 1, number[]][] = [
    ['io_ptr', 0, [0x41, 0x00]], ['chunk_ptr', 0, [0x41, 0x80, 0x80, 0x01]],
    ['verify_begin', 1, [0x41, 0x01]], ['absorb', 1, [0x41, 0x01]],
    ['verify_end', 0, code(4)], ['verify_mu', 0, code(5)], ['key_expansions', 0, [0x41, 0x00]],
  ]
  const bytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // types: () -> i32, (i32) -> i32
    ...section(1, [0x02, 0x60, 0x00, 0x01, 0x7f, 0x60, 0x01, 0x7f, 0x01, 0x7f]),
    ...section(3, [...uleb(functions.length), ...functions.map(f => f[1])]),
    ...section(5, [0x01, 0x00, ...uleb(pages)]),
    // One mutable i32 global
    ...section(6, [0x01, 0x7f, 0x01, 0x41, 0x00, 0x0b]),
    ...section(7, [...uleb(functions.length + 1), ...name('memory'), 0x02, 0x00, ...functions.flatMap(([n], i) => [...name(n), 0x00, i])]),
    ...section(10, [...uleb(functions.length), ...functions.flatMap(([, , body]) => {
      const f = [0x00, ...body, 0x0b]
      return [...uleb(f.length), ...f]
    })]),
  ]
  return new WebAssembly.Module(Uint8Array.from(bytes))
}

const key = new Uint8Array(1952), signature = new Uint8Array(3309), message = new TextEncoder().encode('m')

/** The checks over this module, freshly loaded: one page has one module for good. */
async function checks(module: WebAssembly.Module) {
  const { installMLDSA65Module } = await import('./mldsa65.js')
  const { verifyMLDSA65MuSync, verifyMLDSA65Sync } = await import('./primitives.js')
  const { HostFaultError } = await import('./errors.js')
  const { wasmCompileCounters, resetWasmCompileCounters } = await import('@chronolog/canonical')
  installMLDSA65Module(module)
  resetWasmCompileCounters()
  return {
    HostFaultError,
    instances: () => wasmCompileCounters.instantiations,
    plain: (m = message) => verifyMLDSA65Sync(key, m, signature),
    mu: () => verifyMLDSA65MuSync(key, new Uint8Array(64), signature),
  }
}

beforeEach(() => { vi.resetModules() })
afterEach(() => { vi.restoreAllMocks() })

describe('ML-DSA-65: a check that the module does not finish', () => {
  it('refuses the signature if a fresh instance traps on it too: the input is the cause, and nobody can stop a device with one', async () => {
    const c = await checks(standIn(() => TRAP))
    expect(c.plain()).toBe(false)
    expect(c.instances()).toBe(2)
    // Every device comes to the same, so the answer is remembered as any other
    expect(c.plain()).toBe(false)
    expect(c.instances()).toBe(2)
    expect(c.mu()).toBe(false)
  })

  it('checks again on a fresh instance if the one at hand is damaged', async () => {
    const c = await checks(standIn(() => ONCE))
    expect(c.plain()).toBe(true)
    expect(c.instances()).toBe(1)
    expect(c.plain(new TextEncoder().encode('another'))).toBe(true)
    expect(c.instances()).toBe(2)
    expect(c.mu()).toBe(true)
  })

  it('says that this device failed if its stack is full, and does not remember it', async () => {
    const c = await checks(standIn(self => DEEP(self)))
    expect(() => c.plain()).toThrow(c.HostFaultError)
    expect(() => c.plain()).toThrow(c.HostFaultError)
    expect(() => c.mu()).toThrow(c.HostFaultError)
  })

  it('says that this device failed if there is no memory for the module', async () => {
    const c = await checks(standIn(() => ONCE))
    vi.spyOn(WebAssembly, 'Instance').mockImplementation(() => { throw new RangeError('WebAssembly.Instance(): Out of memory: Cannot allocate Wasm memory for new instance') })
    expect(() => c.plain()).toThrow(c.HostFaultError)
    vi.restoreAllMocks()
    expect(c.plain()).toBe(true)
  })
})

describe('ML-DSA-65: the module itself', () => {
  it('has all its memory from the start', async () => {
    const { MLDSA65_WASM_BASE64 } = await import('./mldsa65-wasm.js')
    const { exports } = new WebAssembly.Instance(new WebAssembly.Module(Uint8Array.from(atob(MLDSA65_WASM_BASE64), c => c.charCodeAt(0))))
    const memory = exports['memory'] as WebAssembly.Memory
    expect(memory.buffer.byteLength).toBe(9 * 1024 * 1024)
    expect(() => memory.grow(1)).toThrow(RangeError)
  })

  it('checks right with more keys than it keeps, and signs with more seeds', async () => {
    const { mldsa65KeyExpansions, mldsa65PublicKey, mldsa65Sign, mldsa65Verify } = await import('./mldsa65.js')
    const context = new Uint8Array(0)
    const signers = Array.from({ length: 140 }, (_, i) => {
      const seed = new Uint8Array(32).fill(i + 1)
      return { key: mldsa65PublicKey(seed), signature: mldsa65Sign(seed, message, context, new Uint8Array(32).fill(9)) }
    })
    for (let round = 0; round < 2; round++) {
      for (const [i, s] of signers.entries()) {
        expect(mldsa65Verify(s.key, message, s.signature, context)).toBe(true)
        expect(mldsa65Verify(s.key, message, signers[(i + 1) % signers.length]!.signature, context)).toBe(false)
      }
    }
    // The 128 used last are kept
    const before = mldsa65KeyExpansions()
    for (const s of signers.slice(-128)) expect(mldsa65Verify(s.key, message, s.signature, context)).toBe(true)
    expect(mldsa65KeyExpansions()).toBe(before)
    expect(mldsa65Verify(signers[0]!.key, message, signers[0]!.signature, context)).toBe(true)
    expect(mldsa65KeyExpansions()).toBe(before + 1)
  })

  it('with whatever is left of the stack, answers right or says that this device failed', async () => {
    const { mldsa65PublicKey, mldsa65Sign, mldsa65Verify } = await import('./mldsa65.js')
    const { HostFaultError } = await import('./errors.js')
    const seed = new Uint8Array(32).fill(3), context = new Uint8Array(0)
    const publicKey = mldsa65PublicKey(seed), signed = mldsa65Sign(seed, message, context, new Uint8Array(32))
    const seen = new Set<string>()
    const at = (depth: number): void => {
      if (depth % 20 === 0) {
        try { seen.add(String(mldsa65Verify(publicKey, message, signed, context))) } catch (error) {
          if (!(error instanceof HostFaultError)) throw error
          seen.add('fault')
        }
      }
      at(depth + 1)
    }
    expect(() => { at(0) }).toThrow(RangeError)
    expect(seen.has('true')).toBe(true)
    expect(seen.has('false')).toBe(false)
  })
})
