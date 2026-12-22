import { describe, expect, it } from 'vitest'
import { installMLDSA65Module, mldsa65Traps } from './mldsa65.js'
import { verifyMLDSA65MuSync, verifyMLDSA65Sync } from './primitives.js'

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

/**
 * A stand-in for mldsa65.wasm with the verifier ABI whose verification traps (`unreachable`), as an
 * allocation failure or a poisoned instance would. io at 0, chunk at 16384, two pages of memory.
 */
function trappingModule(): WebAssembly.Module {
  const functions: [string, 0 | 1, number[]][] = [
    ['io_ptr', 0, [0x41, 0x00]], ['chunk_ptr', 0, [0x41, 0x80, 0x80, 0x01]],
    ['verify_begin', 1, [0x41, 0x01]], ['absorb', 1, [0x41, 0x01]],
    ['verify_end', 0, [0x00]], ['verify_mu', 0, [0x00]], ['key_expansions', 0, [0x41, 0x00]],
  ]
  const bytes = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // types: () -> i32, (i32) -> i32
    ...section(1, [0x02, 0x60, 0x00, 0x01, 0x7f, 0x60, 0x01, 0x7f, 0x01, 0x7f]),
    ...section(3, [...uleb(functions.length), ...functions.map(f => f[1])]),
    ...section(5, [0x01, 0x00, 0x02]),
    ...section(7, [...uleb(functions.length + 1), ...name('memory'), 0x02, 0x00, ...functions.flatMap(([n], i) => [...name(n), 0x00, i])]),
    ...section(10, [...uleb(functions.length), ...functions.flatMap(([, , code]) => {
      const body = [0x00, ...code, 0x0b]
      return [...uleb(body.length), ...body]
    })]),
  ]
  return new WebAssembly.Module(Uint8Array.from(bytes))
}

/** What a check answers: a trap that escapes it as an exception fails the expectation. */
function answerOf(check: () => boolean): boolean | undefined {
  let answer: boolean | undefined
  expect(() => { answer = check() }, 'a trap is a refusal, not a thrown RuntimeError').not.toThrow()
  return answer
}

describe('ML-DSA-65 verification fails closed when the module traps', () => {
  it('refuses on a trap, never remembers it, and replaces the instance', () => {
    installMLDSA65Module(trappingModule())
    const key = new Uint8Array(1952), signature = new Uint8Array(3309), message = new TextEncoder().encode('m')
    // Nearest refusal without a trap: a malformed length is refused before the module runs
    expect(verifyMLDSA65Sync(key, message, signature.subarray(1))).toBe(false)
    expect(mldsa65Traps()).toBe(0)
    expect(answerOf(() => verifyMLDSA65Sync(key, message, signature))).toBe(false)
    expect(mldsa65Traps()).toBe(1)
    // Not memoized: the same check runs again (on a fresh instance) instead of answering from the memo
    expect(answerOf(() => verifyMLDSA65Sync(key, message, signature))).toBe(false)
    expect(mldsa65Traps()).toBe(2)
    expect(answerOf(() => verifyMLDSA65MuSync(key, new Uint8Array(64), signature))).toBe(false)
    expect(mldsa65Traps()).toBe(3)
  })
})
