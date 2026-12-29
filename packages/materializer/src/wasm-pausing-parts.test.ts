/** A large program whose functions are emitted in parts, elsewhere, is the one that is emitted in one go. */
import binaryen from 'binaryen'
import { describe, expect, it } from 'vitest'
import { releaseRustPasses } from './wasm-passes.js'
import { compilePausing, compilePausingElsewhere, emitPausingPart, type EmitElsewhere, type PausingOptions } from './wasm-pausing.js'

const TYPES = ['i32', 'i64', 'f32', 'f64']
/** Functions of 300 types, later ones first used in later parts, so that their numbers take one byte or two: each loops, calls the one before it and one through the table. `last`: what the last does. */
function large(functions: number, last = ''): Uint8Array {
  const params = (i: number): string[] => { const out: string[] = []; for (let n = i % 300; out.length < 5; n = Math.floor(n / 4)) out.push(TYPES[n % 4]!); return out }
  const typeOf = (i: number): number => Math.floor(i / 7)
  const body = Array.from({ length: 60 }, (_, i) => `(i32.store offset=${i * 64} (local.get $a) (i32.add (i32.load offset=${i * 8} (local.get $a)) (local.get $b)))`).join('\n')
  const args = (i: number): string => params(typeOf(i)).map(t => `(${t}.const 1)`).join(' ')
  const text = `(module (memory (export "memory") 1 4) (table 4 funcref) (elem (i32.const 0) $f0 $f1)
    (data $d "abcd")
    ${Array.from({ length: functions }, (_, i) => `(type $t${i} (func (param ${params(typeOf(i)).join(' ')}) (result i32 i64)))
    (func $f${i} (type $t${i}) (local $a i32) (local $b i32)
      (loop $l
        ${body}
        ${i === functions - 1 ? last : ''}
        (br_if $l (i32.lt_u (local.tee $b (i32.add (local.get $b) (i32.const 1))) (i32.const 9))))
      ${i === 0 ? '' : `(tuple.drop 2 (call $f${i - 1} ${args(i - 1)})) (tuple.drop 2 (call_indirect (type $t${i}) ${args(i)} (i32.const 0)))`}
      (tuple.make 2 (local.get $a) (i64.const ${i})))`).join('\n')}
    (func (export "_start") (tuple.drop 2 (call $f${functions - 1} ${args(functions - 1)}))))`
  const module = binaryen.parseText(text)
  module.setFeatures(binaryen.Features.All)
  try { return module.emitBinary() } finally { module.dispose() }
}

const OPTIONS: PausingOptions = { memoryMaxBytes: 4 * 65_536 }
/** The last part first, and each as if it came from another thread. */
const elsewhere = (seen: number[]): EmitElsewhere => async works => {
  const parts = works.map(work => structuredClone(work)).reverse().map(work => { const part = structuredClone(emitPausingPart(work)); seen.push(part.types.length); return part }).reverse()
  return parts
}

describe('a program emitted in parts', () => {
  const bytes = large(2100)
  it.each<[string, Partial<PausingOptions>]>([['plain', {}], ['with page checks', { pages: 'checked' }], ['of a one-shot run', { forks: true, exactTrap: true }], ['main', { linking: 'main', stackBytes: 1 << 20 }]])('is the same, %s', async (_, more) => {
    const options = { ...OPTIONS, ...more }, seen: number[] = []
    const whole = compilePausing(bytes, options), joined = await compilePausingElsewhere(bytes, options, elsewhere(seen))
    expect(seen.length).toBeGreaterThan(1)
    // Each part has types of its own, more than one byte counts
    expect(seen.reduce((a, b) => a + b)).toBeGreaterThan(128)
    expect(Buffer.compare(joined.bytes, whole.bytes)).toBe(0)
    expect(Buffer.compare(joined.source, whole.source)).toBe(0)
    expect([joined.maxDepth, joined.framePages]).toEqual([whole.maxDepth, whole.framePages])
  }, 60_000)

  it('is emitted here when nobody takes it, and a small one always', async () => {
    let asked = 0
    const none: EmitElsewhere = async () => { asked++; return null }
    expect(Buffer.compare((await compilePausingElsewhere(bytes, OPTIONS, none)).bytes, compilePausing(bytes, OPTIONS).bytes)).toBe(0)
    expect(asked).toBe(1)
    await compilePausingElsewhere(large(10), OPTIONS, none)
    expect(asked).toBe(1)
  }, 60_000)

  it('is refused for the same reason', async () => {
    const refused = large(2100, '(memory.init $d (local.get $a) (i32.const 0) (i32.const 1))')
    const reason = (() => { try { compilePausing(refused, OPTIONS) } catch (error) { return error as Error } return null })()
    expect(reason?.message).toMatch(/^WASM_MODULE_REJECTED:/u)
    let parts = 0
    const there: EmitElsewhere = async works => { for (const work of works) { try { emitPausingPart(work); parts++ } catch { return null } } return expect.unreachable() }
    await expect(compilePausingElsewhere(refused, OPTIONS, there)).rejects.toThrow(reason!.message)
    expect(parts).toBeGreaterThan(0)
  }, 60_000)
})

describe('a program whose passes were let go of', () => {
  /** `_start` keeps a local of type `kept` across a call that may pause. */
  const keeping = (kept: 'i32' | 'i64'): Uint8Array => {
    const module = binaryen.parseText(`(module (memory (export "memory") 1 4) (func $spin (loop $l (br_if $l (i32.load (i32.const 0)))))
      (func (export "_start") (local $v ${kept}) (local.set $v (${kept}.const 7)) (call $spin) (${kept}.store (i32.const 8) (local.get $v))))`)
    try { return module.emitBinary() } finally { module.dispose() }
  }

  it('reads its own frames again, not those of the program that took its number', () => {
    const wanted = compilePausing(keeping('i32'), OPTIONS).framesOf(1)
    releaseRustPasses()
    const first = compilePausing(keeping('i32'), OPTIONS)
    releaseRustPasses()
    // Each new instance numbers from the same start: this one has the number that `first` had
    const other = compilePausing(keeping('i64'), OPTIONS)
    expect(other.framesOf(1)).not.toEqual(wanted)
    expect(first.framesOf(1)).toEqual(wanted)
  }, 60_000)
})

describe('a large program', () => {
  /** The same program with a custom section of `more` bytes, which changes nothing that it does. */
  const padded = (bytes: Uint8Array, more: number): Uint8Array => {
    const leb = (n: number): number[] => n < 128 ? [n] : [n & 127 | 128, ...leb(n >>> 7)]
    const head = [0, ...leb(more + 2), 1, 0x78], out = new Uint8Array(bytes.byteLength + head.length + more)
    out.set(bytes)
    out.set(head, bytes.byteLength)
    return out
  }

  it('answers as a small one does, however large it is', () => {
    const small = large(3), program = compilePausing(padded(small, 17 << 20), OPTIONS), like = compilePausing(small, OPTIONS)
    expect(program.framesOf(1).type).toBe(like.framesOf(1).type)
    expect(program.resumeModule().callees).toEqual(like.resumeModule().callees)
    // Another program is asked about in between
    expect(compilePausing(small, OPTIONS).framesOf(2).type).toBe(program.framesOf(2).type)
  }, 60_000)
})
