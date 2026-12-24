import type { EntryHead, FoldedFact } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { FoldedTail } from './folded-tail.js'

const fact = (state: unknown): FoldedFact => ({ reads: new Map(), outcomes: [], change: { head: { opId: '', authorTimestampMs: 0 }, author: '', states: new Map([['t', state]]), written: ['t'], topics: new Set(), bindings: new Map(), results: [], importedId: null, marks: [] } })
const ids = (n: number) => Array.from({ length: n }, (_, i) => `f${i}`)
const MB = 1024 * 1024
const judges = (...times: number[]) => new Map(times.map(t => [`a${t}`, { head: { at: t } as EntryHead }]))
const held = (tail: FoldedTail, n: number) => ids(n).filter(id => tail.has(id))

describe('what the live fold keeps of its facts', () => {
  it.each([{ text: 'x'.repeat(MB) }, new Uint8Array(MB), Array.from({ length: MB / 16 }, () => 0)])('is bounded by the size of their states: the oldest stay where facts turn final, the newest where none does', state => {
    for (const settles of [true, false]) {
      const tail = new FoldedTail().judgedBy(1, judges())
      ids(40).forEach((id, i) => { tail.put(id, fact(state), { at: i, ms: undefined }, 1, settles) })
      const kept = held(tail, 40)
      expect(kept.length).toBeGreaterThan(8)
      expect(kept.length).toBeLessThanOrEqual(16)
      expect(kept).toEqual(settles ? ids(40).slice(0, kept.length) : ids(40).slice(-kept.length))
      tail.only(new Set(kept.slice(5)))
      expect(held(tail, 40)).toEqual(kept.slice(5))
      tail.put('later', fact(state), { at: 41, ms: undefined }, 1, true)
      expect([tail.has('later'), tail.size]).toEqual([true, kept.length - 4])
    }
  })

  it('takes thousands of facts with small states', () => {
    const tail = new FoldedTail().judgedBy(1, judges())
    ids(5_000).forEach((id, i) => { tail.put(id, fact({ n: 1 }), { at: i, ms: undefined }, 1, true) })
    expect(tail.size).toBe(5_000)
  })

  it('lets go what another authority would judge: what stands at or after a fact that is new there', () => {
    const tail = new FoldedTail().judgedBy(1, judges(1))
    ids(6).forEach((id, i) => { tail.put(id, fact(i), { at: i, ms: undefined }, 1, true) })
    expect(held(tail.judgedBy(2, judges(1, 9)), 6)).toEqual(ids(6))
    expect(held(tail.judgedBy(3, judges(1, 9, 3)), 6)).toEqual(ids(3))
    // Judged by the authority of before: of no use now
    tail.put('f4', fact(4), { at: 4, ms: undefined }, 2, true)
    expect(tail.has('f4')).toBe(false)
    tail.put('f4', fact(4), { at: 4, ms: undefined }, 3, true)
    expect(tail.get('f4')).toEqual({ folded: fact(4), at: 4, ms: undefined, bytes: expect.any(Number) as number })
  })
})
