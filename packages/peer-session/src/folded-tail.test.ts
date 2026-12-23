import type { FoldedFact } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { FoldedTail } from './folded-tail.js'

const fact = (state: unknown): FoldedFact => ({ outcomes: [], change: { factId: '', author: '', timeMs: 0, states: new Map([['t', state]]), written: ['t'], topics: new Set(), bindings: new Map(), results: [], importedId: null } })
const ids = (n: number) => Array.from({ length: n }, (_, i) => `f${i}`)

describe('what the live fold keeps of its facts for the final fold', () => {
  it('keeps the oldest, by number and by the size of their states, and takes more once some are final', () => {
    const small = new FoldedTail()
    for (const id of ids(600)) small.add(id, fact({ n: 1 }))
    expect([small.size, small.has('f0'), small.has('f511'), small.has('f512')]).toEqual([512, true, true, false])

    const MB = 1024 * 1024
    for (const state of [{ text: 'x'.repeat(MB) }, new Uint8Array(MB), Array.from({ length: MB / 16 }, () => 0)]) {
      const large = new FoldedTail()
      for (const id of ids(40)) large.add(id, fact(state))
      expect(large.size).toBeGreaterThan(8)
      expect(large.size).toBeLessThanOrEqual(16)
      const rest = FoldedTail.of(large, ids(40).slice(5))
      expect([...rest]).toEqual([...large].slice(5))
      expect(rest.add('later', fact(state)).has('later')).toBe(true)
    }
  })
})
