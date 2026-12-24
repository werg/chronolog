import type { FoldedEntry } from '@chronolog/kernel'
import { check, checkWhole, Tree } from '@chronolog/state-tree'
import { describe, expect, it } from 'vitest'
import { type HistoryEnd, historyAfter, historyLength, outcomeRoot, outcomeTree } from './domain-history.js'

const id = (n: number): string => n.toString(16).padStart(8, '0').repeat(8)
const outcome = (n: number): FoldedEntry => ({ id: id(n), seed: new Uint8Array(32).fill(n % 251), parts: [
  { answer: n % 3 === 0 ? { n } : null }, ...(n % 5 === 0 ? [{ refused: 'not_now' }] : []),
] })
const roots = (n: number, isPrivate = false): Uint8Array[] => Array.from({ length: n }, (_, i) => outcomeRoot(outcome(i), isPrivate))

describe('the list of what came of the entries', () => {
  it('has the root of the whole list, however the items came, and one edge for all', () => {
    const all = roots(700)
    let seed = 5
    const ways = [1, 0, 40].map(step => {
      let end: HistoryEnd | null = null
      for (let at = 0; at < all.length;) {
        const n = step === 0 ? all.length : step === 1 ? 1 : 1 + (seed = (seed * 48271) % 2147483647) % step
        end = historyAfter(end, all.slice(at, at + n))
        at += n
      }
      return end!
    })
    const whole = Tree.of(all)
    for (const end of ways) {
      expect(end.list).toEqual(whole.root)
      expect(end.edge).toEqual(ways[0]!.edge)
      expect(historyLength(end)).toBe(700)
    }
    whole.release()
  })

  it('has an edge of a few hundred bytes', () => {
    let end: HistoryEnd | null = null
    for (let n = 0; n < 5_000; n += 73) expect((end = historyAfter(end, roots(73))).edge.length).toBeLessThan(700)
  })

  it('goes on from no other edge', () => {
    const end = historyAfter(null, roots(20)), other = historyAfter(null, roots(21))
    const wrong: HistoryEnd[] = [{ ...end, edge: other.edge }, { ...end, list: other.list }, { ...end, edge: end.edge.slice(0, -1) }, { ...end, edge: end.edge.map((b, i) => i === end.edge.length - 5 ? b ^ 1 : b) }]
    for (const one of wrong) expect(() => historyAfter(one, roots(1))).toThrow()
  })
})

describe.each([['public', false], ['private', true]] as const)('what came of an entry of a %s log', (_name, isPrivate) => {
  it('shows one field, and that nothing else came of it', () => {
    const tree = outcomeTree(outcome(150), isPrivate), way = ['parts', 1, 'refused']
    expect(check(tree.root, way, tree.prove(way))).toMatchObject({ found: 'value', value: 'not_now' })
    expect(checkWhole(tree.root, ['parts', 0], tree.proveWhole(['parts', 0], { answer: { n: 150 } }), { answer: { n: 150 } })).toBe(true)
    tree.release()
  })

  it(isPrivate ? 'is hidden from whoever guesses it' : 'is the same for everybody', () => {
    const one = outcome(3), other = { ...one, seed: new Uint8Array(32) }
    expect(outcomeRoot(one, isPrivate)).toEqual(outcomeRoot({ ...one }, isPrivate))
    if (isPrivate) expect(outcomeRoot(one, true)).not.toEqual(outcomeRoot(other, true))
    else expect(outcomeRoot(one, false)).toEqual(outcomeRoot(other, false))
  })
})
