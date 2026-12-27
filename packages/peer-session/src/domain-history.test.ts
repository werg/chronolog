import { EntryHistory, noRows, partOutcome, type FoldedEntry } from '@chronolog/kernel'
import { check, checkWhole, Tree } from '@chronolog/state-tree'
import { describe, expect, it } from 'vitest'
import { DomainTree, stateKeyOf } from './domain-tree.js'
import { type HistoryEnd, historyAfter, historyLength, outcomeRoot, outcomeTree } from './domain-history.js'

const id = (n: number): string => n.toString(16).padStart(8, '0').repeat(8)
const outcome = (n: number, isPrivate = false): FoldedEntry => ({ id: id(n), seed: isPrivate ? new Uint8Array(32).fill(n % 251) : null, parts: [
  { answer: n % 3 === 0 ? { n } : null }, ...(n % 5 === 0 ? [{ refused: 'not_now' }] : []),
] })
const roots = (n: number): Uint8Array[] => Array.from({ length: n }, (_, i) => outcomeRoot(outcome(i)))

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
    const tree = outcomeTree(outcome(150, isPrivate)), way = ['parts', 1, 'refused']
    expect(check(tree.root, way, tree.prove(way))).toMatchObject({ found: 'value', value: 'not_now' })
    expect(checkWhole(tree.root, ['parts', 0], tree.proveWhole(['parts', 0], { answer: { n: 150 } }), { answer: { n: 150 } })).toBe(true)
    tree.release()
  })

  it('names the topic below whose program refused, and shows that there is none where the one that was asked did', () => {
    const refused = { factId: id(1), index: 0, topic: 'bank', status: 'rejected', reason: 'not_now', usage: { steps: 0 } as never, totalFuel: 0 } as const, part = ['parts', 0], at = 'bank/deal/1'
    const below = outcomeTree({ ...outcome(1, isPrivate), parts: [partOutcome({ ...refused, at })] }), here = outcomeTree({ ...outcome(1, isPrivate), parts: [partOutcome(refused)] })
    expect(check(below.root, [...part, 'at'], below.prove([...part, 'at']))).toMatchObject({ found: 'value', value: at })
    expect(checkWhole(here.root, part, here.proveWhole(part, { refused: 'not_now' }), { refused: 'not_now' })).toBe(true)
    expect(checkWhole(below.root, part, below.proveWhole(part, { refused: 'not_now', at }), { refused: 'not_now' })).toBe(false)
    for (const tree of [below, here]) tree.release()
  })

  it(isPrivate ? 'is hidden from whoever guesses it' : 'is the same for everybody', () => {
    const one = outcome(3, isPrivate), other = { ...one, seed: isPrivate ? new Uint8Array(32) : null }
    expect(outcomeRoot(one)).toEqual(outcomeRoot({ ...one }))
    if (isPrivate) expect(outcomeRoot(one)).not.toEqual(outcomeRoot(other))
    else expect(outcomeRoot(one)).toEqual(outcomeRoot(other))
  })

  it('has one sum, whichever tree asks for it first: a device that waits for a new key has a public one', () => {
    const history = EntryHistory.none(), under = (): DomainTree => new DomainTree(isPrivate ? stateKeyOf(new Uint8Array(32).fill(9), 1, id(1), 'app') : undefined)
    for (let n = 0; n < 5; n++) history.add(outcome(n, isPrivate))
    const again = EntryHistory.none()
    for (let n = 0; n < 5; n++) again.add(outcome(n, isPrivate))
    new DomainTree().root({ ...noRows(), history })
    expect(under().root({ ...noRows(), history: history.copy() })).toEqual(under().root({ ...noRows(), history: again }))
  })
})
