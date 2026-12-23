import { check, checkWhole, keyOf, type PlaceKey, Tree } from '@chronolog/state-tree'
import { describe, expect, it } from 'vitest'
import { emptyHistory, type EntryOutcome, type HistoryEnd, historyAfter, historyLength } from './domain-history.js'

const id = (n: number, of = 1): Uint8Array => { const bytes = new Uint8Array(32).fill(of); new DataView(bytes.buffer).setUint32(0, n); return bytes }
const outcome = (n: number): EntryOutcome => ({ id: id(n), by: id(n % 7, 2), parts: [
  { topic: 'notes', command: 'add', input: { text: `note ${n}`, tags: [n] }, answer: n % 3 === 0 ? { n } : null },
  ...(n % 5 === 0 ? [{ topic: 'log', command: 'say', input: null, refused: 'not_now' }] : []),
] })
const outcomes = (n: number): EntryOutcome[] => Array.from({ length: n }, (_, i) => outcome(i))
const key = (n: number): PlaceKey => keyOf(new Uint8Array(32).fill(n))

describe.each([['public', undefined], ['private', [key(7)]]] as const)('what came of the entries of a %s domain', (_name, keys) => {
  it('has the root of the whole list, however the items came, and one edge for all', () => {
    const all = outcomes(700)
    let seed = 5
    const ways = [1, 0, 40].map(step => {
      let end = emptyHistory(keys)
      for (let at = 0; at < all.length;) {
        const n = step === 0 ? all.length : step === 1 ? 1 : 1 + (seed = (seed * 48271) % 2147483647) % step
        end = historyAfter(end, all.slice(at, at + n), keys)
        at += n
      }
      return end
    })
    const whole = Tree.of(all, keys)
    for (const end of ways) {
      expect(end.list).toEqual(whole.root)
      expect(end.edge).toEqual(ways[0]!.edge)
      expect(historyLength(end)).toBe(700)
    }
    whole.release()
  })

  it('has an edge of a few hundred bytes', () => {
    let end = emptyHistory(keys)
    for (let n = 0; n < 5_000; n += 73) {
      end = historyAfter(end, outcomes(73), keys)
      expect(end.edge.length).toBeLessThan(700)
    }
  })

  it('shows one field of one outcome, and nothing of the others', () => {
    const all = outcomes(300), whole = Tree.of(all, keys), { list } = historyAfter(emptyHistory(keys), all, keys)
    expect(check(list, [150, 'parts', 1, 'refused'], whole.prove([150, 'parts', 1, 'refused']))).toMatchObject({ found: 'value', value: 'not_now' })
    expect(checkWhole(list, [150, 'parts', 0, 'answer'], whole.proveWhole([150, 'parts', 0, 'answer'], { n: 150 }), { n: 150 })).toBe(true)
    expect(whole.prove([150, 'parts', 1, 'refused']).length).toBeLessThan(1_200)
    whole.release()
  })

  it('goes on from no other edge', () => {
    const end = historyAfter(emptyHistory(keys), outcomes(20), keys), other = historyAfter(emptyHistory(keys), outcomes(21), keys)
    const wrong: HistoryEnd[] = [{ ...end, edge: other.edge }, { ...end, list: other.list }, { ...end, edge: end.edge.slice(0, -1) }, { ...end, edge: end.edge.map((b, i) => i === end.edge.length - 5 ? b ^ 1 : b) }]
    for (const one of wrong) expect(() => historyAfter(one, [outcome(20)], keys)).toThrow()
  })
})

it('a private domain goes on under a new key, and who has both reads the whole list', () => {
  const [old, now] = [key(7), key(8)], all = outcomes(50)
  const first = historyAfter(emptyHistory([old]), all.slice(0, 30), [old])
  const end = historyAfter(first, all.slice(30), [old, now])
  const before = Tree.of(all.slice(0, 30), [old]), both = before.withKeys([old, now]), whole = both.with(all.slice(30).map((value, i) => ({ path: [30 + i], value }))) as Tree
  expect(end.list).toEqual(whole.root)
  for (const at of [3, 45]) expect(check(end.list, [at, 'by'], whole.prove([at, 'by']))).toMatchObject({ found: 'value', value: all[at]!.by })
  for (const tree of [before, both, whole]) tree.release()
})
