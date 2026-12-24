/** What counts once stands under a domain's root, and a device that opened the state judges, writes and signs as one that has every mark in memory. */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { markName, noRows, OnceMarks, TopicPageMiss, type DomainRows } from '@chronolog/kernel'
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { DomainTree, stateKeyOf, type StateNode } from '../../peer-session/src/domain-tree.js'

const DAY = 86_400_000, id = (n: number | string): string => bytesToHex(sha256Sync(utf8(`entry ${n}`)))
const PLACES = ['aa/app', 'aa/notes', `${id('log')}/a/b`]
const nameOf = (n: number, ends: number | null, place = PLACES[n % 3]!): string => markName({ place, mark: sha256Sync(utf8(`mark ${n}`)), ends })
const withMarks = (once: OnceMarks): DomainRows => ({ ...noRows(), once })

/** Parts in a store that counts what is read, and forgets what it is told to. */
function store() {
  const nodes = new Map<string, StateNode>(), read: string[] = []
  const all = async (hashes: readonly string[]) => hashes.map(hash => { read.push(hash); const node = nodes.get(hash); if (node === undefined) throw new Error(`gone ${hash}`); return node })
  return { nodes, read, all, here: (hashes: readonly string[]) => Promise.resolve(hashes.map(hash => nodes.get(hash) ?? null)), bad: () => undefined, keep: (some: readonly StateNode[]) => { for (const node of some) nodes.set(node.hash, node) } }
}
/** As a fold asks: what is in storage is loaded, and then asked for again. */
async function counts(marks: OnceMarks, name: string): Promise<string | null> {
  try { return marks.get(name) } catch (error) {
    if (!(error instanceof TopicPageMiss)) throw error
    await error.page.hydrate()
    return marks.get(name)
  }
}

describe.each([['public', undefined], ['private', stateKeyOf(new Uint8Array(32).fill(7), 3, id(1), 'app')]] as const)('the marks of a %s domain', (_, key) => {
  it('are looked up one by one, however many there are', async () => {
    const reads = async (many: number) => {
      const kept = store(), maker = new DomainTree(key), marks = new OnceMarks()
      for (let n = 0; n < many; n++) marks.set(nameOf(n, n % 2 === 0 ? null : (n % 30) * DAY), id(n))
      const { ref, nodes } = maker.save(withMarks(marks.copy()))
      kept.keep(nodes)
      const reader = new DomainTree(key, kept), { rows } = await reader.open(ref), opened = kept.read.length
      expect(DomainTree.whole(rows)).toBe(many === 0)
      const next = { ...rows, once: rows.once.copy() }
      expect(await counts(next.once, nameOf(4, null))).toBe(id(4))
      expect(await counts(next.once, nameOf(many, null))).toBeNull()
      next.once.set(nameOf(many, null), id(many))
      marks.set(nameOf(many, null), id(many))
      expect(bytesToHex(reader.root(next))).toBe(bytesToHex(maker.root(withMarks(marks.copy()))))
      const looked = kept.read.length - opened
      await next.once.load()
      expect([DomainTree.whole(next), [...next.once.entries()].flatMap(([, all]) => [...all.keys()]).sort()]).toEqual([true, [...marks.entries()].flatMap(([, all]) => [...all.keys()]).sort()])
      // Under another key, which knows none of its parts
      const other = new DomainTree(key === undefined ? undefined : stateKeyOf(new Uint8Array(32).fill(8), 4, id(1), 'app')), again = new DomainTree(other.key)
      expect(bytesToHex(other.root(next))).toBe(bytesToHex(again.root(withMarks(marks.copy()))))
      return { opened, looked }
    }
    const few = await reads(300), many = await reads(12_000)
    expect(many.opened).toBeLessThanOrEqual(few.opened + 6)
    expect(many.looked).toBeLessThanOrEqual(few.looked + 6)
  })

  it('come to one root, wherever a device began and however often it went back', async () => {
    const step = fc.oneof(
      { weight: 6, arbitrary: fc.record({ do: fc.constant('take' as const), n: fc.nat(20), ends: fc.option(fc.constantFrom(0, 1, 2, 7, 40), { nil: null, freq: 2 }) }) },
      { weight: 2, arbitrary: fc.record({ do: fc.constant('pass' as const), days: fc.nat(6) }) },
      { weight: 2, arbitrary: fc.record({ do: fc.constant('back' as const), to: fc.nat(9) }) },
      { weight: 2, arbitrary: fc.constant({ do: 'open' as const }) },
      { weight: 3, arbitrary: fc.constant({ do: 'root' as const }) },
    )
    const seen = new Set<string>()
    await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 5, maxLength: 40 }), async steps => {
      const kept = store(), whole = new DomainTree(key)
      let device = new DomainTree(key, kept)
      /** The same point as a device with everything sees it, and as this one does: those since it last opened a state, which it can go back to. */
      interface At { readonly all: OnceMarks; readonly own: OnceMarks; readonly day: number }
      let points: At[] = [{ all: new OnceMarks(), own: new OnceMarks(), day: 0 }]
      const at = (): At => points.at(-1)!, to = (next: Partial<At>): void => { points = [...points.slice(-9), { ...at(), ...next }] }
      const same = (): void => { expect(bytesToHex(device.root(withMarks(at().own.copy())))).toBe(bytesToHex(new DomainTree(key).root(withMarks(at().all.copy())))) }
      for (const s of steps) {
        if (s.do === 'take') {
          // Its end is not over yet, or nobody could ask
          const name = nameOf(s.n, s.ends === null ? null : (at().day + s.ends) * DAY + 5), counted = await counts(at().own, name)
          expect(counted).toBe(at().all.get(name))
          if (counted !== null) { seen.add('counted'); continue }
          const all = at().all.copy(), own = at().own.copy()
          for (const marks of [all, own]) marks.set(name, id(s.n))
          to({ all, own })
        } else if (s.do === 'pass') {
          const day = at().day + s.days, all = at().all.copy(), own = at().own.copy(), before = all.size
          for (const marks of [all, own]) marks.pass(day * DAY + 7)
          if (all.size < before) seen.add('gone')
          to({ all, own, day })
        } else if (s.do === 'back') {
          const back = points[Math.max(0, points.length - 1 - s.to)]!
          if (back.all.size > at().all.size && !back.own.whole) seen.add('back before a day went')
          points = points.slice(0, points.indexOf(back) + 1)
          same()
        } else if (s.do === 'open') {
          const saved = whole.save(withMarks(at().all.copy()))
          kept.keep(saved.nodes)
          device = new DomainTree(key, kept)
          const { rows } = await device.open(saved.ref)
          if (!rows.once.whole) seen.add('opened')
          points = [{ ...at(), own: rows.once }]
        } else same()
      }
      same()
    }), { numRuns: 400, examples: [[[
      // The state a device opened stays the one it goes back to, also where it told that one's root first
      { do: 'take', n: 0, ends: 0 }, { do: 'open' }, { do: 'root' }, { do: 'pass', days: 1 }, { do: 'root' }, { do: 'take', n: 0, ends: null }, { do: 'root' }, { do: 'take', n: 0, ends: 0 }, { do: 'root' }, { do: 'back', to: 9 },
    ]], [[
      // And where it told that one's root more than once before a day went
      { do: 'take', n: 0, ends: 0 }, { do: 'open' }, { do: 'back', to: 0 }, { do: 'root' }, { do: 'pass', days: 1 }, { do: 'root' }, { do: 'root' }, { do: 'back', to: 0 }, { do: 'back', to: 1 }, { do: 'pass', days: 0 }, { do: 'back', to: 0 }, { do: 'open' },
    ]]] })
    expect([...seen].sort()).toEqual(['back before a day went', 'counted', 'gone', 'opened'])
  })
})
