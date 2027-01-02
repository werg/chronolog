/** Which places stand above which, by the cases that rust/core/places runs too, and what is a place at all. */
import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { targetKind } from './model.js'
import { depthOf, isAtOrBelow, isPlace, isWithinName, lowestAbove, placeOfName, placeOfTarget, wayTo } from './place.js'
import { placeKey } from './rights.js'

const { ways, apart, names } = JSON.parse(readFileSync(new URL('../../../rust/core/places/tests/places.json', import.meta.url), 'utf8')) as {
  readonly ways: readonly (readonly string[])[]; readonly apart: readonly (readonly [string, string])[]; readonly names: readonly (readonly [string, string])[]
}

describe('places', () => {
  it.each(ways.map(way => [way.at(-1)!, way] as const))('above %s stand on one line', (at, way) => {
    expect(wayTo(at)).toEqual(way)
    expect(wayTo(placeKey(at))).toEqual(way.map(placeKey))
    expect(way.map(depthOf)).toEqual(way.map((_, i) => i))
    for (const place of way) expect([place, isAtOrBelow(at, place), isAtOrBelow(place, at)]).toEqual([place, true, place === at])
  })

  it('beside each other are not above each other', () => {
    for (const [a, b] of apart) expect([a, b, isAtOrBelow(a, b), isAtOrBelow(b, a)]).toEqual([a, b, false, false])
  })

  it('have one that is above several', () => {
    expect([lowestAbove(['a/b', 'a/c']), lowestAbove(['a', 'a/b']), lowestAbove(['a', 'b']), lowestAbove(['keys default', 'a']), lowestAbove([])]).toEqual(['a/*', 'a', '*', '/', '/'])
  })

  it('have at most one `*`, at the end, for rules and for grants', () => {
    for (const at of ['/', '*', 'crm', 'games/*', 'games/duel', 'keys default', 'branch main', 'crm keys default']) expect(isPlace(at), at).toBe(true)
    for (const at of ['', '/crm', 'crm/', 'a b', 'keys staff', 'x y keys default', 'games/* keys default', 'authority', 5, 'money/*/*', 'money/*/a', 'money*', '**']) expect(isPlace(at), String(at)).toBe(false)
    expect(['/', '/*', 'crm', 'games/*', 'games/duel'].map(name => targetKind(`topic:${name}`))).toEqual(Array(5).fill('topic'))
    expect(['money/*/*', 'money/*/a', 'money*', '*'].map(name => targetKind(`topic:${name}`))).toEqual(Array(4).fill(null))
    expect([placeOfTarget('page'), placeOfTarget('topic:crm/eu'), placeOfTarget('branch:main')]).toEqual(['/', 'crm/eu', 'branch main'])
  })
})

describe('the name of a binding', () => {
  it('is judged at its first `*`', () => {
    for (const [name, place] of names) expect([name, placeOfName(name)]).toEqual([name, place])
  })

  it('reaches below that whatever is, or is above, a topic that it stands for', () => {
    const within = (name: string, ...at: string[]) => at.filter(place => isWithinName(place, name))
    expect(within('account/*', '/', '*', 'account', 'account/*', 'account/7', 'account/7/*', 'account/7/x', 'account/a b', 'account/7 keys default', 'accounts/7')).toEqual(['account/7'])
    expect(within('totals/*/*', 'totals', 'totals/*', 'totals/7', 'totals/7/*', 'totals/7/eur', 'totals/7/eur/*', 'totals/7/eur/x')).toEqual(['totals/7', 'totals/7/*', 'totals/7/eur'])
    expect(within('team/ledger/*', 'team', 'team/other', 'team/ledger', 'team/ledger/book')).toEqual(['team/ledger/book'])
    expect(within('notes', 'notes', 'notes/a', 'notes keys default')).toEqual([])
  })
})
