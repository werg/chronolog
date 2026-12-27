import { describe, expect, it } from 'vitest'
import { domainLookup, isBindName, isTopicName, nameInKey } from './topic-names.js'

describe('the names of topics', () => {
  it('are places in one tree, and never the rules, the votes or anything below them', () => {
    expect(['notes', 'team/plans', 'a/b/c', 'authority-notes', 'votesx', 'team/votes', 'x/authority', 'ä'].filter(name => !isTopicName(name))).toEqual([])
    expect(['', '/', '/notes', 'notes/', 'a b', 'authority', 'authority/x', 'votes', 'votes/a', 'votes//', 'x'.repeat(257), '\ud800'].filter(isTopicName)).toEqual([])
    expect(['account/*', 'totals/*/*', 'notes'].filter(name => !isBindName(name))).toEqual([])
    expect(['*', 'account/*/x', 'votes/*', 'account/x/*'].filter(isBindName)).toEqual([])
  })

  it('say the domain: the nearest name at or above that begins one, else the root', () => {
    const of = domainLookup(new Set(['team', 'team/ledger', 'a/b']))
    expect(Object.fromEntries(['/', 'notes', 'team', 'team/plans', 'teams', 'team/ledger', 'team/ledger/7f/x', 'team/ledgers', 'a', 'a/c', 'a/b/c'].map(name => [name, of(name)]))).toEqual({
      '/': '/', notes: '/', team: 'team', 'team/plans': 'team', teams: '/', 'team/ledger': 'team/ledger', 'team/ledger/7f/x': 'team/ledger', 'team/ledgers': 'team', a: '/', 'a/c': '/', 'a/b/c': 'a/b',
    })
    // The rules and the votes on a domain are domains by themselves, also in a log with nothing but its root
    for (const lookup of [of, domainLookup(new Set())]) expect(['authority', 'votes//', 'votes/team', 'votes/authority', 'x/y'].map(lookup)).toEqual(['authority', 'votes//', 'votes/team', 'votes/authority', '/'])
  })

  it('stand in a key as one part, so that no key of one begins with that of another', () => {
    const names = ['/', 'a', 'a/b', 'a/b/c', 'ab', 'a%2Fb', 'votes//', 'votes/a'], keys = names.map(name => `d/${nameInKey(name)}/`)
    expect(keys.flatMap((key, i) => keys.filter((other, j) => i !== j && other.startsWith(key)))).toEqual([])
    expect(keys.map(key => decodeURIComponent(key.split('/')[1]!))).toEqual(names)
  })
})
