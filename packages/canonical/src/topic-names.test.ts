import { describe, expect, it } from 'vitest'
import { domainLookup, fitsTemplate, isBindName, isTopicName, nameInKey, templateOf } from './topic-names.js'

describe('the names of topics', () => {
  it('are places in one tree, and never the rules, the votes or anything below them', () => {
    expect(['notes', 'team/plans', 'a/b/c', 'authority-notes', 'votesx', 'team/votes', 'x/authority', 'ä'].filter(name => !isTopicName(name))).toEqual([])
    expect(['', '/', '/notes', 'notes/', 'a b', 'authority', 'authority/x', 'votes', 'votes/a', 'votes//', 'x'.repeat(513), '\ud800'].filter(isTopicName)).toEqual([])
    const deepPart = `money/book/thing/${'a'.repeat(64)}/strategies/${'b'.repeat(64)}`
    expect(isTopicName(deepPart)).toBe(true)
    expect(templateOf(deepPart, 'money')).toBe('money/*/*/*/*/*')
    expect(['account/*', 'totals/*/*', 'notes', 'team/ledger/*/*'].filter(name => !isBindName(name))).toEqual([])
    expect(['*', 'account/*/x', 'votes/*'].filter(isBindName)).toEqual([])
  })

  it('say the domain: the nearest name at or above that begins one, else the root', () => {
    const of = domainLookup(new Set(['team', 'team/ledger', 'a/b']))
    expect(Object.fromEntries(['/', 'notes', 'team', 'team/plans', 'teams', 'team/ledger', 'team/ledger/7f/x', 'team/ledgers', 'a', 'a/c', 'a/b/c'].map(name => [name, of(name)]))).toEqual({
      '/': '/', notes: '/', team: 'team', 'team/plans': 'team', teams: '/', 'team/ledger': 'team/ledger', 'team/ledger/7f/x': 'team/ledger', 'team/ledgers': 'team', a: '/', 'a/c': '/', 'a/b/c': 'a/b',
    })
    // The rules and the votes on a domain are domains by themselves, also in a log with nothing but its root
    for (const lookup of [of, domainLookup(new Set())]) expect(['authority', 'votes//', 'votes/team', 'votes/authority', 'x/y'].map(lookup)).toEqual(['authority', 'votes//', 'votes/team', 'votes/authority', '/'])
  })

  it('fit the template that keeps the domain\'s name, or one part, and leaves the rest open', () => {
    expect([['account/7f', '/'], ['totals/7f/2a', '/'], ['team/ledger/account/x', 'team/ledger'], ['team/ledger/x', 'team/ledger'], ['team/plans/x', 'team'], ['team/ledger/x', '/']].map(([topic, domain]) => templateOf(topic!, domain!)))
      .toEqual(['account/*', 'totals/*/*', 'team/ledger/*/*', 'team/ledger/*', 'team/*/*', 'team/*/*'])
    // The domain's own name fits none
    expect([['team/ledger', 'team/ledger'], ['notes', '/'], ['team', 'team']].map(([topic, domain]) => templateOf(topic!, domain!))).toEqual([undefined, undefined, undefined])
    expect([['account/7f', 'account/*'], ['account/7f/x', 'account/*'], ['account/7f/x', 'account/*/*'], ['team/ledger/x', 'team/ledger/*'], ['accounts/7f', 'account/*']].map(([topic, template]) => fitsTemplate(topic!, template!)))
      .toEqual([true, false, true, true, false])
  })

  it('stand in a key as one part, so that no key of one begins with that of another', () => {
    const names = ['/', 'a', 'a/b', 'a/b/c', 'ab', 'a%2Fb', 'votes//', 'votes/a'], keys = names.map(name => `d/${nameInKey(name)}/`)
    expect(keys.flatMap((key, i) => keys.filter((other, j) => i !== j && other.startsWith(key)))).toEqual([])
    expect(keys.map(key => decodeURIComponent(key.split('/')[1]!))).toEqual(names)
  })
})
