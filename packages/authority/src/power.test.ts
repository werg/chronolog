import { describe, expect, it } from 'vitest'
import { fromOf, fromSet, GUEST, STANDARD_WORDS, subjectKind } from './model.js'
import { chainPowerProblem, conditionOrder, isMeant, MAX_USES_MS, nameAt, narrowingsOf, nearestName, placeOfNamed, powerProblem, readPower, wordsProblem, type Power } from './power.js'

const id = 'a1'.repeat(32), law = 'b2'.repeat(32), to: Power = { who: 'acct:ann', may: ['write'], at: 'crm' }, lent: Power = { ...to, from: 'me' }

describe('a power', () => {
  it('has one form, for each use that the design names', () => {
    for (const power of [
      to, { who: 'acct:ann', may: ['*'], at: '/' }, { who: 'grp:accounts', may: ['role:writer'], at: '/' }, { who: '@anyone', may: ['read'], at: '/' }, { who: 'grp:members', may: ['read'], at: 'games' },
      { who: '@owner', may: ['*'], at: 'games/*' }, { who: 'grp:testers', may: ['read'], at: 'branch beta' }, { who: 'grp:home-admins', may: ['bind', 'do:post', 'os.sudo'], at: '*' },
      { who: `pid:${id}`, may: ['vouch'], at: '/' }, { who: 'acct:ann', may: ['*', 'host'], at: '/', except: ['govern', 'os.login'], until: 1, laws: [law], lends: 0 },
      { who: 'acct:agent:1', may: ['write'], at: 'crm', endsWithPerson: true }, lent, { ...lent, from: id, tied: true, lends: 8 }, { ...lent, who: 'grp:staff@crm', at: 'crm/eu' },
      { ...to, may: ['role:seller@crm/*'], at: 'crm/eu' }, { ...to, only: [{ of: 'command', any: ['run'] }, { of: 'path', any: ['a'] }, { of: 'path', any: ['a', 'b'] }, { of: 'path', any: ['b'] }] }, { ...lent, only: [{ of: 'host', any: ['a.example', 'Ä'] }] },
      { ...to, only: [{ n: 0 }] }, { ...lent, only: [{ of: 'path', any: ['a'] }, { n: 9 }, { n: 1, per: 1_000 }, { n: 2, per: 1_000, each: 'key' }, { n: 3, per: MAX_USES_MS, each: 'person' }] },
    ]) expect(powerProblem(power), JSON.stringify(power)).toBeNull()
  })

  /** Fifteen values of 254 bytes, and one of so many: with 246 they come to 4096 bytes in all. */
  const wide = (last: number) => [{ of: 'path', any: [...Array.from({ length: 15 }, (_, i) => String(100 + i) + 'ä'.repeat(125) + 'a'), 'x'.repeat(last)] }]
  it('has narrowings of 4096 bytes at most', () => { expect([powerProblem({ ...to, only: wide(246) }), powerProblem({ ...to, only: wide(247) })]).toEqual([null, expect.stringContaining('4096')]) })

  it('is refused in any other form, and says why', () => {
    for (const [odd, why] of [
      [{ ...to, limits: [] }, '`limits`'],
      ...[
        {}, [], [{}], [{ of: 'path', any: [] }], [{ of: 'Path', any: ['a'] }], [{ of: 'path', any: [''] }], [{ of: 'path', any: ['a'.repeat(257)] }], [{ of: 'path', any: ['b', 'a'] }], [{ of: 'path', any: ['a', 'a'] }], [{ of: 'path', any: [1] }], [{ of: 'path', any: ['\ud800'] }],
        [{ of: 'path', any: ['a'], not: [] }], [{ of: 'path', any: ['a'] }, { of: 'path', any: ['a'] }], [{ of: 'path', any: ['a'] }, { of: 'command', any: ['a'] }], [{ of: 'path', any: ['a', 'b'] }, { of: 'path', any: ['a'] }],
        Array.from({ length: 9 }, (_, i) => ({ of: `k${i}`, any: ['a'] })), wide(247), [{ of: 'path', any: Array.from({ length: 65 }, (_, i) => String(1000 + i)) }],
      ].map(only => [{ ...to, only }, '`only`'] as const),
      [{ ...to, until: undefined }, '`until`'], [{ ...to, who: 'row:crm' }, '`who`'], [{ ...to, who: GUEST }, GUEST], ...['grp:signers', 'grp:members@crm', '@signed-in', 'org:github-org:acme', 'from:home/admins', 'link:a7'].map(who => [{ ...to, who }, '`who`'] as const),
      [{ ...to, may: [] }, '`may`'], [{ ...to, may: ['write', 'read'] }, 'ascending'], [{ ...to, may: ['administrator'] }, '`may`'], [{ ...to, may: ['role:Staff'] }, '`may`'], [{ ...to, at: 'crm/*/*' }, '`at`'],
      [{ ...to, except: ['read'] }, 'goes with `*`'], [{ ...to, may: ['*'], except: ['role:writer'] }, '`except`'], [{ ...to, lends: 9 }, '`lends`'], [{ ...to, laws: ['x'] }, '`laws`'], [{ ...to, tied: true }, 'goes with `from`'],
      [{ ...to, who: 'grp:staff', endsWithPerson: true }, '`endsWithPerson`'], [{ ...to, from: 'you' }, '`from`'], [{ ...lent, may: ['role:writer'] }, 'no role'], [{ ...lent, who: 'grp:members' }, 'is lent to'],
      ...['enter', 'host', 'vouch'].map(w => [{ ...to, may: [w] }, 'at `/` alone'] as const),
      [{ ...to, who: 'grp:staff@games' }, 'means nothing'], [{ ...to, may: ['role:staff@crm'], at: '/' }, 'means nothing'],
    ] as const) { expect(powerProblem(odd), JSON.stringify(odd)).toContain(why); expect(readPower(odd)).toBeNull() }
  })

  it('means what one of its lines lets, and nothing of a kind that isn\'t said', () => {
    const path = { of: 'path', any: ['docs', 'site'] }, run = { of: 'command', any: ['run'] }
    expect([isMeant([], {}), isMeant([[]], {}), isMeant([[path]], { path: 'docs' }), isMeant([[path]], { path: 'apps' }), isMeant([[path]], { command: 'run' })]).toEqual([false, true, true, false, false])
    expect([isMeant([[path, run]], { path: 'docs', command: 'run' }), isMeant([[path, run]], { path: 'docs' }), isMeant([[path], [run]], { command: 'run' }), isMeant([[path, { of: 'path', any: ['site'] }]], { path: 'docs' })]).toEqual([true, false, true, false])
  })

  it('has its conditions in one order, and counts its uses once for each period and whom they are counted for', () => {
    const inOrder = [{ of: 'host', any: ['b'] }, { of: 'path', any: ['a'] }, { n: 9 }, { n: 1, each: 'key' }, { n: 5, each: 'person' }, { n: 1, per: 1_000 }] as const
    expect([...inOrder].reverse().sort(conditionOrder)).toEqual(inOrder)
    expect(() => narrowingsOf(inOrder)).toThrow(RangeError)
    for (const only of [
      [{ n: -1 }], [{ n: 1.5 }], [{ n: 1, per: 999 }], [{ n: 1, per: MAX_USES_MS + 1 }], [{ n: 1, per: undefined }], [{ n: 1, each: 'device' }], [{ n: 1, id: 'f'.repeat(64) }], [{ n: 1 }, { n: 2 }],
      [{ n: 1, per: 1_000 }, { n: 1 }], [{ n: 1, each: 'person' }, { n: 1, each: 'key' }], [{ n: 1 }, { of: 'path', any: ['a'] }], [{ n: 1, of: 'path', any: ['a'] }], Array.from({ length: 9 }, (_, k) => ({ n: 1, per: 1_000 + k })),
    ]) expect(powerProblem({ ...to, only }), JSON.stringify(only)).toContain('`only`')
  })

  it('counts its uses in a log, and not in a chain outside of one', () => {
    const gift = { ...to, who: GUEST }, loan = { ...gift, from: 'me' }, docs = { of: 'path', any: ['docs'] }
    expect([chainPowerProblem({ ...gift, only: [docs] }, 'gives'), chainPowerProblem(loan, 'lends'), chainPowerProblem(to, 'gives')]).toEqual([null, null, expect.stringContaining('`who`')])
    expect([chainPowerProblem({ ...gift, only: [docs, { n: 1 }] }, 'gives'), chainPowerProblem({ ...loan, only: [{ n: 1 }] }, 'lends')]).toEqual([expect.stringContaining('`only`'), expect.stringContaining('`only`')])
  })

  it('names nobody where it isn\'t known yet who comes', () => {
    const gift = { ...to, who: GUEST }, loan = { ...gift, from: 'me' }
    expect([powerProblem(gift, 'gives'), powerProblem(loan, 'lends')]).toEqual([null, null])
    expect([powerProblem(to, 'gives'), powerProblem(loan, 'gives'), powerProblem(gift, 'lends'), powerProblem({ ...loan, from: id }, 'lends')].every(why => why !== null)).toBe(true)
  })

  it('goes by roles that name words', () => {
    for (const words of STANDARD_WORDS) expect(wordsProblem({ at: '/', ...words })).toBeNull()
    for (const may of [['role:writer'], ['write', 'read'], ['publisher']]) expect(wordsProblem({ at: '/', name: 'staff', may })).not.toBeNull()
    expect([wordsProblem({ at: '/', name: 'signs-in', may: ['vouch'] }), wordsProblem({ at: 'crm', name: 'signs-in', may: ['vouch'] })]).toEqual([null, '`vouch` is given at `/` alone'])
  })
})

describe('a name', () => {
  it('stands at a place, which may have any sign but a space', () => {
    for (const [name, at, full] of [['staff', '/', 'staff'], ['staff', 'games', 'staff@games'], ['grp:staff', 'a@b/c', 'grp:staff@a@b/c'], ['staff', 'games/*', 'staff@games/*']] as const) {
      expect(nameAt(name, at)).toBe(full)
      expect(placeOfNamed(full)).toEqual({ name, at })
    }
    expect(['grp:staff@/', 'grp:staff@', 'grp:staff@games/*/*', 'grp:staff@crm keys default'].map(subjectKind)).toEqual([null, null, null, null])
  })

  it('means the nearest one at or above', () => {
    const there = new Set(['staff', 'staff@games', 'staff@crm']), means = (name: string, place: string) => nearestName(full => there.has(full), name, place)
    expect([means('staff', 'games/duel'), means('staff', 'games'), means('staff', 'shop'), means('guards', 'games')]).toEqual(['staff@games', 'staff@games', 'staff', null])
    expect([means('staff@games', 'games/duel'), means('staff@crm', 'games'), means('staff@games/duel', 'games/duel')]).toEqual(['staff@games', null, null])
  })

  it('of an audience elsewhere tells where its source stands from where the audience does', () => {
    for (const [source, audience] of [['home', 'admins'], ['home', 'admins@games/duel'], ['home@games/duel', 'admins'], ['home@a@b/c', 'admins@d/e@f']] as const) {
      expect(fromOf(fromSet(source, audience))).toEqual({ source, audience })
      // No statement names such a set: a group that it fills has a name of its own
      expect(subjectKind(fromSet(source, audience))).toBeNull()
    }
    for (const none of ['from:home', 'from:home@games/admins', 'from:home/', 'from:/admins', 'from:home admins', 'from:home/Admins']) expect(fromOf(none), none).toBeNull()
  })
})
