import { describe, expect, it } from 'vitest'
import { fromOf, fromSubject, GUEST, STANDARD_WORDS, subjectKind } from './model.js'
import { nameAt, nearestName, placeOfNamed, powerProblem, readPower, wordsProblem, type Power } from './power.js'

const id = 'a1'.repeat(32), law = 'b2'.repeat(32), to: Power = { who: 'acct:ann', may: ['write'], at: 'crm' }, lent: Power = { ...to, from: 'me' }

describe('a power', () => {
  it('has one form, for each use that the design names', () => {
    for (const power of [
      to, { who: 'acct:ann', may: ['*'], at: '/' }, { who: '@signed-in', may: ['role:writer'], at: '/' }, { who: '@unnamed', may: ['read'], at: '/' }, { who: '@joined', may: ['read'], at: 'games' },
      { who: '@owner', may: ['*'], at: 'games/*' }, { who: 'link:a7', may: ['read'], at: 'branch beta' }, { who: 'from:home/admins', may: ['bind', 'do:post', 'os.sudo'], at: '*' },
      { who: `pid:${id}`, may: ['vouch'], at: '/' }, { who: 'acct:ann', may: ['*', 'host'], at: '/', except: ['govern', 'os.login'], until: 1, laws: [law], lends: 0 },
      { who: 'acct:agent:1', may: ['write'], at: 'crm', endsWithPerson: true }, lent, { ...lent, from: id, tied: true, lends: 8 }, { ...lent, who: 'grp:staff@crm', at: 'crm/eu' },
      { ...to, may: ['role:seller@crm/*'], at: 'crm/eu' },
    ]) expect(powerProblem(power), JSON.stringify(power)).toBeNull()
  })

  it('is refused in any other form, and says why', () => {
    for (const [odd, why] of [
      [{ ...to, limits: [] }, '`limits`'], [{ ...to, only: {} }, '`only`'], [{ ...to, until: undefined }, '`until`'], [{ ...to, who: 'row:crm' }, '`who`'], [{ ...to, who: GUEST }, GUEST], [{ ...to, who: '@signers' }, '`who`'],
      [{ ...to, may: [] }, '`may`'], [{ ...to, may: ['write', 'read'] }, 'ascending'], [{ ...to, may: ['administrator'] }, '`may`'], [{ ...to, may: ['role:Staff'] }, '`may`'], [{ ...to, at: 'crm/*/*' }, '`at`'],
      [{ ...to, except: ['read'] }, 'goes with `*`'], [{ ...to, may: ['*'], except: ['role:writer'] }, '`except`'], [{ ...to, lends: 9 }, '`lends`'], [{ ...to, laws: ['x'] }, '`laws`'], [{ ...to, tied: true }, 'goes with `from`'],
      [{ ...to, who: 'grp:staff', endsWithPerson: true }, '`endsWithPerson`'], [{ ...to, from: 'you' }, '`from`'], [{ ...lent, may: ['role:writer'] }, 'no role'], [{ ...lent, who: '@joined' }, 'is lent to'],
      ...['enter', 'host', 'vouch'].map(w => [{ ...to, may: [w] }, 'at `/` alone'] as const),
      [{ ...to, who: 'grp:staff@games' }, 'means nothing'], [{ ...to, who: 'from:home@games admins' }, 'means nothing'], [{ ...to, may: ['role:staff@crm'], at: '/' }, 'means nothing'],
    ] as const) { expect(powerProblem(odd), JSON.stringify(odd)).toContain(why); expect(readPower(odd)).toBeNull() }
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
      expect(fromOf(fromSubject(source, audience))).toEqual({ source, audience })
      expect(subjectKind(fromSubject(source, audience))).toBe('group')
    }
    for (const none of ['from:home', 'from:home@games/admins', 'from:home/', 'from:/admins', 'from:home admins', 'from:home/Admins']) expect(fromOf(none), none).toBeNull()
  })
})
