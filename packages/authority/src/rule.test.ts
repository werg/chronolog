import { describe, expect, it } from 'vitest'
import { decide } from './deciding.js'
import { decidingOf, enoughProblem, governsItself, isHeld, isWho, readRule, rowIdOf, ruleProblem, sealed, type Enough } from './rule.js'

const ann = 'acct:ann', ben = 'acct:ben', two: Enough = { of: [ann, ben], need: 2 }

describe('a rule', () => {
  it('has one form, for each use that the design names', () => {
    for (const rule of [
      { at: 'games/duel', may: ['bind', 'govern'], ways: ['above', { agree: two }] },
      // Any threshold and any word: nobody's vote is built in
      { at: 'machine', may: ['os.sudo'], ways: ['above', { agree: { of: ['grp:admins'], need: 1, notAuthor: true } }] },
      { at: '/', may: ['govern'], ways: [{ agree: { of: ['has:govern'], need: { part: [2, 3], of: 'all' }, waitMs: 86_400_000, stop: [ann], votes: 'council', fallback: [ben] } }], fixed: true },
      { at: '/', may: ['admit'], ways: [{ agree: { of: ['@signers'], need: 'signers' } }], to: '@anyone' },
      { at: 'crm', may: ['*'], ways: ['here', 'above'] },
      { at: 'crm', may: ['bind'], ways: [] },
      { at: '/', may: ['enter'], ways: ['named', { agree: { of: ['has:admit'], need: 1 } }] },
      { at: 'branch main', may: ['bind', 'release'], ways: [{ agree: { of: [ann], need: 1, together: true, from: 'https://approve.example', keys: ['passkey'] } }] },
      { at: '/', may: ['renew'], ways: [{ agree: two }] },
    ]) expect(ruleProblem(rule), JSON.stringify(rule)).toBeNull()
  })

  it('is refused in any other form, and says why', () => {
    const rule = { at: 'crm', may: ['bind'], ways: ['above', { agree: two }] }, agree = (more: object) => ({ ...rule, ways: [{ agree: { ...two, ...more } }] })
    for (const [odd, why] of [
      [{ ...rule, may: ['write', 'bind'] }, 'ascending'], [{ ...rule, may: ['administrator'] }, '`may`'], [{ ...rule, may: [] }, '`may`'], [{ ...rule, at: 'crm ' }, '`at`'], [{ ...rule, to: 'has:govern' }, '`to`'], [{ ...rule, to: '@signers' }, '`to`'],
      [{ ...rule, at: '/' }, 'above `/`'], [{ ...rule, ways: ['above', 'above'] }, 'each word once'], [{ ...rule, ways: ['named'] }, 'come in'], [{ ...rule, fixed: false }, '`fixed`'],
      [{ ...rule, note: 1 }, 'a rule has'], [agree({ of: [ben, ann] }), 'ascending'], [agree({ need: 0 }), '`need`'], [agree({ need: 'signers' }), '`need`'],
      [agree({ need: { part: [2, 2], of: 'all' } }), '`need`'], [agree({ need: { part: [1, 2], of: 'voices' } }), 'first to speak'], [agree({ from: 'https://a.example' }), '`from`'],
      [agree({ together: true, waitMs: 60_000 }), 'no wait'], [agree({ stop: [ann] }), '`stop`'], [agree({ votes: 'council' }), '`votes`'], [agree({ fallback: [ann] }), '`fallback`'],
      [agree({ waitMs: 90_000 }), 'whole minutes'], [agree({ waitMs: undefined }), 'nothing but'],
    ] as const) { expect(ruleProblem(odd), JSON.stringify(odd)).toContain(why); expect(readRule(odd)).toBeNull() }
  })

  it('says what it is about', () => {
    expect([sealed({ ways: [] }), sealed({ ways: ['above'] })]).toEqual([true, false])
    expect([governsItself({ may: ['govern'] }), governsItself({ may: ['*'] }), governsItself({ may: ['bind'] }), governsItself({ may: ['govern'], to: '@anyone' })]).toEqual([true, true, false, false])
    expect(['bind', 'crm.sales', 'settings.order', 'registry:quickjs', 'enter', '*'].every(isHeld)).toBe(true)
    expect(['publisher', 'registry:', 'settings', 'do:post', 'issuers'].some(isHeld)).toBe(false)
  })

  it('counts nobody who can\'t be told, but may hold back giving to them', () => {
    expect([ann, 'grp:staff@crm', '@signers', 'has:govern', '@anyone'].every(isWho)).toBe(true)
    expect(['@joined', '@unnamed', '@owner', 'link:a7', '@guest', 'has:enter', 'has:*'].some(isWho)).toBe(false)
    for (const to of ['@joined', '@unnamed', '@owner', 'link:a7']) expect(ruleProblem({ at: 'crm', may: ['write'], ways: ['above'], to })).toBeNull()
    expect(ruleProblem({ at: 'crm', may: ['write'], ways: ['above'], to: '@guest' })).toContain('`to`')
  })

  it('counts by the one way of counting', () => {
    const asked = { kinds: ['bind'], people: 4, openedMs: 0, nowMs: 1 }, yes = (n: number) => new Map(Array.from({ length: n }, (_, i) => [String(i), 'yes' as const]))
    const passes = (e: Enough, n: number, signers = 3): boolean => decide(decidingOf(e, signers), { ...asked, voices: yes(n) }) === 'passed'
    expect([passes(two, 1), passes(two, 2)]).toEqual([false, true])
    expect([passes({ of: [ann], need: { part: [1, 2], of: 'all' } }, 2), passes({ of: [ann], need: { part: [1, 2], of: 'all' } }, 3)]).toEqual([false, true])
    expect([passes({ of: ['@signers'], need: 'signers' }, 2), passes({ of: ['@signers'], need: 'signers' }, 3)]).toEqual([false, true])
    expect(enoughProblem({ of: [ann], need: { part: [1, 2], of: 'voices' }, voteMs: 60_000, least: [1, 4] })).toBeNull()
  })
})

describe('a rule as a row', () => {
  it('reads one that stands at a place, and at nothing else', () => {
    const at = (at: string) => readRule({ at, may: ['bind'], ways: [] })
    expect(at('money/*')).toEqual({ at: 'money/*', may: ['bind'], ways: [] })
    expect(at('money/*/*')).toBeNull()
  })
  it('gives each row of an entry an id of its own, the same on every device', () => {
    const ids = [rowIdOf('aa'.repeat(32), 0), rowIdOf('aa'.repeat(32), 1), rowIdOf('ab'.repeat(32), 0)]
    expect(new Set(ids).size).toBe(3)
    expect(rowIdOf('aa'.repeat(32), 0)).toBe(ids[0])
  })
})
