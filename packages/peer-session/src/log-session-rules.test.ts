import { describe, expect, it } from 'vitest'
import { rowIdOf, SIGNERS, type Enough, type Place, type Rule, type RuleRow } from '@chronolog/authority'
import { page } from './authority-page.fixture.js'
import { rulesAsked } from './authority-rights.js'
import { waitsToEnter } from './authority-asked.js'
import { shortestWaitMs } from './log-application-rules.js'
import { agree, approvedFirst, onlyHere, ruleStatement, ruleWarnings } from './log-session-rules.js'

const DAY = 86_400_000
const p = page()
/** A log with these rules, each written by an entry of its own, whoever might have. */
function registers(...rules: readonly Rule[]) {
  const rows = rules.map((rule, i): RuleRow => ({ ...rule, id: rowIdOf((i + 1).toString(16).padStart(64, '0'), 0), made: { key: p.owner.id, atMs: i, by: [] } }))
  const regs = p.regs().clone()
  for (const row of rows) regs.setRule(row)
  return { regs, state: p.state(regs), ids: rows.map(({ id }) => id) }
}
const two = agree({ of: 'grp:two', need: 2 }), waits = (days: number) => agree({ of: 'acct:ann', need: 1, waitMs: days * DAY })

describe('which rules are asked', () => {
  it('are those from the nearest place that governs itself down, for a power from above it those above too, and a sealed one always', () => {
    const { state, ids: [root, own, sealed, writes] } = registers(
      { at: '/', may: ['govern'], ways: [two] }, { at: 'games/7', may: ['govern'], ways: [two] }, { at: '/', may: ['settings.order'], ways: [] }, { at: 'games/7', may: ['write'], ways: ['here'] })
    const asked = (held: string, at: Place, given: Place = at) => rulesAsked(state, held, at, given).map(({ id }) => id).sort()
    expect(asked('govern', 'games/8')).toEqual([root])
    expect(asked('govern', 'games/7')).toEqual([own])
    expect(asked('govern', 'games/7/hall')).toEqual([own])
    expect(asked('govern', 'games/7', '/')).toEqual([root, own].sort())
    expect(asked('settings.order', 'games/7')).toEqual([own, sealed].sort())
    expect(asked('write', 'games/7')).toEqual([writes])
    expect(asked('bind', 'games/7')).toEqual([])
  })

  it('hold back a word, the acts that take it, and nothing that a rule about giving it names', () => {
    /** Whether a rule at `/` about these is asked for each. */
    const asked = (rule: Partial<Rule> & Pick<Rule, 'may'>, ...held: readonly string[]) => { const { state } = registers({ at: '/', ways: [two], ...rule }); return held.map(what => rulesAsked(state, what, '/').length === 1) }
    expect(asked({ may: ['registry'] }, 'registry:sequencer', 'registry', 'settings.order')).toEqual([true, true, false])
    expect(asked({ may: ['registry:sequencer'] }, 'registry:sequencer', 'registry:other')).toEqual([true, false])
    expect([asked({ may: ['govern'] }, 'route', 'release', 'renew', 'withdraw'), asked({ may: ['bind'] }, 'release'), asked({ may: ['moderate'] }, 'withdraw')]).toEqual([[true, false, false, false], [true], [true]])
    // `*` is every word, and doesn't keep anybody from coming in
    expect(asked({ may: ['*'] }, 'write', 'route', 'enter')).toEqual([true, true, false])
    expect(asked({ may: ['write'], to: 'grp:partners' }, 'write')).toEqual([false])
  })

  it('let whoever comes in wait, all of them or those nobody named', () => {
    const of = (...rules: readonly Rule[]) => { const { regs } = registers(...rules); return [waitsToEnter(regs, true), waitsToEnter(regs, false)] }
    expect([of(), of(approvedFirst('unnamed')), of(approvedFirst('every'))]).toEqual([[false, false], [false, true], [true, true]])
  })
})

describe('how soon something can change at a place', () => {
  it('is the shortest way of anybody, from `/` down', () => {
    const days = (at: Place, ...rules: readonly Rule[]) => { const ms = shortestWaitMs(registers(...rules).state, at); return ms === null ? null : ms / DAY }
    const all = ['bind', 'govern', 'seal'], root: Rule = { at: '/', may: all, ways: [waits(7)] }
    expect(days('games/7')).toBe(0)
    expect(days('games/7', root)).toBe(7)
    // Whoever governs there alone is quicker than the log
    expect(days('games/7', root, { at: 'games/7', may: all, ways: [waits(2), 'above'] })).toBe(2)
    // The log's own people are held by the rule there too, unless it lets them through
    expect(days('games/7', { at: 'games/7', may: all, ways: [waits(2)] })).toBe(2)
    expect(days('games/7', { at: 'games/7', may: all, ways: [waits(2), 'above'] })).toBe(0)
    expect(days('games/7', { at: '/', may: all, ways: [] })).toBeNull()
  })
})

describe('what an app writes', () => {
  it('names words in any order, and is refused where it is no rule', () => {
    expect(ruleStatement({ at: '/', may: ['govern', 'bind'], ways: [agree({ of: 'grp:two', need: 2, keys: ['passkey', 'device'] })] }))
      .toEqual({ relation: 'rule', at: '/', may: ['bind', 'govern'], ways: [{ agree: { of: 'grp:two', need: 2, keys: ['device', 'passkey'] } }] })
    expect(() => ruleStatement({ at: 'games 7', may: ['govern'], ways: [] })).toThrow('RULE_INVALID')
    expect(ruleStatement(onlyHere('games/7'))).toMatchObject({ at: 'games/7', may: ['*'], ways: ['here', 'above'] })
  })

  it('says that a rule which only asks people to agree to writes is for the program to enforce', () => {
    const agreed = agree({ of: 'grp:board', need: 2 }), says = (may: Rule['may'], ways: Rule['ways']) => ruleWarnings({ at: 'notes', may, ways }).some(line => line.includes('tx.approved'))
    expect([says(['write'], [agreed]), says(['do:pay'], [agreed]), says(['write'], ['above', agreed]), says(['bind'], [agreed])]).toEqual([true, true, false, false])
  })

  it('says that whoever has a program\'s word uses it without asking', () => {
    const agreed = agree({ of: 'grp:board', need: 2 }), says = (may: Rule['may'], ways: Rule['ways']) => ruleWarnings({ at: 'os', may, ways }).filter(line => line.includes('each time it is used'))
    expect([says(['os.sudo'], [agreed]), says(['*'], [agreed])].map(lines => lines.length)).toEqual([1, 1])
    expect([...says(['os.sudo'], ['here', agreed]), ...says(['moderate'], [agreed])]).toEqual([])
  })

  it('says beforehand what can\'t be taken back, and who decides alone', () => {
    const says = (rule: Partial<Rule>) => ruleWarnings({ at: '/', may: ['govern'], ways: [two], ...rule }).length
    expect([says({}), says({ ways: [] }), says({ fixed: true }), says({ ways: [waits(1)] }), says({ may: ['bind'], ways: [waits(1)] })]).toEqual([0, 1, 1, 1, 0])
    expect(ruleWarnings({ at: 'games/7', may: ['bind'], ways: [] })).not.toEqual(ruleWarnings({ at: '/', may: ['bind'], ways: [] }))
  })
  it('and where too few are there to agree, at any place', () => {
    const says = (enough: Enough, count: number, at = 'games/7') => ruleWarnings({ at, may: ['bind'], ways: ['above', agree(enough)] }, { voters: () => count, signers: 2 })
    expect([says({ of: 'grp:board', need: 2 }, 2), says({ of: 'grp:board', need: 2 }, 1).length, says({ of: 'grp:board', need: 2 }, 1, '/').length]).toEqual([[], 1, 1])
    expect([says({ of: SIGNERS, need: 'signers' }, 1).length, says({ of: SIGNERS, need: 'signers' }, 2).length]).toEqual([1, 0])
    // More than half of nobody is somebody
    expect(says({ of: 'grp:none', need: { part: [1, 2], of: 'all' } }, 0)).toHaveLength(1)
  })
})
