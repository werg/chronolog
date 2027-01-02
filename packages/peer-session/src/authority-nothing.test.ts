/** What changes nobody's rights now, and may later: who may say it (docs/POWERS.md). */
import { GUEST } from '@chronolog/authority'
import { describe, expect, it } from 'vitest'
import { grant, member, MIN, page, pid } from './authority-page.fixture.js'
import { createLogIdentity } from './log-session.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { onlyHere, ruleStatement } from './log-session-rules.js'

const order = { verifier: 'none', policy: 'none' } as const

describe('a statement that gives and takes nothing', () => {
  const [stranger, writer] = [createLogIdentity(), createLogIdentity()]
  const open = () => {
    const p = page({ settings: { authority: { order }, '/': { order }, journal: { readers: 'public' } } })
    p.ok(p.owner, [{ relation: 'admit', key: writer.id, at: '/' }, grant(pid(writer), 'writer'), { relation: 'words', at: '/', name: 'guest-of-honour', may: [] }])
    return p
  }
  const code = (r: { ok: boolean; code?: string }): string => (r.ok ? 'ok' : r.code!)
  const later: readonly (readonly [string, (who: string) => AuthorityAssertion])[] = [
    ['a role without any right yet', who => grant(who, 'guest-of-honour')],
    ['a group that has nothing yet', who => member('grp:board', who)],
    ['a rule that holds back what comes from above, where nothing does yet', () => ruleStatement(onlyHere('nowhere'))],
  ]
  for (const [what, says] of later) it(`${what}: neither a stranger nor a writer says it, and an owner does`, () => {
    const p = open()
    expect(code(p.submit(stranger, [says(pid(stranger))]))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(code(p.submit(writer, [says(pid(writer))]))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(code(p.submit(p.owner, [says(pid(writer))]))).toBe('ok')
  })
  it('what is so already is said again by a member, and by no stranger', () => {
    const p = open(), same = member('grp:board', pid(writer))
    p.ok(p.owner, [same])
    const was = [...p.regs().groupMembers.values()].map(({ made }) => made)
    expect(code(p.submit(stranger, [same]))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(code(p.submit(writer, [same]))).toBe('ok')
    // It is as the owner made it
    expect([...p.regs().groupMembers.values()].map(({ made }) => made)).toEqual(was)
    // A power with the same words is a second one, and no repetition: that takes who may give it
    expect(code(p.submit(writer, [grant(pid(writer), 'writer')]))).toBe('AUTHORITY_UNAUTHORIZED')
  })
  it('what the clock changed since the last entry is not the next author\'s doing: a topic under a rule of its own that is private from now on, an invitation that is over', () => {
    const p = open(), admin = createLogIdentity(), secret = createLogIdentity()
    p.ok(p.owner, [{ relation: 'admit', key: admin.id, at: '/' }, grant(pid(admin), 'admin'), { relation: 'invite', publicKeyHex: secret.publicKeyHex, people: 1, until: p.now() + 2.5 * MIN, gives: [{ who: GUEST, may: ['role:writer'], at: '/' }] }])
    p.ok(p.owner, [ruleStatement(onlyHere('journal')), { relation: 'settings', topic: 'journal', readers: { group: 'a'.repeat(64) } }])
    p.ok(admin, [{ relation: 'admit', key: stranger.id, at: '/' }])
  })
})
