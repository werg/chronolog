/** What changes nobody's rights now, and may later: who may say it (docs/AUTHORITY_MODEL.md §2.9). */
import { describe, expect, it } from 'vitest'
import { grant, member, MIN, page, pid } from './authority-page.fixture.js'
import { createLogIdentity } from './log-session.js'
import type { AuthorityAssertion } from './datalog-authority.js'

const order = { verifier: 'none', policy: 'none' } as const

describe('a statement that gives and takes nothing', () => {
  const [stranger, writer] = [createLogIdentity(), createLogIdentity()]
  const open = () => {
    const p = page({ settings: { authority: { order }, '/': { order }, journal: { readers: 'public' } } })
    p.ok(p.owner, [{ relation: 'admit', principalHex: writer.id }, grant(pid(writer), 'writer'), { relation: 'role', name: 'guest-of-honour', label: 'Guest', caps: [] }])
    return p
  }
  const code = (r: { ok: boolean; code?: string }): string => (r.ok ? 'ok' : r.code!)
  const later: readonly (readonly [string, (who: string) => AuthorityAssertion])[] = [
    ['a role without any right yet', who => grant(who, 'guest-of-honour')],
    ['a group that has nothing yet', who => member('grp:board', who)],
    ['a cut where nothing comes from above yet', () => ({ relation: 'target_policy', target: 'topic:nowhere', inherit: false })],
  ]
  for (const [what, says] of later) it(`${what}: neither a stranger nor a writer says it, and an owner does`, () => {
    const p = open()
    expect(code(p.submit(stranger, [says(pid(stranger))]))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(code(p.submit(writer, [says(pid(writer))]))).toBe('AUTHORITY_UNAUTHORIZED')
    expect(code(p.submit(p.owner, [says(pid(writer))]))).toBe('ok')
  })
  it('what is so already is said again by a member, and by no stranger', () => {
    const p = open()
    for (const same of [{ relation: 'admission_mode', mode: 'attested' }, grant(pid(writer), 'writer')] as AuthorityAssertion[]) {
      expect(code(p.submit(stranger, [same]))).toBe('AUTHORITY_UNAUTHORIZED')
      expect(code(p.submit(writer, [same]))).toBe('ok')
    }
  })
  it('what the clock changed since the last entry is not the next author\'s doing: a cut topic that is private from now on, an invitation that is over', () => {
    const p = open(), admin = createLogIdentity(), secret = createLogIdentity()
    p.ok(p.owner, [{ relation: 'admit', principalHex: admin.id }, grant(pid(admin), 'admin'), { relation: 'invite', publicKeyHex: secret.publicKeyHex, role: 'writer', maxUses: 1, expiresAtMs: p.now() + 2.5 * MIN }])
    p.ok(p.owner, [{ relation: 'target_policy', target: 'topic:journal', inherit: false }, { relation: 'settings', topic: 'journal', readers: { group: 'a'.repeat(64) } }])
    p.ok(admin, [{ relation: 'admit', principalHex: stranger.id }])
  })
})
