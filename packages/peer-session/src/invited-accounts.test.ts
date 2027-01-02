import { GUEST, PAGE, PAGE_WORDS, RUNTIME_CAPABILITIES, SIGNED_IN, STANDARD_WORDS_REF, UNNAMED, type Power } from '@chronolog/authority'
import { RIGHTS_REF } from '@chronolog/authority/rights'
import { authorityStateOf } from './authority-rights.js'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { isMember } from './authority-asked.js'
import { applyAuthorityEntry, createAuthorityEntry, replayAuthority } from './authority-fold.js'
import type { AuthorityAssertion, AuthorityGenesis, JoinAttestation } from './authority-statements.js'
import { AuthorityRegisters, inviteAccountDigest } from './authority-registers.js'
import { deviceSubjectOf } from './authority-values.js'
import { guestStanding, pageOpensTo, signInviteRedeem, signJoinAttestation, credentialNote } from './authority-credentials.js'
import { genesisSigners } from './authority-signers.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { written } from './entries.fixture.js'
import { QUICKJS_INTERPRETER_REF } from './program-registry.js'
import { admitAs, ending, given, grant, inviteOf, openTo, wholeCheck, wordsIn, powerWords } from './authority-page.fixture.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'

const LOG = 'c'.repeat(64)
const EVERYBODY_WRITES = [openTo(UNNAMED, 'writer')]

/** A private page whose first fact lets every signed-in account write, as pages of a host do. Nobody but those who sign is there: each fact is one device's own. */
function page(powers: readonly Power[] = EVERYBODY_WRITES) {
  const issuer = createLogIdentity(), owner = createLogIdentity()
  const genesis: AuthorityGenesis = {
    logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'owner', rights: RIGHTS_REF, words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
    powers: [{ who: 'acct:owner', may: ['*'], at: '/' }, { who: deviceSubjectOf(issuer.publicKeyHex), may: ['vouch'], at: '/' }, ...powers], maxAttestationSkewMs: 300_000,
  }
  let regs = AuthorityRegisters.initial(genesis), now = 1_000
  const history: { entry: LogEntry; timeMs: number }[] = []
  const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]): string => {
    now += 1
    const fact = createAuthorityEntry({ logId: LOG, author, authorTimeMs: now, assertions })
    const res = applyAuthorityEntry(genesis, regs, fact.said, now, wholeCheck)
    if (!res.ok) return res.code
    regs = res.registers
    history.push({ entry: fact.said, timeMs: now })
    return 'ok'
  }
  const attest = (device: LogPrincipalIdentity, accountId: string, inviteId?: string): JoinAttestation => {
    const body = { issuedAtMs: now, expiresAtMs: now + 60_000, ...(inviteId !== undefined ? { inviteId } : {}) }
    return { ...body, issuerHex: issuer.publicKeyHex, signatureHex: signJoinAttestation(issuer.signingSeed, { ...body, logId: LOG, deviceHex: device.publicKeyHex, accountId }) }
  }
  const join = (device: LogPrincipalIdentity, accountId: string, inviteId?: string): AuthorityAssertion => ({ relation: 'join', attestation: { accountId, ...attest(device, accountId, inviteId) } })
  const invite = (role: string, options: { readonly maxUses?: number; readonly accountId?: string; readonly by?: LogPrincipalIdentity } = {}) => {
    const key = createLogIdentity()
    expect(submit(options.by ?? owner, [{ relation: 'invite', publicKeyHex: key.publicKeyHex, people: options.maxUses ?? 1, until: 1e12, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }], ...(options.accountId !== undefined ? { accountDigest: inviteAccountDigest(LOG, options.accountId) } : {}) }])).toBe('ok')
    const inviteId = inviteOf(regs, key.publicKeyHex)
    const redeem = (device: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'redeem', inviteId, signatureHex: signInviteRedeem(key.signingSeed, { logId: LOG, inviteId, deviceHex: device.publicKeyHex }) })
    return { inviteId, redeem, uses: () => regs.invites.get(inviteId)!.uses, accept: (device: LogPrincipalIdentity, accountId: string) => submit(device, [join(device, accountId, inviteId), redeem(device)]) }
  }
  const caps = (device: LogPrincipalIdentity, target: string = PAGE, at = regs.timeMs) => powerWords(authorityStateOf(genesis, regs), deviceSubjectOf(device.publicKeyHex), target, at)
  /** The folded facts give the same registers again, from the start and from a stored copy. */
  const agrees = () => {
    const again = replayAuthority(genesis, history, wholeCheck)
    expect(again.rejected).toBe(0)
    const bytes = encodeKernelCbor(regs.toRecord())
    expect(encodeKernelCbor(again.registers.toRecord())).toEqual(bytes)
    expect(encodeKernelCbor(AuthorityRegisters.fromRecord(regs.toRecord()).toRecord())).toEqual(bytes)
  }
  return { genesis, owner, submit, attest, join, invite, caps, agrees, regs: () => regs, member: (d: LogPrincipalIdentity) => isMember(genesis, regs, d.publicKeyHex), later: (ms: number) => { now += ms }, now: () => now }
}
/** What `*` is, as `powerWords` has it. */
const ALL = RUNTIME_CAPABILITIES.filter(word => !PAGE_WORDS.has(word) && word !== 'device').sort()
const two = () => [createLogIdentity(), createLogIdentity()] as const

describe('an accepted invitation is the account\'s', () => {
  for (const role of ['reader', 'writer', 'admin']) for (const approval of [false, true]) {
    it(`${role}${approval ? ', on a page that approves who comes in' : ''}: the next device comes in by itself, with exactly that role`, () => {
      const p = page(), [phone, laptop] = two()
      if (approval) expect(p.submit(p.owner, [ruleStatement(approvedFirst('unnamed'))])).toBe('ok')
      const link = p.invite(role)
      expect(link.accept(phone, 'ann')).toBe('ok')
      if (approval) {
        expect(p.caps(phone)).toEqual([])
        expect(p.regs().joinRequests.get(phone.id)).toMatchObject({ accountId: 'ann', inviteId: link.inviteId, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }] })
        expect(p.submit(p.owner, [{ relation: 'answer_join', key: phone.id, yes: true }])).toBe('ok')
      }
      expect(p.caps(phone)).toEqual(wordsIn(role))
      // from here on nobody but the person signs anything
      expect(p.submit(laptop, [p.join(laptop, 'ann')])).toBe('ok')
      expect(p.caps(laptop)).toEqual(role === 'admin' ? ['decide', 'introduce', 'read', 'write'] : wordsIn(role))
      if (role === 'admin') expect(p.submit(phone, [{ relation: 'admit', key: laptop.id, at: '/', as: { account: 'ann' } }])).toBe('ok')
      expect(p.caps(laptop)).toEqual(wordsIn(role))
      expect([p.member(phone), p.member(laptop)]).toEqual([true, true])
      expect(link.uses()).toBe(1)
      p.agrees()
    })
  }

  it('whoever the page does not name has what everybody signed in has', () => {
    const p = page(), [visitor, reader] = two()
    expect(p.submit(visitor, [p.join(visitor, 'vic')])).toBe('ok')
    expect(p.invite('reader').accept(reader, 'ann')).toBe('ok')
    expect([p.caps(visitor), p.caps(reader)]).toEqual([wordsIn('writer'), wordsIn('reader')])
  })

  it('a role changed afterwards changes on every device', () => {
    const p = page(), [phone, laptop] = two()
    expect(p.invite('writer').accept(phone, 'ann')).toBe('ok')
    expect(p.submit(laptop, [p.join(laptop, 'ann')])).toBe('ok')
    for (const device of [phone, laptop]) expect(p.submit(p.owner, [{ relation: 'admit', key: device.id, at: '/', as: { account: 'ann' } }])).toBe('ok')
    for (const [from, to] of [['writer', 'reader'], ['reader', 'admin'], ['admin', 'reader']] as const) {
      expect(p.submit(p.owner, [...ending(p.regs(), 'acct:ann', from), grant('acct:ann', to)])).toBe('ok')
      expect([p.caps(phone), p.caps(laptop)], `${from} to ${to}`).toEqual([wordsIn(to), wordsIn(to)])
    }
    const third = createLogIdentity()
    expect(p.submit(third, [p.join(third, 'ann')])).toBe('ok')
    expect(p.caps(third)).toEqual(wordsIn('reader'))
    p.agrees()
  })

  it('one device removed: the others and the next one keep the role', () => {
    const p = page(), [phone, laptop] = two(), next = createLogIdentity()
    expect(p.invite('reader').accept(phone, 'ann')).toBe('ok')
    expect(p.submit(laptop, [p.join(laptop, 'ann')])).toBe('ok')
    expect(p.submit(p.owner, [{ relation: 'revoke_device', principalHex: phone.id }])).toBe('ok')
    expect(p.submit(next, [p.join(next, 'ann')])).toBe('ok')
    expect([p.caps(phone), p.caps(laptop), p.caps(next)]).toEqual([[], wordsIn('reader'), wordsIn('reader')])
    expect(p.submit(phone, [p.join(phone, 'ann')])).toBe('AUTHORITY_SELF_ADMISSION_REJECTED')
  })

  it('a person removed does not come back with the same link, on no device; with a new one they have its role', () => {
    const p = page(), [phone, laptop] = two(), link = p.invite('writer', { maxUses: 5 })
    expect(link.accept(phone, 'ann')).toBe('ok')
    expect(p.submit(p.owner, [...ending(p.regs(), 'acct:ann', 'writer'), { relation: 'revoke_device', principalHex: phone.id }, { relation: 'ban', subject: 'acct:ann', banned: true }])).toBe('ok')
    expect([link.accept(phone, 'ann'), link.accept(laptop, 'ann'), p.submit(laptop, [p.join(laptop, 'ann')])]).toEqual(['AUTHORITY_BANNED', 'AUTHORITY_BANNED', 'AUTHORITY_BANNED'])
    // the ban lifted: the link has given what it had to give
    expect(p.submit(p.owner, [{ relation: 'ban', subject: 'acct:ann', banned: false }])).toBe('ok')
    expect(link.accept(laptop, 'ann')).toBe('AUTHORITY_INVITE_EXHAUSTED')
    // and it is still good for others
    const other = createLogIdentity()
    expect(link.accept(other, 'ben')).toBe('ok')
    expect(p.invite('reader').accept(laptop, 'ann')).toBe('ok')
    expect([p.caps(phone), p.caps(laptop), p.caps(other)]).toEqual([[], wordsIn('reader'), wordsIn('writer')])
    expect(link.uses()).toBe(2)
    p.agrees()
  })

  it('the same link on every device of a person is one use', () => {
    const p = page(), [phone, laptop] = two(), link = p.invite('reader')
    expect([link.accept(phone, 'ann'), link.accept(phone, 'ann'), link.accept(laptop, 'ann')]).toEqual(['ok', 'ok', 'ok'])
    expect([p.caps(phone), p.caps(laptop), link.uses()]).toEqual([wordsIn('reader'), wordsIn('reader'), 1])
    expect(link.accept(createLogIdentity(), 'ben')).toBe('AUTHORITY_INVITE_EXHAUSTED')
  })

  it('it takes nothing away from who is in already', () => {
    const p = page(), [laptop, visitor] = two(), link = p.invite('reader')
    expect(p.submit(laptop, [p.join(laptop, 'owner')])).toBe('ok')
    expect(p.submit(p.owner, [{ relation: 'admit', key: laptop.id, at: '/', as: { account: 'owner' } }])).toBe('ok')
    expect(p.submit(visitor, [p.join(visitor, 'vic')])).toBe('ok')
    expect([link.accept(laptop, 'owner'), link.accept(visitor, 'vic')]).toEqual(['ok', 'ok'])
    expect([p.caps(laptop), p.caps(visitor), link.uses()]).toEqual([ALL, wordsIn('writer'), 0])
    // but it gives more
    expect(p.invite('admin').accept(visitor, 'vic')).toBe('ok')
    expect(p.caps(visitor)).toEqual(wordsIn('admin'))
  })

  it('for one account: nobody else redeems it', () => {
    const p = page(), [phone, stranger] = two(), link = p.invite('reader', { accountId: 'ann' })
    expect([link.accept(stranger, 'eve'), p.submit(stranger, [link.redeem(stranger)])]).toEqual(['AUTHORITY_INVITE_ACCOUNT', 'AUTHORITY_INVITE_ACCOUNT'])
    expect(link.accept(phone, 'ann')).toBe('ok')
    expect(p.caps(phone)).toEqual(wordsIn('reader'))
  })
})

describe('a sign-in attested for an invitation', () => {
  it('is good only together with that invitation', () => {
    const p = page(), [phone] = two(), link = p.invite('reader', { maxUses: 2 }), other = p.invite('writer')
    const attested = p.join(phone, 'ann', link.inviteId) as Extract<AuthorityAssertion, { relation: 'join' }>, { inviteId: _, ...without } = attested.attestation!
    for (const [why, parts, code] of [
      ['alone', [attested], 'AUTHORITY_INVITE_INVALID'],
      ['with another invitation', [attested, other.redeem(phone)], 'AUTHORITY_INVITE_INVALID'],
      ['the invitation left out of it', [{ relation: 'join', attestation: without }], 'AUTHORITY_ATTESTATION_INVALID'],
      ['the other one put in', [{ relation: 'join', attestation: { ...without, inviteId: other.inviteId } }, other.redeem(phone)], 'AUTHORITY_ATTESTATION_INVALID'],
    ] as const) expect(p.submit(phone, [...parts]), why).toBe(code)
    expect(p.submit(phone, [attested, link.redeem(phone)])).toBe('ok')
  })

  it('is no credential for a guest, and opens the page to nobody', () => {
    const p = page(), [phone, visitor] = two(), link = p.invite('reader')
    const writes = (device: LogPrincipalIdentity, accountId: string, inviteId?: string) => {
      const fact = written(device, { logId: LOG, domain: 'app', at: p.now(), notes: [credentialNote(accountId, p.attest(device, accountId, inviteId))] }).said
      return guestStanding(p.genesis, p.regs(), fact, 'app', p.now())
    }
    expect(writes(visitor, 'vic')).toMatchObject({ account: 'vic' })
    expect(writes(phone, 'ann', link.inviteId)).toBeUndefined()
    // once ann is a reader, no further device of theirs writes as a mere visitor either
    expect(pageOpensTo(p.genesis, p.regs(), visitor.id, 'ann')).toBe(true)
    expect(link.accept(phone, 'ann')).toBe('ok')
    expect(pageOpensTo(p.genesis, p.regs(), visitor.id, 'ann')).toBe(false)
    expect(writes(visitor, 'ann')).toBeUndefined()
  })
})

describe('somebody without an account', () => {
  it('has the role as a key; once they sign in it is the account\'s, and not what everybody has beside it', () => {
    const p = page(), [phone, laptop] = two(), link = p.invite('reader')
    expect(p.submit(phone, [link.redeem(phone)])).toBe('ok')
    expect(p.caps(phone)).toEqual(wordsIn('reader'))
    expect(p.submit(phone, [p.join(phone, 'ann', link.inviteId), link.redeem(phone)])).toBe('ok')
    expect(p.submit(laptop, [p.join(laptop, 'ann')])).toBe('ok')
    expect([p.caps(phone), p.caps(laptop), link.uses()]).toEqual([wordsIn('reader'), wordsIn('reader'), 1])
    expect(given(p.regs(), deviceSubjectOf(phone.id))).toEqual([])
    p.agrees()
  })

  it('waits as a key and signs in: the account waits, and is let in once', () => {
    const p = page(), [phone] = two(), link = p.invite('reader')
    expect(p.submit(p.owner, [ruleStatement(approvedFirst('unnamed'))])).toBe('ok')
    expect(p.submit(phone, [link.redeem(phone)])).toBe('ok')
    expect(link.accept(phone, 'ann')).toBe('ok')
    expect(p.regs().invites.get(link.inviteId)).toMatchObject({ uses: 1, waiting: ['acct:ann'], redeemers: [] })
    expect(p.submit(p.owner, [{ relation: 'answer_join', key: phone.id, yes: true }])).toBe('ok')
    expect(p.regs().invites.get(link.inviteId)).toMatchObject({ uses: 1, waiting: [], redeemers: ['acct:ann'] })
    expect(p.caps(phone)).toEqual(wordsIn('reader'))
  })
})

describe('approval', () => {
  it('whoever answers for a device of somebody who has more than they have says only that it may come in', () => {
    const p = page(), [phone, tablet] = two(), admin = createLogIdentity()
    expect(p.submit(p.owner, admitAs(admin.publicKeyHex, 'admin', 'adam'))).toBe('ok')
    expect(p.submit(p.owner, [ruleStatement(approvedFirst('unnamed'))])).toBe('ok')
    for (const device of [phone, tablet]) expect(p.submit(device, [p.join(device, 'ann')])).toBe('ok')
    expect(p.submit(p.owner, [{ relation: 'answer_join', key: phone.id, yes: true }])).toBe('ok')
    expect(p.submit(p.owner, [{ relation: 'power', who: 'acct:ann', may: ['*'], at: '/' }])).toBe('ok')
    expect(p.submit(admin, [{ relation: 'answer_join', key: tablet.id, yes: true }])).toBe('ok')
    expect([phone, tablet].map(d => [p.regs().settledJoins.get(d.id), p.caps(d).includes('write'), p.caps(d).includes('govern')])).toEqual([[true, true, true], [false, true, false]])
    p.agrees()
  })
  it('another device of a reader does not become what newcomers are by default, and an earlier request does not undo a change', () => {
    const p = page(), [phone, laptop] = two(), newcomer = createLogIdentity(), link = p.invite('writer')
    expect(p.submit(p.owner, [ruleStatement(approvedFirst('every'))])).toBe('ok')
    expect(p.submit(p.owner, [{ relation: 'power', who: UNNAMED, may: ['role:writer'], at: '/' }])).toBe('ok')
    const letIn = (d: LogPrincipalIdentity) => p.submit(p.owner, [{ relation: 'answer_join', key: d.id, yes: true }])
    expect([link.accept(phone, 'ann'), link.accept(laptop, 'ann'), letIn(phone)]).toEqual(['ok', 'ok', 'ok'])
    expect(p.submit(p.owner, [...ending(p.regs(), 'acct:ann', 'writer'), grant('acct:ann', 'reader')])).toBe('ok')
    expect(letIn(laptop)).toBe('ok')
    expect([p.caps(phone), p.caps(laptop)]).toEqual([wordsIn('reader'), wordsIn('reader')])
    expect([p.submit(newcomer, [p.join(newcomer, 'vic')]), letIn(newcomer)]).toEqual(['ok', 'ok'])
    expect(p.caps(newcomer)).toEqual(wordsIn('writer'))
    p.agrees()
  })
})

describe('an account the page names', () => {
  it('has what every account has on a topic, and keeps being named when its role runs out', () => {
    const p = page([...EVERYBODY_WRITES, openTo(SIGNED_IN, 'writer', 'topic:comments')]), [phone] = two()
    expect(p.submit(phone, [p.join(phone, 'ann')])).toBe('ok')
    expect(p.submit(p.owner, [grant('acct:ann', 'reader', PAGE, p.now() + 100)])).toBe('ok')
    expect([p.caps(phone), p.caps(phone, 'topic:app'), p.caps(phone, 'topic:comments')]).toEqual([wordsIn('reader'), wordsIn('reader'), wordsIn('writer')])
    expect([p.caps(phone, PAGE, p.now() + 200), p.caps(phone, 'topic:comments', p.now() + 200)]).toEqual([[], wordsIn('writer')])
    // a role on a topic alone does not name it on the page
    const [other] = two()
    expect(p.submit(other, [p.join(other, 'ben')])).toBe('ok')
    expect(p.submit(p.owner, [grant('acct:ben', 'reader', 'topic:app')])).toBe('ok')
    expect(p.caps(other)).toEqual(wordsIn('writer'))
  })

  it('is named only by who holds what it loses by that', () => {
    const p = page([openTo(UNNAMED, 'admin')]), [phone, helper] = two()
    expect(p.submit(p.owner, [{ relation: 'words', at: '/', name: 'doorkeeper', may: ['admit', 'read'] }])).toBe('ok')
    expect(p.submit(p.owner, admitAs(helper.id, 'doorkeeper'))).toBe('ok')
    expect(p.submit(phone, [p.join(phone, 'ann')])).toBe('ok')
    expect(p.submit(helper, [grant('acct:ann', 'reader')])).toBe('AUTHORITY_UNAUTHORIZED')
    expect(p.submit(p.owner, [grant('acct:ann', 'reader')])).toBe('ok')
    // a second role takes nothing away
    expect(p.submit(helper, [grant('acct:ann', 'doorkeeper')])).toBe('ok')
  })

  it('that reads no more because of it: the page\'s keys are renewed', () => {
    const G = 'a'.repeat(64), p = page(), [phone, laptop] = two()
    expect(p.submit(p.owner, [{ relation: 'words', at: '/', name: 'sender', may: ['write'] }, { relation: 'group_epoch', group: G, epoch: 'b'.repeat(64), pseudonyms: [] } as unknown as AuthorityAssertion])).toBe('ok')
    expect(p.submit(phone, [p.join(phone, 'ann')])).toBe('ok')
    expect(p.regs().staleGroups.has(G)).toBe(false)
    expect(p.submit(p.owner, [grant('acct:ann', 'sender')])).toBe('ok')
    expect(p.regs().staleGroups.has(G)).toBe(true)
    expect([p.caps(phone), p.member(laptop)]).toEqual([['write'], false])
  })
})
