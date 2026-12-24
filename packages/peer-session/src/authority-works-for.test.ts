import { describe, expect, it } from 'vitest'
import { can, PAGE, SIGNED_IN, type AuthorityState } from '@chronolog/authority'
import {
  admitAs, inviteIdOf, isMember, seatDevices, signInviteRedeem, type AuthorityAssertion, type AuthorityGenesis, type KeyLimit,
} from './datalog-authority.js'
import { HOUR, LOG, START, accept, expectReplay, grant, lend, member, only, page, pid, responsible, revoke, secretOf } from './authority-page.fixture.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'

const keys = (n: number): LogPrincipalIdentity[] => Array.from({ length: n }, createLogIdentity)
const TEAM = 'a'.repeat(64)
const SIGNED_IN_WRITES: Partial<AuthorityGenesis> = {
  grants: [{ subject: SIGNED_IN, role: 'writer', target: PAGE }],
  domains: [
    { domain: 'open', lane: 'authored-order', privacy: { content: 'public' }, topics: ['notes'], isDefaultDomain: true },
    { domain: 'team', lane: 'authored-order', privacy: { content: { group: TEAM } }, topics: ['plans'] },
    { domain: 'talk', lane: 'authored-order', privacy: { content: { group: TEAM } }, topics: ['talk'] },
  ].map(d => ({ finality: { verifier: 'none', policy: 'none' }, uses: [], ...d })) as unknown as NonNullable<AuthorityGenesis['domains']>,
}
const caps = (state: AuthorityState, who: string, target: string, at: number): string => ['read', 'write', 'moderate', 'admit', 'govern', 'bind'].filter(cap => can(state, who, cap, target, at)).join()

describe('a key that works for a person', () => {
  it('has what it was given, and never more than they have', () => {
    const p = page(SIGNED_IN_WRITES), [phone, boss, key, other] = keys(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(phone, 'ann')
    p.ok(p.owner, admitAs(boss.publicKeyHex, 'admin', 'boss'))
    const has = (target: string) => caps(p.state(), pid(key), target, p.now())
    // Ann lets it in by herself, though she may let nobody in
    p.ok(phone, lend(key, 'ann', ['reader'], ['writer', 'topic:notes', START + 9 * HOUR]))
    expect([has(PAGE), has('topic:notes'), has('topic:plans')]).toEqual(['read', 'read,write', 'read'])
    expect(p.regs().worksFor.get(pid(key))).toEqual({ person: 'ann', by: phone.id, page: 'choir.example' })
    // It has no seat of its own and is none of her devices
    expect([p.seat(pid(key)), seatDevices(p.regs(), 'acct:ann'), p.state().accountOf(pid(key))]).toEqual([undefined, [pid(phone)], undefined])
    // Not more than she has, and not for somebody else
    expect(p.submit(phone, lend(other, 'ann', ['admin']))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(p.submit(phone, lend(other, 'boss', ['reader']))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect(p.submit(boss, lend(other, 'owner', ['reader']))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // What is given for longer than they have it ends with them
    p.ok(p.owner, [grant('acct:ann', 'writer', PAGE, START + 3 * HOUR)])
    expect([can(p.state(), pid(key), 'write', 'topic:notes', START + 3 * HOUR), can(p.state(), pid(key), 'write', 'topic:notes', START + 3 * HOUR + 1)]).toEqual([true, false])
    // Ann may only read from here on, then nothing
    p.ok(p.owner, [grant('acct:ann', 'reader'), revoke('acct:ann', 'writer')])
    expect([has('topic:notes'), caps(p.state(), pid(phone), 'topic:notes', p.now())]).toEqual(['read', 'read'])
    p.ok(p.owner, only({ relation: 'ban', subject: 'acct:ann', banned: true }))
    expect(has('topic:notes')).toBe('')
    p.ok(p.owner, only({ relation: 'ban', subject: 'acct:ann', banned: false }))
    expect(has('topic:notes')).toBe('read')
    p.ok(boss, only({ relation: 'remove_person', accountId: 'ann' }))
    expect([p.regs().revoked.has(key.id), has(PAGE)]).toEqual([true, ''])
    // Ann comes back, the key does not
    p.ok(boss, [grant('acct:ann', 'writer')])
    p.join(other, 'ann')
    expect([caps(p.state(), pid(other), PAGE, p.now()), has(PAGE)]).toEqual(['read,write', ''])
    expectReplay(p)
  })

  it('has no say over who is in and over the rules, for whomever it works', () => {
    const p = page(SIGNED_IN_WRITES), [key] = keys(1) as [LogPrincipalIdentity]
    p.ok(p.owner, lend(key, 'owner', ['owner']))
    expect(caps(p.state(), pid(key), PAGE, p.now())).toBe('read,write,moderate')
    const [next] = keys(1) as [LogPrincipalIdentity]
    for (const say of [admitAs(next.publicKeyHex, 'reader'), only(grant('acct:ben', 'reader')), lend(next, 'owner', ['reader']), only({ relation: 'admission_mode', mode: 'approval' })]) {
      expect(p.submit(key, say)).toMatchObject({ ok: false })
    }
  })

  it('opens a private domain where it reads all that the same key opens', () => {
    const p = page(SIGNED_IN_WRITES), [phone, one, all] = keys(3) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(phone, 'ann')
    // `talk` is encrypted to the same group: with its key it would read that too
    expect(p.submit(phone, lend(one, 'ann', ['reader', 'domain:team']))).toMatchObject({ ok: false, code: 'AUTHORITY_WORKS_FOR' })
    p.ok(phone, lend(all, 'ann', ['reader', 'domain:team'], ['reader', 'domain:talk']))
    expect([can(p.state(), pid(all), 'read', `keys:${TEAM}`, p.now()), can(p.state(), pid(all), 'read', 'domain:open', p.now())]).toEqual([true, false])
  })

  it('goes when its person says so, or whoever may remove people', () => {
    const p = page(SIGNED_IN_WRITES), [phone, eve, boss, a, b, c] = keys(6) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(phone, 'ann')
    p.join(eve, 'eve')
    p.ok(p.owner, admitAs(boss.publicKeyHex, 'admin', 'boss'))
    for (const key of [a, b, c]) p.ok(phone, lend(key, 'ann', ['writer']))
    const take = (key: LogPrincipalIdentity) => only({ relation: 'revoke_device', principalHex: key.id })
    expect(p.submit(eve, take(a))).toMatchObject({ ok: false })
    expect(p.submit(b, take(a))).toMatchObject({ ok: false })
    p.ok(phone, take(a))
    p.ok(boss, take(b))
    // Less is possible, more is not
    p.ok(phone, only(revoke(pid(c), 'writer')))
    expect(p.submit(phone, only(grant(pid(c), 'writer')))).toMatchObject({ ok: false, code: 'AUTHORITY_WORKS_FOR' })
    expect([a, b, c].map(key => caps(p.state(), pid(key), PAGE, p.now()))).toEqual(['', '', ''])
    expectReplay(p)
  })

  it('has a limit in number for each person', () => {
    const p = page(SIGNED_IN_WRITES), [phone, one] = keys(2) as [LogPrincipalIdentity, LogPrincipalIdentity], many = keys(64)
    p.join(phone, 'ann')
    p.ok(phone, many.flatMap(key => lend(key, 'ann', ['reader'])))
    expect(p.submit(phone, lend(one, 'ann', ['reader']))).toMatchObject({ ok: false, code: 'AUTHORITY_WORKS_FOR' })
    p.ok(phone, only({ relation: 'revoke_device', principalHex: many[0]!.id }))
    p.ok(phone, lend(one, 'ann', ['reader']))
  })

  it('never becomes a device of theirs or anybody else here, by any way in', () => {
    for (const removed of [false, true]) {
      const [phone, key, invited, old] = keys(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
      const start = () => {
        const p = page(SIGNED_IN_WRITES)
        p.join(phone, 'ann')
        p.ok(p.owner, [grant('acct:ann', 'admin'), { relation: 'invite', publicKeyHex: invited.publicKeyHex, role: 'writer', maxUses: 9, expiresAtMs: START + 900 * HOUR }])
        p.ok(phone, lend(key, 'ann', ['reader']))
        if (removed) p.ok(phone, only({ relation: 'revoke_device', principalHex: key.id }))
        return p
      }
      const inviteId = inviteIdOf(invited.publicKeyHex)
      const redeem: AuthorityAssertion = { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(invited.signingSeed, { logId: LOG, inviteId, deviceHex: key.publicKeyHex }) }
      const limit: KeyLimit = { grants: [{ role: 'writer', target: PAGE }] }
      type P = ReturnType<typeof page>
      const ways: Record<string, (p: P) => unknown> = {
        'signs in': p => p.join(key, 'ann'),
        'signs in as somebody else': p => p.join(key, 'ben', [secretOf(1)]),
        'signs in with a wider limit': p => p.join(key, 'ann', [], undefined, limit),
        'comes in without an account': p => p.submit(key, only({ relation: 'open_join' })),
        'takes an invitation': p => p.submit(key, only(redeem)),
        'signs in and takes an invitation': p => p.join(key, 'ann', [redeem]),
        'asks, and is let in': p => {
          p.ok(p.owner, only({ relation: 'admission_mode', mode: 'approval' }))
          p.join(key, 'ann')
          return p.submit(p.owner, only({ relation: 'approve_join', principalHex: key.id, role: 'writer' }))
        },
        'the owner admits it': p => p.submit(p.owner, admitAs(key.publicKeyHex, 'writer', 'ann')),
        'its person admits it': p => p.submit(phone, only({ relation: 'admit', principalHex: key.id, accountId: 'ann' })),
        'the owner admits it without an account': p => p.submit(p.owner, admitAs(key.publicKeyHex, 'writer')),
        'the owner makes it a keyring': p => p.submit(p.owner, only({ relation: 'admit', principalHex: key.id, keyringScope: 'recovery', hostHeld: false })),
        'its person lets it in again': p => p.submit(phone, lend(key, 'ann', ['writer'])),
        'somebody else lets it in': p => p.submit(p.owner, lend(key, 'owner', ['writer'])),
        'the owner grants it more': p => p.submit(p.owner, only(grant(pid(key), 'writer'))),
        'the owner puts it into a group': p => p.submit(p.owner, only(member('grp:a', pid(key)))),
        'it becomes a job\'s key': p => { p.ok(p.owner, only(responsible('job-1', 'ann'))); return p.submit(phone, only(accept(key, 'job-1', 'ann'))) },
        'it answers for a job': p => { p.ok(p.owner, only(responsible('job-1', 'ann'))); return p.submit(key, only(accept(old, 'job-1', 'ann'))) },
        'it proposes itself for the lists of signers': p => p.submit(key, only({ relation: 'signers_ask', changes: [{ admit: key.id, lists: { roots: 1 } }], step: p.regs().signers.step })),
        'the owner proposes it for the lists of signers': p => p.submit(p.owner, only({ relation: 'signers_ask', changes: [{ admit: key.id, lists: { roots: 1 } }], step: p.regs().signers.step })),
        'it gives the person a new secret': p => p.submit(key, only(secretOf(4))),
      }
      for (const [way, go] of Object.entries(ways)) {
        const p = start(), had = caps(p.state(), pid(key), PAGE, p.now())
        go(p)
        const regs = p.regs()
        expect([way, regs.worksFor.get(pid(key))?.person, regs.accounts.has(key.id), regs.keyringScopes.has(key.id), p.seat(pid(key)), seatDevices(regs, 'acct:ann').includes(pid(key)), key.id in regs.signers.devices, [...regs.joinRequests.keys()]])
          .toEqual([way, 'ann', false, false, undefined, false, false, []])
        expect([way, caps(p.state(), pid(key), PAGE, p.now())]).toEqual([way, had])
        expect([way, regs.revoked.has(key.id)]).toEqual([way, removed])
      }
    }
  })

  it('is refused where the log has met the key before', () => {
    const p = page(SIGNED_IN_WRITES), [phone, eve, gone, orders] = keys(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(phone, 'ann')
    p.join(eve, 'eve')
    p.join(gone, 'gone')
    p.ok(p.owner, only({ relation: 'revoke_device', principalHex: gone.id }))
    p.ok(p.owner, admitAs(orders.publicKeyHex, 'writer'))
    for (const [name, key] of Object.entries({ phone, eve, gone, orders })) expect({ name, ...p.submit(phone, lend(key, 'ann', ['reader'])) }).toMatchObject({ ok: false, code: 'AUTHORITY_WORKS_FOR' })
    expect(p.submit(phone, lend(p.owner, 'ann', ['reader']))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
  })
})

describe('a key that its person\'s sign-in limits', () => {
  const limit: KeyLimit = { grants: [{ role: 'reader', target: PAGE }, { role: 'writer', target: 'topic:notes', untilMs: START + 5 * HOUR }], page: 'choir.example' }

  it('comes in with every other device off, with that and nothing more', () => {
    const p = page(SIGNED_IN_WRITES), [phone, key, more, again] = keys(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(phone, 'ann')
    expect(p.join(key, 'ann', [], undefined, limit)).toMatchObject({ ok: true })
    expect([caps(p.state(), pid(key), PAGE, p.now()), caps(p.state(), pid(key), 'topic:notes', p.now()), can(p.state(), pid(key), 'write', 'topic:notes', START + 5 * HOUR + 1)]).toEqual(['read', 'read,write', false])
    expect([p.regs().worksFor.get(pid(key)), p.seat(pid(key)), p.state().accountOf(pid(key))]).toEqual([{ person: 'ann', by: key.id, page: 'choir.example' }, undefined, undefined])
    expect(p.join(more, 'ann', [], undefined, { grants: [{ role: 'admin', target: PAGE }] })).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // The limit is part of what was signed
    const at = p.now(), said = { relation: 'join', accountId: 'ann', issuerHex: p.issuer.publicKeyHex, issuedAtMs: at, expiresAtMs: at + HOUR, signatureHex: '00' } as const
    expect(p.submit(again, [{ ...said, limit }])).toMatchObject({ ok: false, code: 'AUTHORITY_ATTESTATION_INVALID' })
    expectReplay(p)
  })

  it('waits where a device is approved, and stays limited then', () => {
    for (const scope of ['every', 'known'] as const) {
      const p = page(SIGNED_IN_WRITES), [phone, key, own] = keys(3) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
      p.ok(p.owner, [...admitAs(phone.publicKeyHex, 'writer', 'ann'), { relation: 'admission_mode', mode: 'approval' }, ...(scope === 'every' ? only({ relation: 'approval_scope', scope }) : [])])
      expect(p.join(key, 'ann', [], undefined, limit)).toMatchObject({ ok: true })
      if (scope === 'every') {
        expect([caps(p.state(), pid(key), PAGE, p.now()), p.regs().joinRequests.get(key.id)?.limit]).toEqual(['', limit])
        // Her other device may not let it in either, here she only asks
        expect(p.submit(phone, lend(own, 'ann', ['reader']))).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
        expect(p.submit(p.owner, only({ relation: 'approve_join', principalHex: key.id, role: 'admin' }))).toMatchObject({ ok: false, code: 'AUTHORITY_MALFORMED' })
        p.ok(p.owner, only({ relation: 'approve_join', principalHex: key.id }))
      }
      expect([scope, caps(p.state(), pid(key), PAGE, p.now()), p.regs().worksFor.get(pid(key))?.person, p.regs().joinRequests.size]).toEqual([scope, 'read', 'ann', 0])
      expectReplay(p)
    }
  })
})

describe('a job', () => {
  it('has a seat of its own, one key, and never more than the person who answers for it', () => {
    const p = page(SIGNED_IN_WRITES), [ann, ben, one, two, three] = keys(5) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(ann, 'ann')
    p.join(ben, 'ben')
    const job = 'acct:job-1', has = (key: LogPrincipalIdentity) => caps(p.state(), pid(key), PAGE, p.now())
    const audience = () => { const row = p.regs().audiences.get('writer')!, own = p.seat(job)?.cohorts[0]?.[0]; return { until: row.cohorts.find(([n]) => n === own)?.[1], lost: row.lost } }
    p.ok(p.owner, [responsible('job-1', 'ann'), grant(job, 'writer')])
    // Nobody works yet
    expect([seatDevices(p.regs(), job), p.regs().worksFor.get(job)]).toEqual([[], { person: 'ann' }])
    p.ok(ann, only(accept(one, 'job-1', 'ann')))
    const seat = p.seat(job)!
    expect([has(one), seat.cohorts.length, audience().until! > 0, p.state().accountKind!('job-1')]).toEqual(['read,write', 1, true, 'agent'])
    // Another key for it: the one before is out, and it is the same job
    p.ok(ann, only(accept(two, 'job-1', 'ann')))
    expect([has(one), has(two), p.regs().revoked.has(one.id), p.seat(job)!.seat]).toEqual(['', 'read,write', true, seat.seat])
    // Ann may only read: so may the job, and whoever holds a pass for it is asked again
    const at = p.ok(p.owner, only(grant('acct:ann', 'reader')))
    expect([has(two), audience()]).toEqual(['read', { until: undefined, lost: at }])
    // It changes hands and rests until ben says yes
    p.ok(p.owner, only(responsible('job-1', 'ben')))
    expect([has(two), p.regs().revoked.has(two.id), p.seat(job)!.since]).toEqual(['', true, 0])
    expect(p.submit(ann, only(accept(three, 'job-1', 'ben')))).toMatchObject({ ok: false, code: 'AUTHORITY_ATTESTATION_INVALID' })
    p.ok(ben, only(accept(three, 'job-1', 'ben')))
    expect([has(three), p.seat(job)!.seat]).toEqual(['read,write', seat.seat])
    // Nobody answers for it
    p.ok(p.owner, only(responsible('job-1')))
    expect([has(three), p.regs().worksFor.get(job)]).toEqual(['', {}])
    expectReplay(p)
  })

  it('may be accepted first, and then changes hands without a rest', () => {
    const p = page(SIGNED_IN_WRITES), [ann, ben, one, two] = keys(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(ann, 'ann')
    p.join(ben, 'ben')
    p.ok(p.owner, [responsible('job-1', 'ann'), grant('acct:job-1', 'writer')])
    p.ok(ann, only(accept(one, 'job-1', 'ann')))
    p.ok(ben, only(accept(two, 'job-1', 'ben')))
    const writes = () => [one, two].map(key => can(p.state(), pid(key), 'write', PAGE, p.now()))
    expect(writes()).toEqual([true, false])
    p.ok(p.owner, only(responsible('job-1', 'ben')))
    expect([writes(), p.regs().acceptedKeys.size]).toEqual([[false, true], 0])
    expectReplay(p)
  })

  it('takes the word of a device where the page does, and of whoever approves devices otherwise', () => {
    const p = page(SIGNED_IN_WRITES), [ann, one, two] = keys(3) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.ok(p.owner, [...admitAs(ann.publicKeyHex, 'writer', 'ann'), { relation: 'admission_mode', mode: 'approval' }, { relation: 'approval_scope', scope: 'every' }, responsible('job-1', 'ann'), grant('acct:job-1', 'writer')])
    p.ok(ann, only(accept(one, 'job-1', 'ann')))
    expect([can(p.state(), pid(one), 'write', PAGE, p.now()), p.regs().acceptedKeys.size]).toEqual([false, 1])
    p.ok(p.owner, only(responsible('job-1', 'ann')))
    expect(can(p.state(), pid(one), 'write', PAGE, p.now())).toBe(true)
    // The same person, a new key: the one before works on until that is approved
    p.ok(ann, only(accept(two, 'job-1', 'ann')))
    expect([one, two].map(key => can(p.state(), pid(key), 'write', PAGE, p.now()))).toEqual([true, false])
    p.ok(p.owner, only(responsible('job-1', 'ann')))
    expect([one, two].map(key => can(p.state(), pid(key), 'write', PAGE, p.now()))).toEqual([false, true])
    expectReplay(p)
  })

  it('is nobody who was here, answers for no other, and ends for good', () => {
    const p = page(SIGNED_IN_WRITES), [ann, key, more, thief] = keys(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(ann, 'ann')
    p.ok(p.owner, [responsible('job-1', 'ann'), grant('acct:job-1', 'admin')])
    p.ok(p.owner, only(grant('acct:ann', 'admin')))
    p.ok(ann, only(accept(key, 'job-1', 'ann')))
    const refused = { ok: false, code: 'AUTHORITY_WORKS_FOR' }
    expect(p.submit(p.owner, only(responsible('ann', 'owner')))).toMatchObject(refused)
    expect(p.submit(p.owner, only(responsible('job-2', 'job-1')))).toMatchObject(refused)
    expect(p.submit(key, only(accept(more, 'job-1', 'job-1')))).toMatchObject({ ok: false })
    expect(p.submit(key, lend(more, 'job-1', ['reader']))).toMatchObject({ ok: false })
    // No second key by another way: not by a sign-in, not by the owner
    expect(p.join(thief, 'job-1')).toMatchObject(refused)
    expect(p.submit(p.owner, admitAs(thief.publicKeyHex, null, 'job-1'))).toMatchObject(refused)
    // Its key goes to nobody else
    expect(p.submit(p.owner, only({ relation: 'admit', principalHex: key.id, accountId: 'ann' }))).toMatchObject(refused)
    // With its key alone nobody ends it; the person who answers for it does
    expect(p.submit(key, only({ relation: 'remove_person', accountId: 'job-1' }))).toMatchObject({ ok: false })
    p.ok(ann, only({ relation: 'remove_person', accountId: 'job-1' }))
    expect(isMember(p.genesis, p.regs(), key.id)).toBe(false)
    expect(p.submit(p.owner, only(responsible('job-1', 'ann')))).toMatchObject(refused)
    expect(p.submit(ann, only(accept(more, 'job-1', 'ann')))).toMatchObject(refused)
    expectReplay(p)
  })

  it('rests when the person who answers for it is removed, and goes on with the next one', () => {
    const p = page(SIGNED_IN_WRITES), [ann, ben, one, two] = keys(4) as [LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity, LogPrincipalIdentity]
    p.join(ann, 'ann')
    p.join(ben, 'ben')
    p.ok(p.owner, [responsible('job-1', 'ann'), grant('acct:job-1', 'writer')])
    p.ok(ann, only(accept(one, 'job-1', 'ann')))
    const seat = p.seat('acct:job-1')!.seat
    p.ok(p.owner, only({ relation: 'remove_person', accountId: 'ann' }))
    expect([p.regs().revoked.has(one.id), p.seat('acct:job-1')!.since, [...p.regs().grants.values()].some(g => g.subject === 'acct:job-1')]).toEqual([true, 0, true])
    expect(p.submit(p.owner, only(responsible('job-1', 'ann')))).toMatchObject({ ok: false })
    p.ok(p.owner, only(responsible('job-1', 'ben')))
    p.ok(ben, only(accept(two, 'job-1', 'ben')))
    expect([can(p.state(), pid(two), 'write', PAGE, p.now()), p.seat('acct:job-1')!.seat]).toEqual([true, seat])
    expectReplay(p)
  })
})
