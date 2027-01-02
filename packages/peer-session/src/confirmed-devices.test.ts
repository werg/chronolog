/**
 * What a device may do while only a sign-in says whose it is (docs/AUTHORITY_MODEL.md §2.15): it reads and writes as its person,
 * and the rest waits until a key of that person, or somebody who may let people in, has said yes to it.
 */
import { CONFIRMED_CAPABILITIES, PAGE, GUEST } from '@chronolog/authority'
import { describe, expect, it } from 'vitest'
import { admitKeyringAs, agent, agentOf, expectReplay, given, grant, HOUR, inviteOf, loan, member, MIN, page, pid, rekey, revoke, type Page, type Told, powerWords } from './authority-page.fixture.js'
import { genesisSigners } from './authority-signers.js'
import { letIn } from './signer-steps.js'
import { approvedFirst, ruleStatement } from './log-session-rules.js'
import { capable, signsAs } from './authority-asked.js'
import { signInviteRedeem } from './authority-credentials.js'
import type { AuthorityAssertion } from './authority-statements.js'
import { AuthorityRegisters } from './authority-registers.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
const key = createLogIdentity
const caps = (p: Page, who: LogPrincipalIdentity, target = PAGE): readonly string[] => powerWords(p.state(), pid(who), target, p.now())
const admit = (who: LogPrincipalIdentity, accountId?: string): AuthorityAssertion => ({ relation: 'admit', key: who.id, at: '/', ...(accountId === undefined ? {} : { as: { account: accountId } }) })
const code = (res: ReturnType<Page['submit']>): string => (res.ok ? 'ok' : res.code)
const link = (p: Page, by: LogPrincipalIdentity, role: string) => {
  const secret = key()
  p.ok(by, [{ relation: 'invite', publicKeyHex: secret.publicKeyHex, people: 5, until: 1e15, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }] }])
  const inviteId = inviteOf(p.regs(), secret.publicKeyHex)
  return { inviteId, redeem: (who: LogPrincipalIdentity): AuthorityAssertion => ({ relation: 'redeem', inviteId, signatureHex: signInviteRedeem(secret.signingSeed, { logId: p.genesis.logId, inviteId, deviceHex: who.publicKeyHex }) }) }
}

describe('a device that only signed in', () => {
  it("reads and writes as its owner, and does nothing else of theirs until their other device says yes", () => {
    const p = page(), phone = key(), guest = key()
    expect(code(p.join(phone, 'owner'))).toBe('ok')
    expect(caps(p, phone)).toEqual(['decide', 'introduce', 'read', 'write'])
    for (const what of [admit(guest), grant(pid(guest), 'reader'), { relation: 'revoke_device', principalHex: p.owner.id }, ruleStatement(approvedFirst('every')), ruleStatement({ at: '/', may: ['govern'], ways: [] }), grant('acct:owner', 'reader')] as AuthorityAssertion[]) {
      expect([what.relation, code(p.submit(phone, [what]))]).toEqual([what.relation, 'AUTHORITY_UNCONFIRMED'])
    }
    expect(signsAs(p.genesis, p.regs(), phone.id, [], PAGE)).toBe(false)
    // Its word on itself is nobody's
    expect(code(p.submit(phone, [admit(phone, 'owner')]))).toBe('AUTHORITY_UNCONFIRMED')
    p.ok(p.owner, [admit(phone, 'owner')])
    expect(caps(p, phone)).toEqual(caps(p, p.owner))
    p.ok(phone, [admit(guest)])
    expectReplay(p)
  })

  it('makes no device of its person before that either, which each confirmed key of theirs does by nobody\'s leave', () => {
    const p = page(), [laptop, phone, tablet] = [key(), key(), key()], makes = (who: LogPrincipalIdentity) => capable(p.genesis, p.regs(), who.id, 'device')
    p.ok(p.owner, [grant('acct:ann', 'reader')])
    p.join(laptop, 'ann')
    p.ok(p.owner, [admit(laptop, 'ann')])
    p.join(phone, 'ann')
    expect([makes(laptop), makes(phone), makes(p.owner)]).toEqual([true, false, true])
    expect(code(p.submit(phone, [admit(tablet, 'ann')]))).toBe('AUTHORITY_UNCONFIRMED')
    p.ok(laptop, [admit(tablet, 'ann')])
    expect(makes(tablet)).toBe(true)
  })

  it('has the rights that the page itself defines', () => {
    const p = page(), phone = key()
    p.ok(p.owner, [{ relation: 'words', at: '/', name: 'billing', may: ['moderate', 'read', 'shop.pay'] }])
    p.ok(p.owner, [grant('acct:ann', 'billing')])
    p.join(phone, 'ann')
    expect(caps(p, phone)).toEqual(['read', 'shop.pay'])
  })

  it('is confirmed by a key of its person, whatever their role, and by nobody else of that role', () => {
    const p = page(), [laptop, phone, tablet, bens, passkey, central] = [key(), key(), key(), key(), key(), key()]
    p.ok(p.owner, [{ relation: 'words', at: '/', name: 'librarian', may: ['bind', 'read', 'write'] }]); p.ok(p.owner, [grant('acct:ann', 'librarian'), grant('acct:ben', 'librarian')])
    for (const [who, account] of [[laptop, 'ann'], [phone, 'ann'], [tablet, 'ann'], [bens, 'ben']] as const) p.join(who, account)
    p.ok(p.owner, [admit(laptop, 'ann')])
    p.ok(p.owner, [admit(bens, 'ben')])
    expect(code(p.submit(bens, [admit(phone, 'ann')]))).toBe('AUTHORITY_UNAUTHORIZED')
    p.ok(laptop, [admit(phone, 'ann')])
    expect(caps(p, phone)).toContain('bind')
    // Ann's passkey, which no host ever had: her administrator put it on the page beside her
    p.ok(p.owner, [grant('acct:ann', 'admin')])
    p.ok(laptop, admitKeyringAs(passkey.publicKeyHex, 'reader', 'passkey', false))
    p.ok(laptop, admitKeyringAs(central.publicKeyHex, 'reader', 'central'))
    expect(code(p.submit(central, [admit(tablet, 'ann')]))).not.toBe('ok')
    p.ok(passkey, [admit(tablet, 'ann')])
    expect(caps(p, tablet)).toContain('admit')
    expectReplay(p)
  })

  it("stays unconfirmed where a keyring lets it in whose secret a host has, and that keyring doesn't govern either", () => {
    const p = page(), [home, phone, other] = [key(), key(), key()]
    p.ok(p.owner, admitKeyringAs(home.publicKeyHex, 'owner', 'home'))
    expect(caps(p, home)).toEqual(['admit', 'courier', 'decide', 'introduce', 'read', 'write'])
    p.ok(home, [admit(phone, 'owner')])
    expect(caps(p, phone)).toEqual(['decide', 'introduce', 'read', 'write'])
    for (const what of [{ relation: 'revoke_device', principalHex: p.owner.id }, grant(pid(other), 'owner'), grant(pid(other), 'admin'), loan('grp:team', ['govern'])] as AuthorityAssertion[]) expect(code(p.submit(home, [what]))).not.toBe('ok')
    // Another keyring of which it says that no host has it: that is its word, too
    p.ok(home, admitKeyringAs(other.publicKeyHex, 'reader', 'recovery', false))
    expect(p.regs().keyringOwners.get(other.id)?.hostHeld).toBeUndefined()
    expect(code(p.submit(other, [admit(phone, 'owner')]))).not.toBe('ok')
    expect(caps(p, phone)).toEqual(['decide', 'introduce', 'read', 'write'])
    expectReplay(p)
  })
})

describe('nobody has to confirm', () => {
  it("whoever came by an administrator's link; a reader's link says nothing of whose account it is", () => {
    const p = page(), [ann, second, false1] = [key(), key(), key()], admins = link(p, p.owner, 'admin'), readers = link(p, p.owner, 'reader')
    const by = (who: LogPrincipalIdentity, account: string, { inviteId, redeem }: typeof admins) => p.join(who, account, [redeem(who)], undefined, undefined, inviteId)
    expect(code(by(ann, 'ann', admins))).toBe('ok')
    expect(caps(p, ann)).toContain('admit')
    // Their next device came with a sign-in, whichever link it holds
    expect(code(by(second, 'ann', admins))).toBe('ok')
    expect(caps(p, second)).toEqual(['decide', 'introduce', 'read', 'write'])
    // Somebody who wrote here already is made an administrator by a link
    const vic = key()
    p.join(vic, 'vic')
    expect(code(by(vic, 'vic', admins))).toBe('ok')
    expect(caps(p, vic)).toContain('admit')
    // A service that says of whoever holds a reader's link, or an administrator's, that the owner does
    expect(code(by(false1, 'owner', readers))).toBe('ok')
    expect(caps(p, false1)).toEqual(['decide', 'introduce', 'read', 'write'])
    const false2 = key()
    by(false2, 'owner', admins)
    expect(caps(p, false2)).toEqual(['decide', 'introduce', 'read', 'write'])
  })

  it('the first device of whom a page was made for, and only while nobody ever governed it', () => {
    const p = page({ powers: [{ who: 'acct:ann', may: ['role:owner'], at: '/' }, { who: 'acct:ben', may: ['role:owner'], at: '/' }] })
    const governs = capable(p.genesis, p.regs(), p.owner.id, 'govern'), [first, next, bens] = [key(), key(), key()]
    p.join(first, 'ann')
    // Where whoever made it governs it, they confirm her
    expect(caps(p, first).includes('govern')).toBe(!governs)
    p.join(next, 'ann'); p.join(bens, 'ben')
    for (const who of [next, bens]) expect(caps(p, who)).toEqual(['decide', 'introduce', 'read', 'write'])
  })
})

describe('a service that lies', () => {
  /** What it can sign with: devices it says are anybody's, the keyrings it has, and a reader's link that it opened. */
  const attack = (seed: number) => {
    let n = seed * 2_654_435_761 >>> 0
    const next = (below: number): number => { n = Math.imul(n ^ n >>> 15, 2_246_822_519) + 0x9e3779b9 >>> 0; return (n >>> 7) % below }, pick = <T>(of: readonly T[]): T => of[next(of.length)]!
    const p = page(), [ann, ben, home, central] = [key(), key(), key(), key()], accounts = ['owner', 'ann', 'ben', 'nobody'], roles = ['owner', 'admin', 'courier', 'writer', 'reader', 'librarian']
    p.ok(p.owner, [{ relation: 'words', at: '/', name: 'librarian', may: ['bind', 'read', 'write'] }]); p.ok(p.owner, [grant('acct:ann', 'admin'), grant('acct:ben', 'librarian')])
    p.join(ann, 'ann'); p.join(ben, 'ben')
    p.ok(p.owner, [admit(ann, 'ann')]); p.ok(p.owner, [admit(ben, 'ben')])
    p.ok(p.owner, [...admitKeyringAs(home.publicKeyHex, 'owner', 'home')]); p.ok(p.owner, [...admitKeyringAs(central.publicKeyHex, 'courier', 'central')])
    const readers = link(p, p.owner, 'reader'), theirs = [key(), key(), key(), key()], own = [home, central, ...theirs], people = [p.owner, ann, ben]
    const said = (): Told => {
      const who = pick([...own, ...people]), subject = pick([pid(who), ...accounts.map(a => `acct:${a}`), 'grp:team', 'grp:members', 'grp:accounts'])
      return pick<() => Told>([
        () => admit(who, pick([undefined, ...accounts])), () => admitKeyringAs(who.publicKeyHex, null, pick(['home', 'recovery', 'passkey']), pick([false, undefined] as const))[0]!,
        () => grant(subject, pick(roles)), () => revoke(subject, pick(roles)), () => member('grp:team', pick([pid(who), 'acct:owner', 'acct:ann'])),
        () => ({ relation: 'answer_join', key: who.id, yes: true, ...(next(2) === 0 ? { gives: [{ who: GUEST, may: [`role:${pick(roles)}`], at: '/' }] } : {}) }), () => ({ relation: 'revoke_device', principalHex: who.id }),
        () => ruleStatement(approvedFirst(pick(['unnamed', 'every'] as const))), () => ({ relation: 'end', id: pick([...p.regs().rules.keys(), ...p.regs().powers.keys(), '0'.repeat(64)]) }), () => ({ relation: 'join' }),
        () => ({ relation: 'words', at: '/', name: pick(roles), may: ['admit', 'govern', 'read', 'write'] }), () => agent(agentOf(who), pick([null, ...accounts])), () => rekey(agentOf(pick(theirs)), pick(accounts), pick([null, ...theirs])),
        () => loan(subject, pick([['*'], ['admit', 'govern'], ['device'], ['read', 'write']])),
      ])()
    }
    let taken = 0
    for (let step = 0; step < 60; step++) {
      const by = pick(own)
      const res = next(4) === 0 ? (next(2) === 0 ? p.join(by, pick(accounts), [readers.redeem(by)], undefined, undefined, readers.inviteId) : p.join(by, pick(accounts))) : p.submit(by, Array.from({ length: 1 + next(2) }, said))
      if (res.ok) taken++
      for (const who of theirs) expect([seed, step, caps(p, who).filter(cap => CONFIRMED_CAPABILITIES.has(cap))]).toEqual([seed, step, []])
      expect(caps(p, home).filter(cap => ['govern', 'bind', 'seal', 'anchor', 'moderate'].includes(cap))).toEqual([])
      for (const who of people) expect([seed, step, who.id, p.regs().revoked.has(who.id)]).toEqual([seed, step, who.id, false])
    }
    expectReplay(p)
    return taken
  }

  it('signs devices of its own in for anybody, and reaches no right but reading and writing, in no order', async () => {
    let taken = 0
    for (let seed = 1; seed <= 40; seed++) {
      await new Promise<void>(done => { setImmediate(done) })
      taken += attack(seed)
    }
    // It did get entries in, so the rounds say something
    expect(taken).toBeGreaterThan(200)
  }, 120_000)
})

describe('an owner whose last device is gone, with neither passkey nor code', () => {
  const DAYS = 7 * 24 * HOUR
  /** A page of an owner with a phone, and a service that counts the days and has a keyring; `more` before the phone is gone. */
  const lost = (more: (p: Page) => void = () => undefined) => {
    const service = key(), next = key(), p = page(undefined, undefined, service)
    more(p)
    expect(code(p.join(next, 'owner'))).toBe('ok')
    return { p, service, next }
  }
  const step = (p: Page) => ({ number: p.regs().signers.step.number, hash: p.regs().signers.step.hash })
  const ask = (p: Page, by: LogPrincipalIdentity, changes = [letIn(p.regs(), by.id)], at = step(p)) => p.submit(by, [{ relation: 'signers_ask', changes, step: at }])
  const waiting = (p: Page): [string, number] => { const [[id, { since }]] = [...p.regs().signersAsks] as unknown as [[string, { since: number }]]; return [id, since] }
  const over = (p: Page, by: LogPrincipalIdentity) => { const [id, from] = waiting(p); return p.submit(by, [{ relation: 'signers_say', ask: id, word: { from, to: from + DAYS }, step: step(p) }], Math.max(p.now() + MIN, from + DAYS + MIN)) }
  const no = (p: Page, by: LogPrincipalIdentity) => p.submit(by, [{ relation: 'signers_say', ask: waiting(p)[0], word: { no: true }, step: step(p) }])
  /** The late yes to the step that `number` stands before. */
  const yes = (p: Page, number = 0): AuthorityAssertion => {
    const { number: at, hash } = p.regs().signersBefore.get(String(number + 1))!.signers.step
    return { relation: 'signers_say', ask: p.regs().signerSteps.get(String(number + 1))!.ask, word: { yes: true }, step: { number: at, hash } }
  }
  const back = (p: Page, by: LogPrincipalIdentity, number = 0) => ask(p, by, [{ by: [...p.regs().signersBefore.get(String(number + 1))!.signers.by], waitMs: p.regs().signersBefore.get(String(number + 1))!.signers.waitMs }], p.regs().signersBefore.get(String(number + 1))!.signers.step)

  it('has the page again with a new one after the days, and it stays written there', () => {
    const { p, service, next } = lost()
    expect(code(p.submit(next, [admit(key())]))).toBe('AUTHORITY_UNCONFIRMED')
    expect(code(ask(p, next))).toBe('ok')
    expect(code(over(p, service))).toBe('ok')
    expect(caps(p, next)).toEqual(caps(p, p.owner))
    expect([...p.regs().takeovers.values()]).toMatchObject([{ device: next.id, older: [p.owner.id] }])
    // The phone was in a drawer: whoever has it says that this is right, and then nobody can go back any more
    p.ok(p.owner, [yes(p)])
    expect(p.regs().takeovers.size).toBe(0)
    p.ok(next, [{ relation: 'revoke_device', principalHex: p.owner.id }])
    expectReplay(p)
  })

  it('is stopped by every confirmed device of the person and of whoever may let people in, and by nobody else', () => {
    const [ben, cem, second] = [key(), key(), key()]
    const { p, service, next } = lost(p => {
      p.ok(p.owner, [grant('acct:ben', 'admin'), grant('acct:cem', 'writer')])
      p.ok(p.owner, [admit(ben, 'ben')]); p.ok(p.owner, [admit(cem, 'cem')]); p.ok(p.owner, [admit(second, 'owner')])
    })
    for (const who of [ben, second]) { ask(p, next); expect(code(no(p, who))).toBe('ok'); expect(p.regs().signersAsks.size).toBe(0) }
    ask(p, next)
    expect(code(no(p, cem))).not.toBe('ok')
    // The service counts the days, and Ben's device has to say so too: the service could be who made up the sign-in
    expect(code(over(p, service))).toBe('ok')
    expect(p.regs().takeovers.size).toBe(0)
    expect(code(over(p, cem))).not.toBe('ok')
    expect(code(over(p, ben))).toBe('ok')
    expect(p.regs().takeovers.size).toBe(1)
    expectReplay(p)
  })

  it("isn't there for whoever has a passkey or a code, doesn't govern, or whose page's keys no service has", () => {
    const { p, next } = lost(p => { p.ok(p.owner, [grant('acct:ann', 'writer')]) }), ann = key()
    p.join(ann, 'ann')
    expect(code(ask(p, ann))).not.toBe('ok')
    p.ok(p.owner, [{ relation: 'group_epoch', group: 'a'.repeat(64), epoch: 'b'.repeat(64), pseudonyms: [] }])
    expect(code(ask(p, next))).toBe('AUTHORITY_UNCONFIRMED')
    p.ok(p.owner, admitKeyringAs(key().publicKeyHex, 'courier', 'central'))
    expect(code(ask(p, next))).toBe('ok')
  })

  it('puts the lost phone out with the same step, and that one has one act left: with it the phone is in again and the new device out', () => {
    const { p, service, next } = lost(), start = step(p), had = caps(p, p.owner)
    expect(code(ask(p, next, [letIn(p.regs(), next.id), { remove: [p.owner.id] }]))).toBe('ok')
    expect(caps(p, p.owner)).toEqual(had)
    expect(code(over(p, service))).toBe('ok')
    expect([caps(p, p.owner), p.regs().revoked.has(p.owner.id), [...p.regs().takeovers.values()][0]!.out]).toEqual([[], true, [p.owner.id]])
    for (const what of [admit(next, 'owner'), admit(key()), grant('acct:ann', 'reader'), { relation: 'revoke_device', principalHex: next.id }] as AuthorityAssertion[]) expect([what, code(p.submit(p.owner, [what]))]).not.toEqual([what, 'ok'])
    // What the phone would get back stays, also while it is out
    p.ok(next, [grant('acct:thief', 'owner'), { relation: 'group', at: '/', group: 'grp:team', filled: { signIn: true } }])
    expect(code(p.submit(next, [revoke('acct:owner', 'owner')]))).toBe('AUTHORITY_OLDER_KEY')
    expect(code(ask(p, p.owner, [{ by: [service.id], waitMs: DAYS }], start))).toBe('ok')
    // Who fills a group is as it was before, too
    expect(p.regs().fills.has('grp:team')).toBe(false)
    expect([caps(p, p.owner), caps(p, next), p.regs().revoked.has(p.owner.id), p.regs().revoked.has(next.id), p.regs().takeovers.size]).toEqual([had, [], false, true, 0])
    expect(given(p.regs(), 'acct:thief')).toEqual([])
    expectReplay(p)
  })

  it('leaves the lost phone that act until another older device of its person says yes', () => {
    const second = key(), ben = key(), { p, service, next } = lost(p => {
      p.ok(p.owner, [grant('acct:ben', 'admin')]); p.ok(p.owner, [admit(ben, 'ben')]); p.ok(p.owner, [admit(second, 'owner')])
    }), start = step(p), phoneBack = () => code(ask(p, p.owner, [{ by: [ben.id], waitMs: DAYS }], start))
    ask(p, next, [letIn(p.regs(), next.id), { remove: [p.owner.id] }])
    expect(code(over(p, service))).toBe('ok')
    expect(code(over(p, ben))).toBe('ok')
    // Keys that the new device made itself confirm nothing, and neither does somebody who holds less than the owner
    const made = key(), keyring = key()
    p.ok(next, [admit(made, 'owner')])
    p.ok(next, admitKeyringAs(keyring.publicKeyHex, 'owner', 'recovery', false))
    for (const who of [made, keyring, ben, p.owner]) { expect(code(p.submit(who, [yes(p)]))).not.toBe('ok'); expect(p.regs().takeovers.size).toBe(1) }
    // The other older one is put out later on, and is no different then
    p.ok(next, [{ relation: 'revoke_device', principalHex: second.id }])
    expect([...p.regs().takeovers.values()][0]!.out).toEqual([p.owner.id, second.id].sort())
    p.ok(next, [admit(second, 'owner')])
    p.ok(second, [yes(p)])
    expect([p.regs().takeovers.size, p.regs().revoked.has(p.owner.id), phoneBack()]).not.toContain('ok')
    expect(caps(p, p.owner)).toEqual([])
    expectReplay(p)
  })

  it('is confirmed by one of the owner\'s proofs that is no keyring here, and by none for somebody who governs nothing', () => {
    const passkey = key(), first = key(), p = page({ creator: first.id, signers: genesisSigners(first.publicKeyHex, undefined, { proofs: { [passkey.id]: 'passkey' } }) }), phone = key(), ann = key()
    p.ok(first, [grant('acct:ann', 'writer')])
    p.join(phone, 'owner'); p.join(ann, 'ann')
    expect(code(p.submit(passkey, [admit(ann, 'ann')]))).not.toBe('ok')
    expect(code(p.submit(phone, [{ relation: 'revoke_device', principalHex: first.id }]))).toBe('AUTHORITY_UNCONFIRMED')
    expect(code(p.submit(passkey, [admit(phone, 'owner')]))).toBe('ok')
    expect(caps(p, phone)).toEqual(caps(p, first))
    expect(code(p.submit(phone, [{ relation: 'revoke_device', principalHex: first.id }]))).toBe('ok')
    expectReplay(p)
  })

  it('is noted the same by who has the rows in the order in which they came and by who read them back from a store', () => {
    let since = 0
    const names = ['a', 'b', 'c', 'd', 'e', 'f'], { p, service, next } = lost(p => { since = p.now() + 1; p.ok(p.owner, names.map(name => grant(`acct:${name}`, 'reader'))) })
    ask(p, next)
    expect(code(over(p, service))).toBe('ok')
    const record = p.regs().toRecord(), ends: AuthorityAssertion[] = [{ relation: 'end', madeBy: p.owner.id, since }]
    const noted = [record, { ...record, powers: new Map([...record.powers].reverse()) }].map(rows => {
      const there = p.fork(AuthorityRegisters.fromRecord(rows))
      expect(code(there.submit(next, ends))).toBe('ok')
      return [...there.regs().takeovers.values()][0]!.powers.ended.map(({ who, id }) => [who, id])
    })
    expect(noted[0]!.map(([who]) => who).sort()).toEqual(names.map(name => `acct:${name}`))
    expect(noted[1]).toEqual(noted[0])
  })

  it('is taken back by an older device, however late, whatever the other one did in between', () => {
    const [ben, thief, friend, fake] = [key(), key(), key(), key()]
    const { p, service, next } = lost(p => { p.ok(p.owner, [grant('acct:ben', 'admin')]); p.ok(p.owner, [admit(ben, 'ben')]) })
    ask(p, next)
    expect(code(over(p, service))).toBe('ok')
    expect(code(over(p, ben))).toBe('ok')
    // Nothing takes anything from who was there before
    for (const what of [
      { relation: 'revoke_device', principalHex: ben.id }, { relation: 'remove_person', at: '/', who: { account: 'ben' } }, revoke('acct:ben', 'admin'), revoke('acct:owner', 'owner'),
      { relation: 'ban', subject: 'acct:ben', banned: true }, { relation: 'words', at: '/', name: 'admin', may: ['read'] }, admit(ben, 'somebody'),
    ] as Told[]) expect([what, code(p.submit(next, [what]))]).not.toEqual([what, 'ok'])
    // All else it may do, and nothing of that helps
    p.ok(next, [admit(friend, 'owner')])
    p.ok(friend, [grant('acct:thief', 'owner')])
    p.ok(friend, [admit(thief, 'thief')])
    const link1 = link(p, thief, 'admin')
    expect(code(p.join(fake, 'fake', [link1.redeem(fake)], undefined, undefined, link1.inviteId))).toBe('ok')
    p.ok(thief, [ruleStatement(approvedFirst('every'))])
    // (nobody governs what is sealed, and so it would take that from the older ones)
    expect(code(p.submit(thief, [ruleStatement({ at: '/', may: ['govern'], ways: [] })]))).toBe('AUTHORITY_OLDER_KEY')
    const before = caps(p, ben)
    expect(code(back(p, ben))).toBe('ok')
    for (const who of [next, friend, thief, fake]) expect([who.id, caps(p, who)]).toEqual([who.id, []])
    expect([caps(p, ben), p.regs().takeovers.size, given(p.regs(), 'acct:thief')]).toEqual([before, 0, []])
    p.ok(p.owner, [grant('acct:cem', 'admin')])
    const again = key()
    p.join(again, 'thief')
    expect(caps(p, again)).toEqual([])
    expectReplay(p)
  })
})
