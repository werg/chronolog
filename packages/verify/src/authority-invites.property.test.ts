import { GUEST, STANDARD_WORDS, type Power } from '@chronolog/authority'
import { RIGHTS_REF } from '@chronolog/authority/rights'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import type { PrincipalId } from '@chronolog/canonical'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import { SIGN_INS, genesisSigners, QUICKJS_INTERPRETER_REF, STANDARD_WORDS_REF, AuthorityRegisters, applyAuthorityEntry, approvedFirst, capable, createAuthorityEntry, createLogIdentity, deviceSubjectOf, groupAdmits, inviteAccountDigest, MAX_PROPOSALS_PER_ACCOUNT, onlyHere, proposalIdOf, replayAuthority, ruleStatement, signInviteRedeem, pageRoleOf, signJoinAttestation, type AuthorityAssertion, type AuthorityGenesis, type GenesisGroup, type LogPrincipalIdentity } from '@chronolog/peer-session'
import { admitAs, agent, agentOf, GOVERNORS, inviteOf, loan, member, quorumRule, rekey, speaksAs, wholeCheck } from '../../peer-session/src/authority-page.fixture.js'
import { approverKey } from '../../peer-session/src/authority-asked.js'
import { authorityStateOf } from '../../peer-session/src/authority-rights.js'

const LOG = 'e'.repeat(64)
/** What a device doesn't have yet that only signed in as somebody, until more than the host's word says it is theirs. */
const ONLY_CONFIRMED = ['admit', 'courier', 'bind', 'govern', 'seal', 'anchor', 'moderate']
const waits = (regs: AuthorityRegisters, device: PrincipalId, cap: string): boolean => regs.settledJoins.get(device) === false && ONLY_CONFIRMED.includes(cap)
const ACCOUNTS = ['mail:ada', 'mail:bob', 'mail:eve'] as const
type Role = 'reader' | 'writer' | 'courier' | 'admin'
const ROLES: readonly Role[] = ['reader', 'writer', 'courier', 'admin']
const CAPS = ['read', 'write', 'decide', 'courier', 'admit', 'bind', 'anchor', 'govern', 'seal', 'moderate'] as const
const capsOfRole = (r: string): readonly string[] => STANDARD_WORDS.find(d => d.name === r)!.may
/** `grp:accounts`: whoever signs in. The others are those of an organization. */
const genesisWith = (powers: Power[], groups: readonly GenesisGroup[] = []): AuthorityGenesis => ({
  logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'acct:owner',
  rights: RIGHTS_REF, words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF, 
  groups: [...SIGN_INS, ...groups],
  powers: [{ who: 'acct:acct:owner', may: ['*'], at: '/' }, { who: deviceSubjectOf(issuer.publicKeyHex), may: ['vouch'], at: '/' }, ...powers], maxAttestationSkewMs: 300_000,
})

// Keys are slow to make: one pool for every run
const issuer = createLogIdentity()
const owner = createLogIdentity()
const inviteKey = createLogIdentity()
const devices = Array.from({ length: 3 }, () => createLogIdentity())

/**
 * Layer 3: an invitation bound to an account (an email invite) admits exactly the devices whose
 * attested join, in the same fact, names that account, holding exactly the invite role's
 * capabilities on an invitation-only page (as a join request, holding nothing, while the log
 * requires approval); every other redemption is refused and changes nothing.
 */
describe('account-bound invitations (Layer 3)', () => {
  it('admit only the invited account, with the invite role, whether or not who comes in waits for approval', async () => {
    await fc.assert(fc.asyncProperty(
      fc.constantFrom(...ACCOUNTS),
      fc.constantFrom(...ROLES),
      fc.boolean(),
      fc.array(fc.record({ device: fc.nat({ max: devices.length - 1 }), account: fc.option(fc.constantFrom(...ACCOUNTS), { nil: undefined }) }), { minLength: 1, maxLength: 4 }),
      async (bound, role, approval, attempts) => {
        const genesis = genesisWith([])
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
          t += 1
          const fact = createAuthorityEntry({ logId: LOG, author, authorTimeMs: t, assertions })
          const res = applyAuthorityEntry(genesis, regs, fact.said, t, wholeCheck)
          if (res.ok) regs = res.registers
          return res.ok
        }
        if (approval) expect(submit(owner, [ruleStatement(approvedFirst('unnamed'))])).toBe(true)
        expect(submit(owner, [{ relation: 'invite', publicKeyHex: inviteKey.publicKeyHex, people: 10, until: 1e12, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }], accountDigest: inviteAccountDigest(LOG, bound) }])).toBe(true)
        const inviteId = inviteOf(regs, inviteKey.publicKeyHex)
        // The log never names the account
        expect(JSON.stringify([...regs.invites.values()])).not.toContain(bound)

        for (const { device: i, account } of attempts) {
          const device = devices[i]!
          const before = regs
          const redeem: AuthorityAssertion = { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(inviteKey.signingSeed, { logId: LOG, inviteId, deviceHex: device.publicKeyHex }) }
          const join: AuthorityAssertion[] = account === undefined ? [] : [{ relation: 'join', attestation: { accountId: account, issuerHex: issuer.publicKeyHex, issuedAtMs: t, expiresAtMs: t + 60_000, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId: account, issuedAtMs: t, expiresAtMs: t + 60_000 }) } }]
          const ok = submit(device, [...join, redeem])
          const matches = account === bound
          if (!matches) {
            expect(ok).toBe(false)
            expect(regs).toBe(before)
            continue
          }
          // The invited account always gets in (again, a retried redemption is no second use)
          expect(ok).toBe(true)
          if (approval) {
            expect(regs.joinRequests.get(device.id)).toMatchObject({ accountId: bound, inviteId, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }] })
            expect(regs.devices.has(device.id)).toBe(false)
            expect(capable(genesis, regs, device.id, 'read', 'page', t)).toBe(false)
          } else {
            for (const c of CAPS) expect(capable(genesis, regs, device.id, c, 'page', t), `${role} ${c}`).toBe(capsOfRole(role).includes(c) && !waits(regs, device.id, c))
            expect(regs.accounts.get(device.id)).toBe(bound)
          }
        }
      },
    ), { numRuns: 30 })
  }, 300_000)
})

/**
 * Layer 3: a key group's keys go to whoever reads its target (`keys:<group>`): every member while
 * what the page gives counts there, whatever its role; under a rule by which only what is given there
 * counts, only the subjects granted on the group (a member's key, or its account) and the page's governors.
 */
describe('key groups follow their target (Layer 3)', () => {
  it('admits by the page role, and under a rule of the group\'s own by a grant on it', async () => {
    const G = 'a'.repeat(64)
    await fc.assert(fc.asyncProperty(
      fc.array(fc.record({ role: fc.constantFrom(...ROLES), direct: fc.constantFrom<'none' | 'key' | 'account'>('none', 'key', 'account') }), { minLength: 3, maxLength: 3 }),
      fc.boolean(),
      async (members, own) => {
        const genesis = genesisWith([])
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        const submit = (assertions: AuthorityAssertion[]) => {
          t += 1
          const fact = createAuthorityEntry({ logId: LOG, author: owner, authorTimeMs: t, assertions })
          const res = applyAuthorityEntry(genesis, regs, fact.said, t, wholeCheck)
          if (res.ok) regs = res.registers
          return res.ok
        }
        members.forEach(({ role, direct }, i) => {
          const subject = direct === 'key' ? deviceSubjectOf(devices[i]!.publicKeyHex) : `acct:${ACCOUNTS[i]!}`
          expect(submit([
            ...admitAs(devices[i]!.publicKeyHex, role, ACCOUNTS[i]),
            ...(direct !== 'none' ? [{ relation: 'power' as const, who: subject, may: ['role:reader'], at: `keys ${G}` }] : []),
          ])).toBe(true)
        })
        if (own) expect(submit([ruleStatement(onlyHere(`keys ${G}`))])).toBe(true)
        members.forEach(({ direct }, i) => expect(groupAdmits(genesis, regs, G, devices[i]!.id), `${i} ${direct}`).toBe(!own || direct !== 'none'))
        // The owner governs: it reads under the rule too; a stranger reads nothing
        expect(groupAdmits(genesis, regs, G, owner.id)).toBe(true)
        expect(groupAdmits(genesis, regs, G, issuer.publicKeyHex)).toBe(false)
      },
    ), { numRuns: 40 })
  })
})

/**
 * Layer 3: where a rule about `enter` asks somebody who lets people in, its ways say whom it holds
 * back (`approvedFirst`). With `every` no attested join gets in on its attestation, named account or
 * not: each becomes a join request. With `unnamed`, whose way `named` lets others through, an account the log names (the owner's, one granted on the
 * page) joins on its attestation, and an unnamed one (which reads only by `grp:accounts`) waits.
 */
describe('whom a rule about coming in holds back (Layer 3)', () => {
  it('under every, no attestation alone admits; under unnamed, exactly named accounts are admitted', async () => {
    await fc.assert(fc.asyncProperty(
      fc.constantFrom<'unnamed' | 'every'>('unnamed', 'every'),
      fc.array(fc.record({ device: fc.nat({ max: devices.length - 1 }), account: fc.constantFrom('acct:owner', 'mail:ada', 'mail:eve') }), { minLength: 1, maxLength: 4 }),
      async (which, attempts) => {
        const genesis = genesisWith([{ who: 'grp:accounts', may: ['role:reader'], at: '/' }])
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
          t += 1
          const fact = createAuthorityEntry({ logId: LOG, author, authorTimeMs: t, assertions })
          const res = applyAuthorityEntry(genesis, regs, fact.said, t, wholeCheck)
          if (res.ok) regs = res.registers
          return res.ok
        }
        // ada's account is named (a grant); eve's is not
        expect(submit(owner, [{ relation: 'power', who: 'acct:mail:ada', may: ['role:writer'], at: '/' }])).toBe(true)
        expect(submit(owner, [ruleStatement(approvedFirst(which))])).toBe(true)
        expect([...regs.rules.values()].map(rule => rule.ways.includes('named'))).toEqual([which === 'unnamed'])
        const named = new Set(['acct:owner', 'mail:ada'])
        for (const { device: i, account } of attempts) {
          const device = devices[i]!
          if (regs.settledJoins.has(device.id) || regs.devices.has(device.id)) continue
          const issued = t
          expect(submit(device, [{ relation: 'join', attestation: { accountId: account, issuerHex: issuer.publicKeyHex, issuedAtMs: issued, expiresAtMs: issued + 60_000, signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId: account, issuedAtMs: issued, expiresAtMs: issued + 60_000 }) } }])).toBe(true)
          const admitted = regs.settledJoins.has(device.id)
          expect(admitted, `${which} ${account}`).toBe(which === 'unnamed' && named.has(account))
          if (!admitted) expect(regs.joinRequests.get(device.id)?.accountId).toBe(account)
        }
      },
    ), { numRuns: 15 })
  }, 300_000)
})

/**
 * Layer 3: who came in by an invitation has nothing but what it gives, and lends on at most that. Their agent has what was lent of it, as long as they have it
 * themselves: with the power ended, or its person out, it has nothing.
 */
describe('what somebody lends who was invited (Layer 3)', () => {
  it('is never more than the invitation gave, and is over with it', () => {
    const [phone, bot] = devices as [LogPrincipalIdentity, LogPrincipalIdentity]
    fc.assert(fc.property(
      fc.constantFrom(...ROLES), fc.subarray([...CAPS], { minLength: 1 }), fc.constantFrom<'power' | 'person' | 'agent'>('power', 'person', 'agent'),
      (role, words, ends) => {
        const genesis = genesisWith([]), id = agentOf(bot)
        let regs = AuthorityRegisters.initial(genesis), t = 1_000
        const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
          t += 1
          const res = applyAuthorityEntry(genesis, regs, createAuthorityEntry({ logId: LOG, author, authorTimeMs: t, assertions }).said, t, wholeCheck)
          if (res.ok) regs = res.registers
          return res.ok
        }
        const has = (word: string) => capable(genesis, regs, bot.id, word, 'page', t)
        expect(submit(owner, [{ relation: 'invite', publicKeyHex: inviteKey.publicKeyHex, people: 1, until: 1e12, gives: [{ who: GUEST, may: [`role:${role}`], at: '/' }] }])).toBe(true)
        const inviteId = inviteOf(regs, inviteKey.publicKeyHex), said = { logId: LOG, deviceHex: phone.publicKeyHex, accountId: 'mail:ada', issuedAtMs: t, expiresAtMs: t + 60_000 }
        expect(submit(phone, [
          { relation: 'join', attestation: { accountId: said.accountId, issuerHex: issuer.publicKeyHex, issuedAtMs: said.issuedAtMs, expiresAtMs: said.expiresAtMs, signatureHex: signJoinAttestation(issuer.signingSeed, said) } },
          { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(inviteKey.signingSeed, { logId: LOG, inviteId, deviceHex: phone.publicKeyHex }) },
        ])).toBe(true)
        // Somebody else says that the device is theirs, so that it has every word of its person
        expect(submit(owner, [{ relation: 'admit', key: phone.id, at: '/', as: { account: 'mail:ada' } }])).toBe(true)
        expect(submit(phone, [agent(id, 'mail:ada'), rekey(id, 'mail:ada', bot, LOG)])).toBe(true)
        for (const word of CAPS) expect(has(word), word).toBe(false)
        // One that they lack is lent to nobody, and takes the others with it
        const theirs = capsOfRole(role), lent = submit(phone, [loan(`acct:${id}`, words)])
        expect(lent).toBe(words.every(word => theirs.includes(word)))
        for (const word of CAPS) expect(has(word), word).toBe(lent && words.includes(word))
        if (ends === 'power') expect(submit(owner, regs.powersOf('acct:mail:ada').map(power => ({ relation: 'end', id: power.id })))).toBe(true)
        else expect(submit(owner, [ends === 'person' ? { relation: 'remove_person', at: '/', who: { account: 'mail:ada' } } : { relation: 'agent', id, person: null, at: '/' }])).toBe(true)
        for (const word of CAPS) expect(has(word), word).toBe(false)
      },
    ), { numRuns: 40 })
  }, 300_000)
})

/**
 * Layer 3: what the page gives anyone (`@anyone`), groups that an organization fills and
 * accounts changes after genesis, and each device holds exactly the union of the powers of the
 * subjects it acts as, while they stand: anyone's (which also lets it `join` without an account), and once signed
 * in, its account's and those of the groups its latest sign-in names: who has left an organization
 * loses what it gave. A sign-in that gives nothing to somebody who holds nothing waits as a request, a
 * removed device holds nothing and joins no more, and the role view (`pageRoleOf`, what hosts and
 * apps show) is the strongest standard role within those capabilities.
 */
describe('open pages and organization groups (Layer 3)', () => {
  const GROUPS = ['github-org:acme', 'google-domain:acme.com'] as const, NAMES = ['grp:acme', 'grp:acme-com'] as const
  type Grantable = 'reader' | 'writer' | 'courier'
  type Step =
    | { kind: 'open'; role: 'reader' | 'writer' | null }
    | { kind: 'openJoin'; device: number }
    | { kind: 'rule'; group: number; role: Grantable | null }
    | { kind: 'groupJoin'; device: number; groups: number[] }
    | { kind: 'revoke'; device: number }
    | { kind: 'accountRole'; device: number; role: 'reader' | 'writer' | null }
  const step: fc.Arbitrary<Step> = fc.oneof(
    fc.record({ kind: fc.constant('open' as const), role: fc.constantFrom<'reader' | 'writer' | null>(null, 'reader', 'writer') }),
    fc.record({ kind: fc.constant('openJoin' as const), device: fc.nat({ max: devices.length - 1 }) }),
    fc.record({ kind: fc.constant('rule' as const), group: fc.nat({ max: GROUPS.length - 1 }), role: fc.constantFrom<Grantable | null>(null, 'reader', 'writer', 'courier') }),
    fc.record({ kind: fc.constant('groupJoin' as const), device: fc.nat({ max: devices.length - 1 }), groups: fc.subarray([0, 1]) }),
    fc.record({ kind: fc.constant('revoke' as const), device: fc.nat({ max: devices.length - 1 }) }),
    fc.record({ kind: fc.constant('accountRole' as const), device: fc.nat({ max: devices.length - 1 }), role: fc.constantFrom<'reader' | 'writer' | null>(null, 'reader', 'writer') }),
  )

  it('each device holds exactly its subjects\' powers, and the role view agrees', async () => {
    await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 10 }), async steps => {
      const genesis = genesisWith([], GROUPS.map((org, i) => ({ group: NAMES[i]!, filled: { signIn: true, org } })))
      let regs = AuthorityRegisters.initial(genesis)
      let t = 1_000
      const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        t += 1
        const fact = createAuthorityEntry({ logId: LOG, author, authorTimeMs: t, assertions })
        const res = applyAuthorityEntry(genesis, regs, fact.said, t, wholeCheck)
        if (res.ok) regs = res.registers
        return res.ok
      }
      /** `role` in the place of all that `subject` has on the page by name (null: nothing). */
      const setGrant = (subject: string, role: string | null): AuthorityAssertion[] => {
        const held = regs.powersOf(subject).filter(power => power.at === '/'), has = (power: Power) => power.may.join() === `role:${role}`
        return [
          ...held.filter(power => !has(power)).map(({ id }) => ({ relation: 'end' as const, id })),
          ...(role !== null && !held.some(has) ? [{ relation: 'power' as const, who: subject, may: [`role:${role}`], at: '/' }] : []),
        ]
      }
      // The model
      let anyone: string | null = null
      const orgRole = new Map<string, string>()
      const accountRole = new Map<string, string>()
      const joined = new Map<number, { account?: string; groups: string[] }>()
      const removed = new Set<number>()
      const capsFor = (i: number, as: { account?: string; groups: string[] } | undefined): Set<string> => {
        const caps = new Set<string>()
        if (removed.has(i)) return caps
        const roles = [anyone, ...(as?.account !== undefined ? [accountRole.get(as.account), ...as.groups.map(g => orgRole.get(g))] : [])]
        for (const r of roles) if (r != null) for (const c of capsOfRole(r)) caps.add(c)
        return caps
      }
      const apply = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        if (assertions.length > 0) expect(submit(author, assertions)).toBe(true)
      }

      for (const [n, s] of steps.entries()) {
        const label = `step ${n} (${s.kind})`
        if (s.kind === 'open') {
          apply(owner, setGrant('@anyone', s.role))
          anyone = s.role
        } else if (s.kind === 'rule') {
          apply(owner, setGrant(NAMES[s.group]!, s.role))
          if (s.role === null) orgRole.delete(GROUPS[s.group]!)
          else orgRole.set(GROUPS[s.group]!, s.role)
        } else if (s.kind === 'accountRole') {
          apply(owner, setGrant(`acct:mail:d${s.device}`, s.role))
          if (s.role === null) accountRole.delete(`mail:d${s.device}`)
          else accountRole.set(`mail:d${s.device}`, s.role)
        } else if (s.kind === 'revoke') {
          expect(submit(owner, [{ relation: 'revoke_device', principalHex: devices[s.device]!.id }]), label).toBe(true)
          removed.add(s.device)
        } else if (s.kind === 'openJoin') {
          // Whoever reads joins (anyone, while the page is open to anyone, or a member signed in already)
          const reads = capsFor(s.device, joined.get(s.device)).has('read')
          expect(submit(devices[s.device]!, [{ relation: 'join' }]), label).toBe(reads)
          if (reads && !joined.has(s.device)) joined.set(s.device, { groups: [] })
        } else {
          const device = devices[s.device]!
          const groups = s.groups.map(i => GROUPS[i]!).sort()
          const as = { account: `mail:d${s.device}`, groups }
          const body = { logId: LOG, deviceHex: device.publicKeyHex, accountId: as.account, issuedAtMs: t + 1, expiresAtMs: t + 60_000, groups }
          const ok = submit(device, [{ relation: 'join', attestation: { accountId: body.accountId, issuerHex: issuer.publicKeyHex, issuedAtMs: body.issuedAtMs, expiresAtMs: body.expiresAtMs, signatureHex: signJoinAttestation(issuer.signingSeed, body), ...(groups.length > 0 ? { groups } : {}) } }])
          // A removed device joins no more; a sign-in the page gives nothing waits as a request
          expect(ok, label).toBe(!removed.has(s.device))
          const held = capsFor(s.device, joined.get(s.device)).has('read')
          if (ok && (held || capsFor(s.device, as).has('read'))) joined.set(s.device, as)
          else if (ok) expect(regs.joinRequests.get(device.id)?.accountId, label).toBe(as.account)
        }
        for (const [i, device] of devices.entries()) {
          const want = capsFor(i, joined.get(i))
          for (const c of CAPS) if (waits(regs, device.id, c)) want.delete(c)
          for (const c of CAPS) expect(capable(genesis, regs, device.id, c, 'page', t), `${label}: device ${i} ${c}`).toBe(want.has(c))
          const role = STANDARD_WORDS.find(r => r.may.every(c => want.has(c)))?.name ?? null
          expect(pageRoleOf(genesis, regs, device.id, t), `${label}: device ${i}`).toBe(role)
        }
      }
    }), { numRuns: 40, examples: [
      // Somebody who is named and signed in joins openly once more
      [[{ kind: 'accountRole', device: 1, role: 'reader' }, { kind: 'groupJoin', device: 1, groups: [] }, { kind: 'openJoin', device: 1 }]],
    ] })
  }, 300_000)
})

/**
 * Layer 3: a rule that several have to agree before anybody governs. Under random proposals, endorsements (by members and removed devices)
 * and approvers leaving, a proposal applies exactly at the fact where the distinct accounts among its
 * endorsers that are still members reach the threshold (several devices of one account count once);
 * a departure that would leave fewer approver accounts than the threshold is refused; the registers'
 * approver view agrees with the authority rules (`can admit`); and a replay reaches the same registers.
 * The approvers are the administrators, who are a group. Adversarial admissions by one
 * administrator (spare keys it controls, bound to its own account, a fresh one or none, with any
 * role) never mint an approver where more than one has to agree: putting one into the group, or a further device of an approver, is refused
 * (`AUTHORITY_RULE_ASKS`). The spares' endorsements are refused. They may propose, as anybody who was let in, and have no voice
 * in it: two such proposals of one of them stay open.
 */
describe('governing by agreement (Layer 3)', () => {
  /** An administrator, who is an approver by being in the group. */
  const admin = (key: string, account?: string): AuthorityAssertion[] => [...admitAs(key, 'admin', account), member(GOVERNORS, account === undefined ? deviceSubjectOf(key) : `acct:${account}`)]
  // Four admin devices over three accounts (x holds two), and the owner's account
  const ACCOUNT_OF = ['acct:x', 'acct:x', 'acct:y', 'acct:z'] as const
  // Keys an administrator generates and tries to admit as approvers (actors 5 and 6)
  const spares = [createLogIdentity(), createLogIdentity()]
  const SPARE_ACCOUNTS = ['none', 'acct:x', 'acct:fresh'] as const
  type Step =
    | { kind: 'propose'; device: number }
    | { kind: 'endorse'; device: number; proposal: number }
    | { kind: 'leave'; device: number }
    | { kind: 'admit'; by: number; spare: number; account: (typeof SPARE_ACCOUNTS)[number]; role: Role }
  const step: fc.Arbitrary<Step> = fc.oneof(
    { arbitrary: fc.record({ kind: fc.constant('propose' as const), device: fc.nat({ max: 6 }) }), weight: 2 },
    { arbitrary: fc.record({ kind: fc.constant('endorse' as const), device: fc.nat({ max: 6 }), proposal: fc.nat({ max: 7 }) }), weight: 4 },
    { arbitrary: fc.record({ kind: fc.constant('leave' as const), device: fc.nat({ max: 3 }) }), weight: 1 },
    {
      arbitrary: fc.record({
        kind: fc.constant('admit' as const), by: fc.nat({ max: 4 }), spare: fc.nat({ max: 1 }),
        account: fc.constantFrom(...SPARE_ACCOUNTS), role: fc.constantFrom<Role>('reader', 'writer', 'admin'),
      }),
      weight: 2,
    },
  )

  it('applies a proposal iff its distinct eligible endorsing accounts reach the threshold', async () => {
    await fc.assert(fc.asyncProperty(fc.integer({ min: 1, max: 3 }), fc.array(step, { minLength: 1, maxLength: 12 }), async (threshold, steps) => {
      const genesis = genesisWith([])
      let regs = AuthorityRegisters.initial(genesis)
      const history: { entry: LogEntry; timeMs: number }[] = []
      let t = 1_000
      const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        t += 1
        const fact = createAuthorityEntry({ logId: LOG, author, authorTimeMs: t, assertions })
        const res = applyAuthorityEntry(genesis, regs, fact.said, t, wholeCheck)
        if (res.ok) {
          regs = res.registers
          history.push({ entry: fact.said, timeMs: t })
        }
        return res
      }
      const admins = [...devices, issuer]
      expect(submit(owner, [...admins.flatMap((d, i) => admitAs(d.id, 'admin', ACCOUNT_OF[i])), ...['acct:owner', ...new Set(ACCOUNT_OF)].map(account => member(GOVERNORS, `acct:${account}`))]).ok).toBe(true)
      expect(submit(owner, [ruleStatement(quorumRule(threshold))]).ok).toBe(true)

      // The model: who is in, and each proposal's endorsers and fate (only actors 0-4 ever approve)
      const actors = [owner, ...admins, ...spares]
      const accountOf = (i: number) => (i === 0 ? 'acct:owner' : ACCOUNT_OF[i - 1]!)
      const inside = new Set([0, 1, 2, 3, 4]), guests = new Set<number>()
      const proposals: { id: string; branch: string; endorsers: Set<number>; account: string; state: 'pending' | 'applied' | 'dropped' }[] = []
      const accounts = (who: Iterable<number>) => new Set([...who].filter(i => inside.has(i)).map(accountOf)).size
      let route: string | undefined

      for (const [n, s] of steps.entries()) {
        if (s.kind === 'propose') {
          const nonce = n.toString(16).padStart(32, '0')
          const assertions: AuthorityAssertion[] = [{ relation: 'route', key: 'default', branch: `p${n}` }]
          const ok = submit(actors[s.device]!, [{ relation: 'propose', nonce, expiresAtMs: 1e9, assertions }]).ok
          const guest = guests.has(s.device)
          expect(ok).toBe(inside.has(s.device) || guest)
          if (!ok) continue
          const p = { id: proposalIdOf(LOG, nonce, assertions), branch: `p${n}`, endorsers: new Set<number>(guest ? [] : [s.device]), account: guest ? approverKey(regs, actors[s.device]!.id) : accountOf(s.device), state: 'pending' as 'pending' | 'applied' | 'dropped' }
          proposals.push(p)
          if (accounts(p.endorsers) >= threshold) { p.state = 'applied'; route = p.branch }
          const mine = proposals.filter(q => q.state === 'pending' && q.account === p.account)
          for (const q of mine.slice(0, Math.max(0, mine.length - (guest ? 2 : MAX_PROPOSALS_PER_ACCOUNT)))) q.state = 'dropped'
        } else if (s.kind === 'endorse') {
          const p = proposals[s.proposal]
          if (p === undefined) continue
          const ok = submit(actors[s.device]!, [{ relation: 'voice', proposalId: p.id, says: 'yes' }]).ok
          expect(ok).toBe(p.state === 'pending' && inside.has(s.device))
          if (!ok) continue
          p.endorsers.add(s.device)
          if (accounts(p.endorsers) >= threshold) { p.state = 'applied'; route = p.branch }
        } else if (s.kind === 'admit') {
          const spare = spares[s.spare]!
          // Day to day unless it makes an approver: by the group, or by an account that is one already
          const gated = s.role === 'admin' || s.account === 'acct:x'
          // Where one is enough, they make another by their own word (below)
          if (gated && threshold === 1) continue
          const res = submit(actors[s.by]!, s.role === 'admin' ? admin(spare.publicKeyHex, s.account !== 'none' ? s.account : undefined) : admitAs(spare.publicKeyHex, s.role, s.account !== 'none' ? s.account : undefined))
          expect(res.ok).toBe(inside.has(s.by) && !gated)
          if (res.ok) guests.add(5 + s.spare)
          if (inside.has(s.by) && gated) expect(res).toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
          expect(speaksAs(authorityStateOf(genesis, regs), spare.id)).toBe(null)
        } else {
          const i = s.device + 1
          if (!inside.has(i)) continue
          const after = new Set(inside)
          after.delete(i)
          const res = submit(actors[i]!, [{ relation: 'revoke_device', principalHex: actors[i]!.id }])
          const allowed = accounts(after) >= threshold
          expect(res.ok).toBe(allowed)
          if (!allowed) expect(res).toMatchObject({ code: 'AUTHORITY_TOO_FEW_DECIDE' })
          else inside.delete(i)
        }
        expect(regs.routes.get('default')).toBe(route)
        expect(new Set(regs.proposals.keys())).toEqual(new Set(proposals.filter(p => p.state === 'pending').map(p => p.id)))
      }

      // The approver view agrees with the evaluator (`admit`, for a member), and with the model
      for (const [i, d] of actors.entries()) {
        expect(speaksAs(authorityStateOf(genesis, regs), d.id) !== null, `actor ${i}`).toBe(capable(genesis, regs, d.id, 'admit', 'page', t))
        expect(speaksAs(authorityStateOf(genesis, regs), d.id) !== null).toBe(inside.has(i))
      }
      expect(new Set(actors.flatMap(d => speaksAs(authorityStateOf(genesis, regs), d.id) ?? [])).size).toBe(accounts(inside))
      const replayed = replayAuthority(genesis, history, wholeCheck)
      expect(replayed.rejected).toBe(0)
      expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(regs.toRecord()))
    }), { numRuns: 25 })
  }, 300_000)

  it('makes an approver by the word of one where one is enough, and not where two are', () => {
    for (const threshold of [1, 2]) {
      const genesis = genesisWith([]), [one] = devices as [LogPrincipalIdentity], spare = spares[0]!
      let regs = AuthorityRegisters.initial(genesis), t = 1_000
      const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        t += 1
        const res = applyAuthorityEntry(genesis, regs, createAuthorityEntry({ logId: LOG, author, authorTimeMs: t, assertions }).said, t, wholeCheck)
        if (res.ok) regs = res.registers
        return res.ok ? 'ok' : res.code
      }
      expect(submit(owner, [member(GOVERNORS, 'acct:acct:owner'), ...admin(one.id, 'acct:x'), ruleStatement(quorumRule(threshold))])).toBe('ok')
      expect(submit(one, admin(spare.publicKeyHex, 'acct:fresh'))).toBe(threshold === 1 ? 'ok' : 'AUTHORITY_RULE_ASKS')
      expect(speaksAs(authorityStateOf(genesis, regs), spare.id)).toBe(threshold === 1 ? 'acct:acct:fresh' : null)
    }
  })
})

/**
 * Layer 3: a power names a device by its principal id (`pid:<64 hex>`, `deviceSubjectOf`): a grant on
 * a key group where only what is given there counts to listed devices' ids gives exactly those people its keys, whatever their page
 * role: a device with an account stands for it, so its other devices have them too; the whole
 * 3,904-hex key is never a subject (the fact is refused and changes nothing); and the subject grammar takes `pid:<entry>` as a device exactly when the entry is 64
 * lowercase hex.
 */
describe('powers name device keys by principal id (Layer 3)', () => {
  const G = 'b'.repeat(64)
  it('admits exactly those whose key is listed; a whole key is refused', async () => {
    await fc.assert(fc.asyncProperty(
      fc.subarray([0, 1, 2]),
      fc.array(fc.record({ role: fc.constantFrom(...ROLES), account: fc.option(fc.constantFrom(...ACCOUNTS), { nil: undefined }) }), { minLength: 3, maxLength: 3 }),
      fc.option(fc.nat({ max: devices.length - 1 }), { nil: undefined }),
      async (listed, members, whole) => {
        const genesis = genesisWith([])
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        const submit = (assertions: AuthorityAssertion[]) => {
          t += 1
          let fact
          try { fact = createAuthorityEntry({ logId: LOG, author: owner, authorTimeMs: t, assertions }) } catch { return false }
          const res = applyAuthorityEntry(genesis, regs, fact.said, t, wholeCheck)
          if (res.ok) regs = res.registers
          return res.ok
        }
        members.forEach(({ role, account }, i) => {
          expect(submit(admitAs(devices[i]!.id, role, account))).toBe(true)
        })
        expect(submit([ruleStatement(onlyHere(`keys ${G}`))])).toBe(true)
        if (whole !== undefined) {
          const before = regs
          expect(submit([{ relation: 'power', who: `pid:${devices[whole]!.publicKeyHex}`, may: ['role:reader'], at: `keys ${G}` }])).toBe(false)
          expect(regs).toBe(before)
        }
        const grants = listed.map(i => ({ relation: 'power' as const, who: deviceSubjectOf(devices[i]!.id), may: ['role:reader'], at: `keys ${G}` }))
        if (grants.length > 0) expect(submit(grants)).toBe(true)
        const accountOf = (i: number) => members[i]!.account
        devices.forEach((d, i) => expect(groupAdmits(genesis, regs, G, d.id))
          .toBe(listed.includes(i) || (accountOf(i) !== undefined && listed.some(j => accountOf(j) === accountOf(i)))))
        // A stranger is not listed: a grant gives nothing to a key it does not name
        expect(groupAdmits(genesis, regs, G, issuer.publicKeyHex)).toBe(false)
      },
    ), { numRuns: 40 })
  })
})
