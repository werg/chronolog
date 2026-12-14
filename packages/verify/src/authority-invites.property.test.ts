import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { encodeKernelCbor } from '@chronolog/kernel'
import {
  STANDARD_RULES,
  AuthorityRegisters,
  applyAuthorityFact,
  createAuthorityFact,
  createLogIdentity,
  effectiveRole,
  evaluateAuthority,
  groupAdmits,
  inviteAccountDigest,
  keyFingerprint,
  parseGroupPolicy,
  inviteIdOf,
  MAX_PROPOSALS_PER_ACCOUNT,
  proposalIdOf,
  quorumApproverAccounts,
  quorumApproves,
  replayAuthority,
  signInviteRedeem,
  signJoinAttestation,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type AuthorityRole,
  type LogPrincipalIdentity,
} from '@chronolog/peer-session'
/** A Datalog string value, as `vString` (`@chronolog/datalog`) makes it. */
const vString = (value: string) => ({ kind: 'string' as const, value })

const LOG = 'e'.repeat(64)
const ACCOUNTS = ['mail:ada', 'mail:bob', 'mail:eve'] as const
const ROLES: readonly AuthorityRole[] = ['reader', 'writer', 'key-courier', 'admin']
const RANK: Record<AuthorityRole, number> = { reader: 0, writer: 1, 'key-courier': 2, admin: 3, owner: 4 }

// Keys are slow to make: one pool for every run
const issuer = createLogIdentity()
const owner = createLogIdentity({ accountId: 'acct:owner' })
const inviteKey = createLogIdentity()
const devices = Array.from({ length: 3 }, () => createLogIdentity())

/**
 * Layer 3: an invitation bound to an account (an email invite) admits exactly the devices whose
 * attested join, in the same fact, names that account, with the invite's role (as a join request
 * while the log requires approval); every other redemption is refused and changes nothing.
 */
describe('account-bound invitations (Layer 3)', () => {
  it('admit only the invited account, with the invite role, in either admission mode', () => {
    fc.assert(fc.property(
      fc.constantFrom(...ACCOUNTS),
      fc.constantFrom(...ROLES),
      fc.boolean(),
      fc.array(fc.record({ device: fc.nat({ max: devices.length - 1 }), account: fc.option(fc.constantFrom(...ACCOUNTS), { nil: undefined }) }), { minLength: 1, maxLength: 4 }),
      (bound, role, approval, attempts) => {
        const genesis: AuthorityGenesis = {
          logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
          authorityRules: STANDARD_RULES.attestedAdmission, trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'reader',
          openRoles: [], maxAttestationSkewMs: 300_000,
        }
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
          t += 1
          const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: t, assertions })
          const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
          if (res.ok) regs = res.registers
          return res.ok
        }
        if (approval) expect(submit(owner, [{ relation: 'admission_mode', mode: 'approval' }])).toBe(true)
        expect(submit(owner, [{ relation: 'invite', publicKeyHex: inviteKey.publicKeyHex, role, maxUses: 10, expiresAtMs: 1e12, accountDigest: inviteAccountDigest(LOG, bound) }])).toBe(true)
        const inviteId = inviteIdOf(inviteKey.publicKeyHex)
        // The log never names the account
        expect(JSON.stringify([...regs.invites.values()])).not.toContain(bound)

        for (const { device: i, account } of attempts) {
          const device = devices[i]!
          const before = regs
          const redeem: AuthorityAssertion = { relation: 'redeem', inviteId, signatureHex: signInviteRedeem(inviteKey.signingSeed, { logId: LOG, inviteId, deviceHex: device.publicKeyHex }) }
          const join: AuthorityAssertion[] = account === undefined ? [] : [{
            relation: 'join', accountId: account, issuerHex: issuer.publicKeyHex, issuedAtMs: t, expiresAtMs: t + 60_000,
            signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId: account, issuedAtMs: t, expiresAtMs: t + 60_000 }),
          }]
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
            expect(regs.joinRequests.get(device.publicKeyHex) ?? (regs.roles.has(device.publicKeyHex) ? 'role' : undefined)).toBeDefined()
          } else {
            expect(RANK[regs.roles.get(device.publicKeyHex)!]).toBeGreaterThanOrEqual(RANK[role])
            expect(regs.accounts.get(device.publicKeyHex)).toBe(bound)
          }
        }
      },
    ), { numRuns: 30 })
  }, 300_000)
})

/** Layer 3: a group policy's `roles` admit a member exactly when its role is at least one listed. */
describe('group policy roles follow the role order (Layer 3)', () => {
  it('admits iff the member holds a listed role or a stronger one', () => {
    fc.assert(fc.property(
      fc.subarray([...ROLES]),
      fc.constantFrom(...ROLES),
      (listed, held) => {
        const regs = {
          roles: new Map([['m', held]]), accounts: new Map(), accountRoles: new Map(), settledJoins: new Map(),
          groupPolicies: new Map([['g', { roles: listed }]]),
        }
        const admits = groupAdmits(regs as never, { defaultSelfAdmitRole: null, creatorPublicKeyHex: 'c' } as never, 'g', 'm')
        expect(admits).toBe(listed.some(r => RANK[held] >= RANK[r]))
      },
    ))
  })
})

/**
 * Layer 3: while a log requires approval, `approval_scope` decides whom it holds back. Under
 * `every` no attested join gets in on its attestation, named account or not: each becomes a join
 * request. Under `unnamed` (the default) an account the log names (the owner's, one with a role)
 * joins on its attestation, and an unnamed one waits.
 */
describe('approval scope (Layer 3)', () => {
  it('under every, no attestation alone admits; under unnamed, exactly named accounts are admitted', () => {
    fc.assert(fc.property(
      fc.constantFrom<'unnamed' | 'every'>('unnamed', 'every'),
      fc.array(fc.record({ device: fc.nat({ max: devices.length - 1 }), account: fc.constantFrom('acct:owner', 'mail:ada', 'mail:eve') }), { minLength: 1, maxLength: 4 }),
      (scope, attempts) => {
        const genesis: AuthorityGenesis = {
          logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
          authorityRules: STANDARD_RULES.attestedAdmission, trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'reader',
          openRoles: [], maxAttestationSkewMs: 300_000,
        }
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
          t += 1
          const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: t, assertions })
          const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
          if (res.ok) regs = res.registers
          return res.ok
        }
        // ada's account is named (a role); eve's is not
        expect(submit(owner, [{ relation: 'account_role', accountId: 'mail:ada', role: 'writer' }])).toBe(true)
        expect(submit(owner, [{ relation: 'admission_mode', mode: 'approval' }])).toBe(true)
        if (scope === 'every') expect(submit(owner, [{ relation: 'approval_scope', scope }])).toBe(true)
        expect(regs.approvalScope).toBe(scope)
        const named = new Set(['acct:owner', 'mail:ada'])
        for (const { device: i, account } of attempts) {
          const device = devices[i]!
          if (regs.settledJoins.has(device.publicKeyHex) || regs.roles.has(device.publicKeyHex)) continue
          const issued = t
          expect(submit(device, [{
            relation: 'join', accountId: account, issuerHex: issuer.publicKeyHex, issuedAtMs: issued, expiresAtMs: issued + 60_000,
            signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId: account, issuedAtMs: issued, expiresAtMs: issued + 60_000 }),
          }])).toBe(true)
          const admitted = regs.settledJoins.has(device.publicKeyHex)
          expect(admitted, `${scope} ${account}`).toBe(scope === 'unnamed' && named.has(account))
          if (!admitted) expect(regs.joinRequests.get(device.publicKeyHex)?.accountId).toBe(account)
        }
      },
    ), { numRuns: 15 })
  }, 300_000)
})

/**
 * Layer 3: open roles and organization group rules change after genesis, and the registers' role
 * view (`effectiveRole`, what hosts and apps read) always agrees with the authority rules (`can`):
 * an open join holds only while its role is open, a group's role only while its rule stands, and an
 * account role only until it is taken away (`role: null`).
 */
describe('open roles and organization group rules (Layer 3)', () => {
  const GROUPS = ['github-org:acme', 'google-domain:acme.com'] as const
  type Step =
    | { kind: 'open'; roles: AuthorityRole[] }
    | { kind: 'openJoin'; device: number; role: AuthorityRole }
    | { kind: 'rule'; group: number; role: AuthorityRole | null }
    | { kind: 'groupJoin'; device: number; groups: number[] }
    | { kind: 'revoke'; device: number }
    | { kind: 'accountRole'; device: number; role: AuthorityRole | null }
  const step: fc.Arbitrary<Step> = fc.oneof(
    fc.record({ kind: fc.constant('open' as const), roles: fc.subarray(['reader', 'writer'] as AuthorityRole[]) }),
    fc.record({ kind: fc.constant('openJoin' as const), device: fc.nat({ max: devices.length - 1 }), role: fc.constantFrom<AuthorityRole>('reader', 'writer') }),
    fc.record({ kind: fc.constant('rule' as const), group: fc.nat({ max: GROUPS.length - 1 }), role: fc.constantFrom<AuthorityRole | null>(null, 'reader', 'writer', 'key-courier') }),
    fc.record({ kind: fc.constant('groupJoin' as const), device: fc.nat({ max: devices.length - 1 }), groups: fc.subarray([0, 1]) }),
    fc.record({ kind: fc.constant('revoke' as const), device: fc.nat({ max: devices.length - 1 }) }),
    fc.record({ kind: fc.constant('accountRole' as const), device: fc.nat({ max: devices.length - 1 }), role: fc.constantFrom<AuthorityRole | null>(null, 'reader', 'writer') }),
  )
  const CAPS: Record<AuthorityRole, string[]> = {
    reader: ['read'], writer: ['read', 'write'], 'key-courier': ['read', 'write', 'deliver_keys'],
    admin: ['read', 'write', 'deliver_keys', 'admit'], owner: ['read', 'write', 'deliver_keys', 'admit', 'admin'],
  }

  it('the role view and the rules agree on every device after any sequence', () => {
    fc.assert(fc.property(fc.array(step, { minLength: 1, maxLength: 8 }), steps => {
      const genesis: AuthorityGenesis = {
        logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
        authorityRules: STANDARD_RULES.attestedAdmission, trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'reader',
        openRoles: [], maxAttestationSkewMs: 300_000,
      }
      let regs = AuthorityRegisters.initial(genesis)
      let t = 1_000
      const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        t += 1
        const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: t, assertions })
        const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
        if (res.ok) regs = res.registers
        return res.ok
      }
      for (const s of steps) {
        if (s.kind === 'open') expect(submit(owner, [{ relation: 'open_roles', roles: [...s.roles].sort() }])).toBe(true)
        else if (s.kind === 'rule') expect(submit(owner, [{ relation: 'org_group_role', group: GROUPS[s.group]!, role: s.role }])).toBe(true)
        else if (s.kind === 'accountRole') expect(submit(owner, [{ relation: 'account_role', accountId: `mail:d${s.device}`, role: s.role }])).toBe(true)
        else if (s.kind === 'revoke') submit(owner, [{ relation: 'revoke_device', principalHex: devices[s.device]!.publicKeyHex }])
        else if (s.kind === 'openJoin') {
          const open = regs.openRoles.includes(s.role) && !regs.revoked.has(devices[s.device]!.publicKeyHex)
          expect(submit(devices[s.device]!, [{ relation: 'open_join', role: s.role }])).toBe(open)
        } else {
          const device = devices[s.device]!
          const groups = s.groups.map(i => GROUPS[i]!).sort()
          const body = { logId: LOG, deviceHex: device.publicKeyHex, accountId: `mail:d${s.device}`, issuedAtMs: t, expiresAtMs: t + 60_000, groups }
          submit(device, [{ relation: 'join', accountId: body.accountId, issuerHex: issuer.publicKeyHex, issuedAtMs: t, expiresAtMs: t + 60_000, signatureHex: signJoinAttestation(issuer.signingSeed, body), ...(groups.length > 0 ? { groups } : {}) }])
        }
      }
      const evaluation = evaluateAuthority(genesis, regs, t)
      for (const device of devices) {
        const role = effectiveRole(regs, genesis, device.publicKeyHex)
        const expected = role === null || regs.revoked.has(device.publicKeyHex) ? [] : CAPS[role]
        for (const action of ['read', 'write', 'deliver_keys', 'admit']) {
          expect(evaluation.queryCan(vString(device.publicKeyHex), vString(action), vString(LOG)).allowed, `${action} ${role}`).toBe(expected.includes(action))
        }
        // A group's role never outlives its rule, nor an open join its role
        const joined = regs.openJoins.get(device.publicKeyHex)
        if (joined !== undefined && !regs.openRoles.includes(joined) && !regs.settledJoins.has(device.publicKeyHex) && !regs.roles.has(device.publicKeyHex)) expect(role).toBe(null)
      }
    }), { numRuns: 40 })
  }, 300_000)
})

/**
 * Layer 3: quorum governance. Under random proposals, endorsements (by members and removed devices)
 * and approvers leaving, a proposal applies exactly at the fact where the distinct accounts among its
 * endorsers that are still members reach the threshold (several devices of one account count once);
 * a departure that would leave fewer approver accounts than the threshold is refused; the registers'
 * approver view agrees with the authority rules (`can admit`); and a replay reaches the same registers.
 * Adversarial admissions by one administrator (spare keys it controls, bound to its own account, a
 * fresh one, or an account the quorum names, with any role) never mint an approver: binding a key to
 * an approver account or granting admin is refused (`AUTHORITY_QUORUM_REQUIRED`), and the spares'
 * proposals and endorsements are refused.
 */
describe('quorum governance (Layer 3)', () => {
  // Four admin devices over three accounts (x holds two), and the owner's account
  const ACCOUNT_OF = ['acct:x', 'acct:x', 'acct:y', 'acct:z'] as const
  // Keys an administrator generates and tries to admit as approvers (actors 5 and 6)
  const spares = [createLogIdentity(), createLogIdentity()]
  // acct:v is an approver account the quorum names, with no device of its own
  const SPARE_ACCOUNTS = ['none', 'acct:x', 'acct:fresh', 'acct:v'] as const
  type Step =
    | { kind: 'propose'; device: number }
    | { kind: 'endorse'; device: number; proposal: number }
    | { kind: 'leave'; device: number }
    | { kind: 'admit'; by: number; spare: number; account: (typeof SPARE_ACCOUNTS)[number]; role: AuthorityRole }
  const step: fc.Arbitrary<Step> = fc.oneof(
    { arbitrary: fc.record({ kind: fc.constant('propose' as const), device: fc.nat({ max: 6 }) }), weight: 2 },
    { arbitrary: fc.record({ kind: fc.constant('endorse' as const), device: fc.nat({ max: 6 }), proposal: fc.nat({ max: 7 }) }), weight: 4 },
    { arbitrary: fc.record({ kind: fc.constant('leave' as const), device: fc.nat({ max: 3 }) }), weight: 1 },
    {
      arbitrary: fc.record({
        kind: fc.constant('admit' as const), by: fc.nat({ max: 4 }), spare: fc.nat({ max: 1 }),
        account: fc.constantFrom(...SPARE_ACCOUNTS), role: fc.constantFrom<AuthorityRole>('reader', 'writer', 'admin'),
      }),
      weight: 2,
    },
  )

  it('applies a proposal iff its distinct eligible endorsing accounts reach the threshold', () => {
    fc.assert(fc.property(fc.integer({ min: 1, max: 3 }), fc.array(step, { minLength: 1, maxLength: 12 }), (threshold, steps) => {
      const genesis: AuthorityGenesis = {
        logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
        authorityRules: STANDARD_RULES.attestedAdmission, trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'reader',
        openRoles: [], maxAttestationSkewMs: 300_000,
      }
      let regs = AuthorityRegisters.initial(genesis)
      const history: { fact: ReturnType<typeof createAuthorityFact>; timeMs: number }[] = []
      let t = 1_000
      const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        t += 1
        const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: t, assertions })
        const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
        if (res.ok) {
          regs = res.registers
          history.push({ fact, timeMs: t })
        }
        return res
      }
      const admins = [...devices, issuer]
      expect(submit(owner, admins.map((d, i) => ({ relation: 'admit' as const, principalHex: d.publicKeyHex, role: 'admin' as const, accountId: ACCOUNT_OF[i]! }))).ok).toBe(true)
      expect(submit(owner, [{ relation: 'quorum', quorum: { threshold, approvers: { roles: ['admin'], accounts: ['acct:v'] } } }]).ok).toBe(true)

      // The model: who is in, and each proposal's endorsers and fate (only actors 0-4 ever approve)
      const actors = [owner, ...admins, ...spares]
      const accountOf = (i: number) => (i === 0 ? 'acct:owner' : ACCOUNT_OF[i - 1]!)
      const member = new Set([0, 1, 2, 3, 4])
      const proposals: { id: string; branch: string; endorsers: Set<number>; account: string; state: 'pending' | 'applied' | 'dropped' }[] = []
      const accounts = (who: Iterable<number>) => new Set([...who].filter(i => member.has(i)).map(accountOf)).size
      let route: string | undefined

      for (const [n, s] of steps.entries()) {
        if (s.kind === 'propose') {
          const nonce = n.toString(16).padStart(32, '0')
          const assertions: AuthorityAssertion[] = [{ relation: 'route', key: 'default', branch: `p${n}` }]
          const ok = submit(actors[s.device]!, [{ relation: 'propose', nonce, expiresAtMs: 1e9, assertions }]).ok
          expect(ok).toBe(member.has(s.device) && s.device <= 4)
          if (!ok) continue
          const p = { id: proposalIdOf(LOG, nonce, assertions), branch: `p${n}`, endorsers: new Set([s.device]), account: accountOf(s.device), state: 'pending' as 'pending' | 'applied' | 'dropped' }
          proposals.push(p)
          if (accounts(p.endorsers) >= threshold) { p.state = 'applied'; route = p.branch }
          const mine = proposals.filter(q => q.state === 'pending' && q.account === p.account)
          for (const q of mine.slice(0, Math.max(0, mine.length - MAX_PROPOSALS_PER_ACCOUNT))) q.state = 'dropped'
        } else if (s.kind === 'endorse') {
          const p = proposals[s.proposal]
          if (p === undefined) continue
          const ok = submit(actors[s.device]!, [{ relation: 'endorse', proposalId: p.id }]).ok
          expect(ok).toBe(p.state === 'pending' && member.has(s.device) && s.device <= 4)
          if (!ok) continue
          p.endorsers.add(s.device)
          if (accounts(p.endorsers) >= threshold) { p.state = 'applied'; route = p.branch }
        } else if (s.kind === 'admit') {
          const spare = spares[s.spare]!
          const res = submit(actors[s.by]!, [{
            relation: 'admit', principalHex: spare.publicKeyHex, role: s.role,
            ...(s.account !== 'none' ? { accountId: s.account } : {}),
          }])
          // Day to day unless it would grant admin or bind the key to an approver account
          const gated = s.role === 'admin' || s.account === 'acct:v'
          expect(res.ok).toBe(member.has(s.by) && !gated)
          if (member.has(s.by) && gated) expect(res).toMatchObject({ code: 'AUTHORITY_QUORUM_REQUIRED' })
          expect(quorumApproves(regs, genesis, spare.publicKeyHex)).toBe(false)
        } else {
          const i = s.device + 1
          if (!member.has(i)) continue
          const after = new Set(member)
          after.delete(i)
          const res = submit(actors[i]!, [{ relation: 'revoke_device', principalHex: actors[i]!.publicKeyHex }])
          const allowed = accounts(after) >= threshold
          expect(res.ok).toBe(allowed)
          if (!allowed) expect(res).toMatchObject({ code: 'AUTHORITY_QUORUM_LOCKOUT' })
          else member.delete(i)
        }
        expect(regs.routes.get('default')).toBe(route)
        expect(new Set(regs.proposals.keys())).toEqual(new Set(proposals.filter(p => p.state === 'pending').map(p => p.id)))
      }

      // The approver view agrees with the rules, and with the model
      const evaluation = evaluateAuthority(genesis, regs, t)
      for (const [i, d] of actors.entries()) {
        expect(quorumApproves(regs, genesis, d.publicKeyHex), `actor ${i}`).toBe(evaluation.queryCan(vString(d.publicKeyHex), vString('admit'), vString(LOG)).allowed)
        expect(quorumApproves(regs, genesis, d.publicKeyHex)).toBe(member.has(i))
      }
      expect(quorumApproverAccounts(regs, genesis).has('account:acct:v')).toBe(false)
      expect(quorumApproverAccounts(regs, genesis).size).toBe(accounts(member))
      const replayed = replayAuthority(genesis, history)
      expect(replayed.rejected).toBe(0)
      expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(regs.toRecord()))
    }), { numRuns: 25 })
  }, 300_000)
})

/**
 * Layer 3: a group policy names device keys by fingerprint (sha256 of the key, 64 hex): a policy
 * fact listing fingerprints settles and admits exactly the listed devices whatever their role and
 * account, the whole 3,904-hex key is never an entry (the fact is refused and changes nothing), and
 * the grammar accepts a `principals` list exactly when every entry is a lowercase 64-hex fingerprint.
 */
describe('group policies name device keys by fingerprint (Layer 3)', () => {
  it('admits exactly the listed keys; a whole key is refused', () => {
    fc.assert(fc.property(
      fc.subarray([0, 1, 2]),
      fc.array(fc.record({ role: fc.constantFrom(...ROLES), account: fc.option(fc.constantFrom(...ACCOUNTS), { nil: undefined }) }), { minLength: 3, maxLength: 3 }),
      fc.option(fc.nat({ max: devices.length - 1 }), { nil: undefined }),
      (listed, members, whole) => {
        const genesis: AuthorityGenesis = {
          logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
          authorityRules: STANDARD_RULES.attestedAdmission, trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'reader',
          openRoles: [], maxAttestationSkewMs: 300_000,
        }
        let regs = AuthorityRegisters.initial(genesis)
        let t = 1_000
        const submit = (assertions: AuthorityAssertion[]) => {
          t += 1
          let fact
          try { fact = createAuthorityFact({ logId: LOG, author: owner, authorTimeMs: t, assertions }) } catch { return false }
          const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
          if (res.ok) regs = res.registers
          return res.ok
        }
        members.forEach(({ role, account }, i) => {
          expect(submit([{ relation: 'admit', principalHex: devices[i]!.publicKeyHex, role, ...(account !== undefined ? { accountId: account } : {}) }])).toBe(true)
        })
        if (whole !== undefined) {
          const before = regs
          expect(submit([{ relation: 'group_policy', group: 'g', policy: { principals: [devices[whole]!.publicKeyHex] } }])).toBe(false)
          expect(regs).toBe(before)
        }
        const principals = listed.map(i => keyFingerprint(devices[i]!.publicKeyHex))
        const ok = submit([{ relation: 'group_policy', group: 'g', policy: { principals } }])
        expect(ok).toBe(true)
        devices.forEach((d, i) => expect(groupAdmits(regs, genesis, 'g', d.publicKeyHex)).toBe(listed.includes(i)))
        // The owner is not listed: a policy admits by nothing it does not name
        expect(groupAdmits(regs, genesis, 'g', owner.publicKeyHex)).toBe(false)
      },
    ), { numRuns: 40 })
  })

  it('accepts a principals list exactly when every entry is a 64-hex fingerprint', () => {
    const entry = fc.oneof(
      fc.stringMatching(/^[0-9a-f]{64}$/u),
      fc.stringMatching(/^[0-9a-fA-F]{1,80}$/u),
      fc.constant(owner.publicKeyHex),
      fc.string({ maxLength: 70 }),
    )
    fc.assert(fc.property(fc.array(entry, { maxLength: 6 }), entries => {
      const parsed = parseGroupPolicy({ principals: entries })
      const valid = entries.every(e => /^[0-9a-f]{64}$/u.test(e))
      expect(parsed !== null).toBe(valid)
      if (parsed !== null && entries.length > 0) expect(parsed.principals).toEqual([...new Set(entries)].sort())
    }))
  })
})
