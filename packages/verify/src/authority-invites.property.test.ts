import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import {
  AuthorityRegisters,
  applyAuthorityFact,
  createAuthorityFact,
  createLogIdentity,
  effectiveRole,
  evaluateAuthority,
  groupAdmits,
  inviteAccountDigest,
  inviteIdOf,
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
          admissionPreset: 'attestedAdmission', trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'reader',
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
          admissionPreset: 'attestedAdmission', trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'reader',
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
 * an open join holds only while its role is open, a group's role only while its rule stands.
 */
describe('open roles and organization group rules (Layer 3)', () => {
  const GROUPS = ['github-org:acme', 'google-domain:acme.com'] as const
  type Step =
    | { kind: 'open'; roles: AuthorityRole[] }
    | { kind: 'openJoin'; device: number; role: AuthorityRole }
    | { kind: 'rule'; group: number; role: AuthorityRole | null }
    | { kind: 'groupJoin'; device: number; groups: number[] }
    | { kind: 'revoke'; device: number }
  const step: fc.Arbitrary<Step> = fc.oneof(
    fc.record({ kind: fc.constant('open' as const), roles: fc.subarray(['reader', 'writer'] as AuthorityRole[]) }),
    fc.record({ kind: fc.constant('openJoin' as const), device: fc.nat({ max: devices.length - 1 }), role: fc.constantFrom<AuthorityRole>('reader', 'writer') }),
    fc.record({ kind: fc.constant('rule' as const), group: fc.nat({ max: GROUPS.length - 1 }), role: fc.constantFrom<AuthorityRole | null>(null, 'reader', 'writer', 'key-courier') }),
    fc.record({ kind: fc.constant('groupJoin' as const), device: fc.nat({ max: devices.length - 1 }), groups: fc.subarray([0, 1]) }),
    fc.record({ kind: fc.constant('revoke' as const), device: fc.nat({ max: devices.length - 1 }) }),
  )
  const CAPS: Record<AuthorityRole, string[]> = {
    reader: ['read'], writer: ['read', 'write'], 'key-courier': ['read', 'write', 'deliver_keys'],
    admin: ['read', 'write', 'deliver_keys', 'admit'], owner: ['read', 'write', 'deliver_keys', 'admit', 'admin'],
  }

  it('the role view and the rules agree on every device after any sequence', () => {
    fc.assert(fc.property(fc.array(step, { minLength: 1, maxLength: 8 }), steps => {
      const genesis: AuthorityGenesis = {
        logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
        admissionPreset: 'attestedAdmission', trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'reader',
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
