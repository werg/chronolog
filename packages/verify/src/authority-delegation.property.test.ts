import { beforeAll, describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { encodeKernelCbor } from '@chronolog/kernel'
import {
  genesisSigners,
  STANDARD_AUTHORITY_RULES_REF,
  STANDARD_ROLES,
  STANDARD_ROLES_REF,
  AuthorityRegisters,
  applyAuthorityFact,
  capable,
  createAuthorityFact,
  createLog,
  createLogIdentity,
  delegatedGrants,
  delegationGrantKey,
  delegationViewChanges,
  delegationViewEntries,
  deviceSubjectOf,
  evaluateAuthority,
  LogService,
  publishExportedView,
  replayAuthority,
  signJoinAttestation,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type DelegationGrant,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type PublishedExportView,
  type SourceGenesis,
} from '@chronolog/peer-session'

const LOG = 'd'.repeat(64)
type Role = 'reader' | 'writer' | 'courier' | 'admin'
const DELEGABLE: readonly Role[] = ['reader', 'writer', 'courier', 'admin']
const capsOfRole = (r: string): readonly string[] => STANDARD_ROLES.find(d => d.name === r)!.caps
/** Role `r` gives nothing `max` does not: what a delegation capped at `max` passes on (capability sets, no rank). */
const dominated = (r: string, max: string): boolean => capsOfRole(r).every(c => capsOfRole(max).includes(c))
/** Each source role as the same role here. */
const IDENTITY: Readonly<Record<string, string>> = { admin: 'admin', courier: 'courier', reader: 'reader', writer: 'writer' }
const CAPS = ['read', 'write', 'decide', 'courier', 'admit', 'bind', 'anchor', 'govern', 'seal', 'moderate'] as const

// Keys and cuts are slow to make: one pool for every run
const issuer = createLogIdentity()
const owner = createLogIdentity()
/** Devices the Home lists by key (native apps, agents). */
const keyed = Array.from({ length: 3 }, () => createLogIdentity())
/** Page devices: each its own key on this log, signed in as a Home account. */
const ACCOUNTS = ['acct:a0', 'acct:a1'] as const
const paged = ACCOUNTS.map(() => createLogIdentity())
const all = [...keyed, ...paged]

/** Each cut: who the Home lists, and with what role (cut 0 lists both accounts, so their devices join). */
const CUTS = 6
const listing = (k: number): DelegationGrant[] => [
  ...keyed.flatMap((d, i) => ((k * 7 + i * 3) % 5 === 4 ? [] : [{ deviceHex: d.publicKeyHex, role: DELEGABLE[(k * 7 + i * 3) % 5]! }])),
  ...ACCOUNTS.flatMap((accountId, i) => (k > 0 && (k + i) % 3 === 0 ? [] : [{ accountId, role: DELEGABLE[(k + 2 * i) % 4]! }])),
]

const grantMap = (grants: readonly DelegationGrant[]): Map<string, DelegationGrant> => new Map(grants.map(g => [delegationGrantKey(g), g]))

let homeGenesis: DomainLogGenesis
const cuts: { readonly view: PublishedExportView; readonly grants: DelegationGrant[] }[] = []

beforeAll(async () => {
  // The Home's lists are dated before the page's entries, which begin at 1,000 ms
  let ms = 100
  const nowMs = (): number => ms
  const host = new LogService({ now: nowMs })
  const homeOwner = createLogIdentity()
  homeGenesis = await createLog(host, { creator: homeOwner })
  for (let k = 0; k < CUTS; k++) {
    const grants = listing(k)
    ms += 1
    const view = await publishExportedView(host, homeGenesis.logId, homeOwner, { domain: 'public', viewName: 'delegation', entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const }, { nowMs })
    cuts.push({ view, grants })
  }
}, 120_000)

/**
 * Layer 3: delegation. Under random relays of a Home's signed delegation cuts (in any order),
 * removals of devices on the page log and changes of the delegation's cap (`max`), a device holds
 * the capabilities of each role the current cut lists for its key or the account it signed in as,
 * mapped one to one and passed on only when `max` holds every capability of it (a role above the cap
 * holds nothing), unless the page removed it or no delegation is set. An earlier cut never replaces
 * a later one. Page devices sign in past approval only when the delegation names their account; on
 * an attested page they sign in when anything gives them read. What the page grants every signed-in
 * account (`@signed-in`, a grant that may be none and changes at random) they hold only while the
 * delegation gives their account no role: a role the page names is all an account has. A device
 * the page keeps as a request holds nothing. The delegated grants and the evaluator (`capable`)
 * agree with the model throughout, and a replay of the settled facts reaches the same registers.
 */
describe('delegation (Layer 3)', () => {
  type Step =
    | { kind: 'relay'; cut: number; by: number }
    | { kind: 'revoke'; device: number }
    | { kind: 'cap'; role: Role | null }
    | { kind: 'default'; role: 'reader' | 'writer' | null }
  const defaultRole = fc.constantFrom<'reader' | 'writer' | null>('reader', 'writer', null)
  const step: fc.Arbitrary<Step> = fc.oneof(
    { arbitrary: fc.record({ kind: fc.constant('relay' as const), cut: fc.nat({ max: CUTS - 1 }), by: fc.nat({ max: all.length }) }), weight: 4 },
    { arbitrary: fc.record({ kind: fc.constant('revoke' as const), device: fc.nat({ max: all.length - 1 }) }), weight: 1 },
    { arbitrary: fc.record({ kind: fc.constant('cap' as const), role: fc.option(fc.constantFrom(...DELEGABLE), { nil: null }) }), weight: 1 },
    { arbitrary: fc.record({ kind: fc.constant('default' as const), role: defaultRole }), weight: 1 },
  )

  it('gives exactly the current cut its capped grants, never past a removal, with the grants and the evaluator agreeing', async () => {
    await fc.assert(fc.asyncProperty(fc.constantFrom(...DELEGABLE), fc.boolean(), defaultRole, fc.array(step, { minLength: 1, maxLength: 14 }), async (initialCap, approval, initialDefault, steps) => {
      const genesis: AuthorityGenesis = {
        logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, signers: genesisSigners(owner.publicKeyHex), creatorAccountId: 'acct:owner',
        authorityRules: STANDARD_AUTHORITY_RULES_REF, roles: STANDARD_ROLES_REF,
        grants: initialDefault === null ? [] : [{ subject: '@signed-in', role: initialDefault, target: 'page' }],
        trustedIssuers: [issuer.publicKeyHex], maxAttestationSkewMs: 300_000,
      }
      let regs = AuthorityRegisters.initial(genesis)
      const history: { fact: ReturnType<typeof createAuthorityFact>; timeMs: number }[] = []
      let t = 1_000
      const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        t += 1
        const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: t, assertions })
        const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs), fact, t)
        if (res.ok) {
          regs = res.registers
          history.push({ fact, timeMs: t })
        }
        return res
      }
      const relay = (k: number, declare: boolean): AuthorityAssertion => ({
        relation: 'import', alias: 'home', sourceLogId: homeGenesis.logId, viewName: 'delegation',
        ...(declare ? { sourceGenesis: homeGenesis as unknown as SourceGenesis } : {}),
        cut: cuts[k]!.view.cut,
        // What changed since the cut the page holds (everything, the first time)
        grants: delegationViewChanges(declare ? null : regs.imports.get('home')?.grants ?? null, grantMap(cuts[k]!.grants)),
      })
      const delegate = (max: Role | null): AuthorityAssertion =>
        ({ relation: 'delegate', alias: 'home', delegation: max === null ? null : { map: IDENTITY, max } })
      // What every signed-in account holds: one grant to @signed-in, replaced
      const signedInGrant = (role: 'reader' | 'writer' | null): AuthorityAssertion[] => {
        const held = [...regs.grants.values()].filter(g => g.subject === '@signed-in' && g.target === 'page')
        return [
          ...held.filter(g => g.role !== role).map(g => ({ relation: 'revoke_grant' as const, subject: g.subject, role: g.role, target: 'page' })),
          ...(role !== null && !held.some(g => g.role === role) ? [{ relation: 'grant' as const, subject: '@signed-in', role, target: 'page' }] : []),
        ]
      }

      // The model
      let current = 0
      let cap: Role | null = initialCap
      let joinDefault: 'reader' | 'writer' | null = initialDefault
      const revoked = new Set<number>()
      const admitted = new Set<number>()
      /** The roles the current cut lists for device i's key or account, as the delegation passes them on. */
      const expectedDelegated = (i: number, viaAccount = admitted.has(i)): Role[] => {
        if (cap === null) return []
        const key = i < keyed.length ? keyed[i]!.publicKeyHex : null
        const account = i < keyed.length || !viaAccount ? null : ACCOUNTS[i - keyed.length]!
        const out = new Set<Role>()
        for (const g of cuts[current]!.grants) {
          if (((key !== null && g.deviceHex === key) || (account !== null && g.accountId === account)) && dominated(g.role, cap)) out.add(g.role as Role)
        }
        return [...out].sort()
      }
      const expectedCaps = (i: number): Set<string> => {
        const caps = new Set<string>()
        if (revoked.has(i)) return caps
        const named = expectedDelegated(i)
        for (const r of named) for (const c of capsOfRole(r)) caps.add(c)
        if (admitted.has(i) && named.length === 0 && joinDefault !== null) for (const c of capsOfRole(joinDefault)) caps.add(c)
        return caps
      }
      const check = (label: string) => {
        const delegated = delegatedGrants(regs)
        for (const i of all.keys()) {
          const want = expectedCaps(i)
          for (const c of CAPS) expect(capable(genesis, regs, all[i]!.publicKeyHex, c, 'page', t), `${label}: device ${i} ${c}`).toBe(want.has(c))
          // The delegated grants list the subject's passed-on roles whether or not the page removed it
          const subject = i < keyed.length ? deviceSubjectOf(keyed[i]!.publicKeyHex) : `acct:${ACCOUNTS[i - keyed.length]!}`
          const listed = [...new Set(delegated.filter(([s]) => s === subject).map(([, r]) => r))].sort()
          expect(listed, `${label}: device ${i} delegated`).toEqual(expectedDelegated(i, true))
        }
      }

      // The page (requiring approval, or not) imports cut 0 and delegates to it
      expect(submit(owner, [
        ...(approval ? [{ relation: 'admission_mode' as const, mode: 'approval' as const }] : []),
        relay(0, true), delegate(initialCap),
      ]).ok).toBe(true)
      // Each page device signs in as its account: let in when the delegation names its account (past
      // approval) or anything gives it read (an attested page); otherwise kept as a request
      for (const [n, device] of paged.entries()) {
        const i = keyed.length + n
        const named = expectedDelegated(i, true).length > 0
        const lets = approval ? named : named || joinDefault !== null
        const body = { logId: LOG, deviceHex: device.publicKeyHex, accountId: ACCOUNTS[n]!, issuedAtMs: t, expiresAtMs: t + 60_000 }
        expect(submit(device, [{ relation: 'join', accountId: body.accountId, issuerHex: issuer.publicKeyHex, issuedAtMs: body.issuedAtMs, expiresAtMs: body.expiresAtMs, signatureHex: signJoinAttestation(issuer.signingSeed, body) }]).ok).toBe(true)
        expect(regs.joinRequests.has(device.publicKeyHex), `device ${i} kept as a request`).toBe(!lets)
        if (lets) admitted.add(i)
      }
      check('start')

      for (const [n, s] of steps.entries()) {
        if (s.kind === 'relay') {
          // Anyone holding read relays (the owner, or a device while it reads); an earlier cut is refused
          const by = s.by === all.length ? owner : all[s.by]!
          const reads = s.by === all.length || expectedCaps(s.by).has('read')
          const res = submit(by, [relay(s.cut, false)])
          expect(res.ok, `step ${n}: relay ${s.cut} over ${current}`).toBe(reads && s.cut >= current)
          if (res.ok) current = s.cut
        } else if (s.kind === 'revoke') {
          expect(submit(owner, [{ relation: 'revoke_device', principalHex: all[s.device]!.publicKeyHex }]).ok).toBe(true)
          revoked.add(s.device)
        } else if (s.kind === 'default') {
          const assertions = signedInGrant(s.role)
          if (assertions.length > 0) expect(submit(owner, assertions).ok).toBe(true)
          joinDefault = s.role
        } else {
          expect(submit(owner, [delegate(s.role)]).ok).toBe(true)
          cap = s.role
        }
        check(`step ${n} (${s.kind})`)
      }

      const replayed = replayAuthority(genesis, history)
      expect(replayed.rejected).toBe(0)
      expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(regs.toRecord()))
    }), { numRuns: 25 })
  }, 300_000)
})
