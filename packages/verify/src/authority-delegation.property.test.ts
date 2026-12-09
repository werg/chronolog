import { beforeAll, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { encodeKernelCbor } from '@chronolog/kernel'
import {
  AuthorityRegisters,
  applyAuthorityFact,
  createAuthorityFact,
  createLog,
  createLogIdentity,
  delegatedRole,
  delegationGrantKey,
  delegationViewChanges,
  delegationViewEntries,
  effectiveRole,
  evaluateAuthority,
  LogService,
  replayAuthority,
  signHostRequest,
  signJoinAttestation,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type AuthorityRole,
  type DelegableRole,
  type DelegationGrant,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type PublishedExportView,
  type SourceGenesis,
} from '@chronolog/peer-session'

/** A Datalog string value, as `vString` (`@chronolog/datalog`) makes it. */
const vString = (value: string) => ({ kind: 'string' as const, value })

const LOG = 'd'.repeat(64)
const RANK: Record<AuthorityRole, number> = { reader: 0, writer: 1, 'key-courier': 2, admin: 3, owner: 4 }
const DELEGABLE: readonly DelegableRole[] = ['reader', 'writer', 'key-courier', 'admin']
const weaker = (a: DelegableRole, b: DelegableRole): DelegableRole => (RANK[a] <= RANK[b] ? a : b)

// Keys and cuts are slow to make: one pool for every run
const issuer = createLogIdentity()
const owner = createLogIdentity({ accountId: 'acct:owner' })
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
  const host = new LogService()
  const homeOwner = createLogIdentity()
  homeGenesis = await createLog(host, { creator: homeOwner })
  for (let k = 0; k < CUTS; k++) {
    const grants = listing(k)
    const view = await host.publishExportedView(homeGenesis.logId, signHostRequest({
      action: 'publish_export', logId: homeGenesis.logId, issuedAtMs: Date.now(), signer: homeOwner,
      body: { domain: 'public', viewName: 'delegation', entries: delegationViewEntries(grants), keyMode: 'order-keyed' as const },
    }))
    cuts.push({ view, grants })
  }
}, 120_000)

/**
 * Layer 3: delegation. Under random relays of a Home's signed delegation cuts (in any order),
 * removals of devices on the page log and changes of the delegation's `maxRole`, a device holds a
 * delegated role iff the current cut lists its key or the account it signed in as, the page has not
 * removed it and a delegation is set, and that role is the strongest listed one capped at `maxRole`.
 * An earlier cut never replaces a later one. Page devices sign in past approval (their role is the
 * delegation's alone) or on an attested page, where they also hold the page's default join role
 * (`default_join_role`, which may be none and changes at random): with none, a device the cut no
 * longer lists holds nothing at all. The registers (`effectiveRole`) and the authority rules (`can`)
 * agree throughout, and a replay of the settled facts reaches the same registers.
 */
describe('delegation (Layer 3)', () => {
  type Step =
    | { kind: 'relay'; cut: number; by: number }
    | { kind: 'revoke'; device: number }
    | { kind: 'cap'; role: DelegableRole | null }
    | { kind: 'default'; role: 'reader' | 'writer' | null }
  const defaultRole = fc.constantFrom<'reader' | 'writer' | null>('reader', 'writer', null)
  const step: fc.Arbitrary<Step> = fc.oneof(
    { arbitrary: fc.record({ kind: fc.constant('relay' as const), cut: fc.nat({ max: CUTS - 1 }), by: fc.nat({ max: all.length }) }), weight: 4 },
    { arbitrary: fc.record({ kind: fc.constant('revoke' as const), device: fc.nat({ max: all.length - 1 }) }), weight: 1 },
    { arbitrary: fc.record({ kind: fc.constant('cap' as const), role: fc.option(fc.constantFrom(...DELEGABLE), { nil: null }) }), weight: 1 },
    { arbitrary: fc.record({ kind: fc.constant('default' as const), role: defaultRole }), weight: 1 },
  )

  it('gives exactly the current cut its capped roles, never past a removal, with registers and rules agreeing', () => {
    fc.assert(fc.property(fc.constantFrom(...DELEGABLE), fc.boolean(), defaultRole, fc.array(step, { minLength: 1, maxLength: 14 }), (initialCap, approval, initialDefault, steps) => {
      const genesis: AuthorityGenesis = {
        logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
        admissionPreset: 'attestedAdmission', trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'writer',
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
      const relay = (k: number, declare: boolean): AuthorityAssertion => ({
        relation: 'import', alias: 'home', sourceLogId: homeGenesis.logId, viewName: 'delegation',
        ...(declare ? { sourceGenesis: homeGenesis as unknown as SourceGenesis } : {}),
        statement: cuts[k]!.view.statement,
        // What changed since the cut the page holds (everything, the first time)
        grants: delegationViewChanges(declare ? null : regs.imports.get('home')?.cut ?? regs.imports.get('home')?.grants ?? null, grantMap(cuts[k]!.grants)),
      })

      // The page (requiring approval, or not) imports cut 0, delegates to it and sets its default join role
      expect(submit(owner, [
        ...(approval ? [{ relation: 'admission_mode' as const, mode: 'approval' as const }] : []),
        relay(0, true), { relation: 'delegate', alias: 'home', maxRole: initialCap }, { relation: 'default_join_role', role: initialDefault },
      ]).ok).toBe(true)
      // Each page device signs in as its account: the delegation lets it in past approval, or it settles
      for (const [i, device] of paged.entries()) {
        const body = { logId: LOG, deviceHex: device.publicKeyHex, accountId: ACCOUNTS[i]!, issuedAtMs: t, expiresAtMs: t + 60_000 }
        expect(submit(device, [{ relation: 'join', accountId: body.accountId, issuerHex: issuer.publicKeyHex, issuedAtMs: body.issuedAtMs, expiresAtMs: body.expiresAtMs, signatureHex: signJoinAttestation(issuer.signingSeed, body) }]).ok).toBe(true)
      }

      // The model
      let current = 0
      let cap: DelegableRole | null = initialCap
      let joinDefault: AuthorityRole | null = initialDefault
      const revoked = new Set<number>()
      // A device signed in on an attested page also holds the default join role
      const expected = (i: number): AuthorityRole | null => {
        const delegated = expectedDelegated(i)
        if (approval || i < keyed.length || revoked.has(i) || joinDefault === null) return delegated
        return delegated === null || RANK[joinDefault] > RANK[delegated] ? joinDefault : delegated
      }
      const expectedDelegated = (i: number): AuthorityRole | null => {
        if (revoked.has(i) || cap === null) return null
        const key = i < keyed.length ? keyed[i]!.publicKeyHex : null
        const account = i < keyed.length ? null : ACCOUNTS[i - keyed.length]!
        let best: AuthorityRole | null = null
        for (const g of cuts[current]!.grants) {
          if ((key !== null && g.deviceHex === key) || (account !== null && g.accountId === account)) {
            const r = weaker(g.role, cap)
            if (best === null || RANK[r] > RANK[best]) best = r
          }
        }
        return best
      }
      const check = (label: string) => {
        const evaluation = evaluateAuthority(genesis, regs, t)
        const can = (i: number, action: string) => evaluation.queryCan(vString(all[i]!.publicKeyHex), vString(action), vString(LOG)).allowed
        for (const i of all.keys()) {
          const want = expected(i)
          expect(effectiveRole(regs, genesis, all[i]!.publicKeyHex), `${label}: device ${i}`).toBe(want)
          expect(delegatedRole(regs, all[i]!.publicKeyHex), `${label}: device ${i}`).toBe(expectedDelegated(i))
          expect(can(i, 'read'), `${label}: device ${i} read`).toBe(want !== null)
          expect(can(i, 'write'), `${label}: device ${i} write`).toBe(want !== null && RANK[want] >= RANK.writer)
          expect(can(i, 'deliver_keys'), `${label}: device ${i} deliver_keys`).toBe(want !== null && RANK[want] >= RANK['key-courier'])
          expect(can(i, 'admit'), `${label}: device ${i} admit`).toBe(want !== null && RANK[want] >= RANK.admin)
          expect(can(i, 'admin'), `${label}: device ${i} admin`).toBe(false)
        }
      }
      check('start')

      for (const [n, s] of steps.entries()) {
        if (s.kind === 'relay') {
          // Any member relays (the owner, or a device while it holds a role); an earlier cut is refused
          const by = s.by === all.length ? owner : all[s.by]!
          const member = s.by === all.length || expected(s.by) !== null
          const res = submit(by, [relay(s.cut, false)])
          expect(res.ok, `step ${n}: relay ${s.cut} over ${current}`).toBe(member && s.cut >= current)
          if (res.ok) current = s.cut
        } else if (s.kind === 'revoke') {
          expect(submit(owner, [{ relation: 'revoke_device', principalHex: all[s.device]!.publicKeyHex }]).ok).toBe(true)
          revoked.add(s.device)
        } else if (s.kind === 'default') {
          expect(submit(owner, [{ relation: 'default_join_role', role: s.role }]).ok).toBe(true)
          joinDefault = s.role
        } else {
          expect(submit(owner, [{ relation: 'delegate', alias: 'home', maxRole: s.role }]).ok).toBe(true)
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
