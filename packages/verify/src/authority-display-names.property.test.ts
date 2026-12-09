import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import {
  AuthorityRegisters,
  applyAuthorityFact,
  createAuthorityFact,
  createLogIdentity,
  displayNameKey,
  evaluateAuthority,
  replayAuthority,
  signJoinAttestation,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type LogPrincipalIdentity,
} from '@chronolog/peer-session'

const LOG = 'd'.repeat(64)
const ACCOUNTS = ['mail:ada', 'mail:bob', 'acct:owner'] as const
const NAMES = ['Ada', 'Bob', 'Zed'] as const

// Keys are slow to make: one pool for every run
const issuer = createLogIdentity()
const owner = createLogIdentity({ accountId: 'acct:owner' })
const devices = Array.from({ length: 4 }, () => createLogIdentity())

/** Registers as comparable data, with every display name (the registers' and the join requests') left out. */
function withoutNames(regs: AuthorityRegisters): string {
  const plain = (v: unknown): unknown => {
    if (v instanceof Map) return [...v.entries()].map(([k, x]) => [k, plain(x)]).sort((a, b) => String(a[0]).localeCompare(String(b[0])))
    if (v instanceof Set) return [...v].map(plain).sort()
    if (Array.isArray(v)) return v.map(plain)
    if (v !== null && typeof v === 'object') {
      return Object.fromEntries(Object.entries(v).filter(([k]) => k !== 'displayName').sort(([a], [b]) => a.localeCompare(b)).map(([k, x]) => [k, plain(x)]))
    }
    return v
  }
  const { displayNames: _names, ...rest } = regs.toRecord()
  return JSON.stringify(plain(rest))
}

type Action =
  | { readonly kind: 'join'; readonly device: number; readonly account: (typeof ACCOUNTS)[number] | null; readonly wrap: boolean; readonly name: (typeof NAMES)[number] | null }
  | { readonly kind: 'approval'; readonly on: boolean }
  | { readonly kind: 'approve'; readonly device: number }
  | { readonly kind: 'decline'; readonly device: number }
  | { readonly kind: 'rename'; readonly device: number; readonly name: (typeof NAMES)[number] | null }

const action: fc.Arbitrary<Action> = fc.oneof(
  { weight: 4, arbitrary: fc.record({ kind: fc.constant('join' as const), device: fc.nat({ max: devices.length - 1 }), account: fc.option(fc.constantFrom(...ACCOUNTS), { nil: null }), wrap: fc.boolean(), name: fc.option(fc.constantFrom(...NAMES), { nil: null }) }) },
  { weight: 3, arbitrary: fc.record({ kind: fc.constant('approval' as const), on: fc.boolean() }) },
  { weight: 2, arbitrary: fc.record({ kind: fc.constantFrom('approve' as const, 'decline' as const), device: fc.nat({ max: devices.length - 1 }) }) },
  { weight: 1, arbitrary: fc.record({ kind: fc.constant('rename' as const), device: fc.nat({ max: devices.length - 1 }), name: fc.option(fc.constantFrom(...NAMES), { nil: null }) }) },
)

/**
 * Layer 3: the display name a join carries never decides admission. A join fact with a trailing
 * `display_name` is accepted exactly when the same join without it is, and leaves exactly the same
 * registers apart from names. When it is accepted, the joining member's name (its account's, else
 * its key's) is the carried one if the join made it a reader, or its join request holds it if it
 * waits for approval; no other name changes. An approval gives the member its request's name, and
 * replaying the accepted facts reproduces every name.
 */
describe('join-carried display names (Layer 3)', () => {
  it('never change admission, name only the joining member, and follow a request to its approval', () => {
    fc.assert(fc.property(fc.array(action, { minLength: 1, maxLength: 10 }), actions => {
      const genesis: AuthorityGenesis = {
        logId: LOG, creatorPublicKeyHex: owner.publicKeyHex, creatorAccountId: 'acct:owner',
        admissionPreset: 'attestedAdmission', trustedIssuers: [issuer.publicKeyHex], defaultSelfAdmitRole: 'writer',
        openRoles: ['writer'], maxAttestationSkewMs: 300_000,
      }
      let regs = AuthorityRegisters.initial(genesis)
      const history: { fact: ReturnType<typeof createAuthorityFact>; timeMs: number }[] = []
      let t = 1_000
      const attempt = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[], from = regs) => {
        const fact = createAuthorityFact({ logId: LOG, author, authorTimeMs: t, assertions })
        return { fact, res: applyAuthorityFact(genesis, from, evaluateAuthority(genesis, from, t), fact, t) }
      }
      const commit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]) => {
        const { fact, res } = attempt(author, assertions)
        if (res.ok) {
          regs = res.registers
          history.push({ fact, timeMs: t })
        }
        return res
      }
      const reads = (r: AuthorityRegisters, d: LogPrincipalIdentity) =>
        evaluateAuthority(genesis, r, t).contains('can', [vString(d.publicKeyHex), vString('read'), vString(LOG)])

      for (const a of actions) {
        t += 1
        if (a.kind === 'approval') {
          commit(owner, [{ relation: 'admission_mode', mode: a.on ? 'approval' : 'attested' }])
          continue
        }
        const device = devices[a.device]!
        if (a.kind === 'approve' || a.kind === 'decline') {
          const request = regs.joinRequests.get(device.publicKeyHex)
          const res = commit(owner, [a.kind === 'approve' ? (request?.accountId !== undefined ? { relation: 'approve_join', principalHex: device.publicKeyHex } : { relation: 'admit', principalHex: device.publicKeyHex, role: 'writer' }) : { relation: 'decline_join', principalHex: device.publicKeyHex }])
          if (a.kind === 'approve' && res.ok && request?.displayName !== undefined && regs.accounts.get(device.publicKeyHex) === request.accountId) {
            expect(regs.displayNames.get(displayNameKey(device.publicKeyHex, request.accountId))).toBe(request.displayName)
          }
          continue
        }
        if (a.kind === 'rename') {
          const before = new Map(regs.displayNames)
          const res = commit(device, [{ relation: 'display_name', displayName: a.name }])
          if (!res.ok) expect(regs.displayNames).toEqual(before)
          continue
        }
        const join: AuthorityAssertion = a.account === null
          ? { relation: 'open_join', role: 'writer' }
          : {
              relation: 'join', accountId: a.account, issuerHex: issuer.publicKeyHex, issuedAtMs: t, expiresAtMs: t + 60_000,
              signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: device.publicKeyHex, accountId: a.account, issuedAtMs: t, expiresAtMs: t + 60_000 }),
            }
        const plain: AuthorityAssertion[] = [join, ...(a.wrap ? [{ relation: 'wrap_key' as const, wrapKeyHex: Buffer.from(device.wrapPublicKey).toString('hex') }] : [])]
        if (a.name === null) {
          commit(device, plain)
          continue
        }
        const unnamed = attempt(device, plain).res
        const before = regs
        const res = commit(device, [...plain, { relation: 'display_name', displayName: a.name }])
        // The name decides nothing: the same answer, the same registers apart from names
        expect(res.ok).toBe(unnamed.ok)
        if (!res.ok || !unnamed.ok) continue
        expect(withoutNames(regs)).toBe(withoutNames(unnamed.registers))
        const key = displayNameKey(device.publicKeyHex, regs.accounts.get(device.publicKeyHex))
        if (reads(regs, device)) {
          expect(regs.displayNames.get(key)).toBe(a.name)
        } else {
          expect(regs.joinRequests.get(device.publicKeyHex)?.displayName).toBe(a.name)
          expect(regs.displayNames.get(key)).toBe(before.displayNames.get(key))
        }
        // Nobody else's name moved
        for (const [k, v] of before.displayNames) if (k !== key) expect(regs.displayNames.get(k)).toBe(v)
        for (const k of regs.displayNames.keys()) if (k !== key) expect(before.displayNames.has(k)).toBe(true)
      }
      expect(replayAuthority(genesis, history).registers.displayNames).toEqual(regs.displayNames)
    }), { numRuns: 40 })
  }, 300_000)
})

/** A Datalog string value, as `vString` (`@chronolog/datalog`) makes it. */
function vString(value: string) {
  return { kind: 'string' as const, value }
}
