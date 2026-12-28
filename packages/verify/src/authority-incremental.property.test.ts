/**
 * Layer 3: what a log keeps about rights from one entry to the next answers as what is made from its registers alone, after every random admission, removal, change of a role and
 * sign-in. And one more member costs what they change: nobody else's rows are read for it.
 */
import { ANYONE, SIGNED_IN } from '@chronolog/authority'
import { RIGHTS_REF, rightsWork } from '@chronolog/authority/rights'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  genesisSigners,
  QUICKJS_INTERPRETER_REF,
  STANDARD_ROLES_REF,
  AuthorityRegisters,
  admitAs,
  applyAuthorityEntry,
  authorityStateOf,
  capsOf,
  createAuthorityEntry,
  createLogIdentity,
  deviceSubjectOf,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type LogPrincipalIdentity,
  signJoinAttestation,
} from '@chronolog/peer-session'

/** A device key as long as an ML-DSA-65 one (1952 bytes, 3904 hex). */
function deviceHex(seed: string): string {
  let hex = ''
  for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`${seed}:${k}`)))
  return hex
}

const owner = createLogIdentity()
const issuer = createLogIdentity()
/** Devices that join themselves with an attestation (signed facts need real keys). */
const JOINERS = Array.from({ length: 3 }, () => createLogIdentity())

function authorityLog(name: string) {
  const genesis: AuthorityGenesis = {
    logId: bytesToHex(sha256Sync(utf8(`authority-incremental:${name}`))),
    creator: owner.id, signers: genesisSigners(owner.publicKeyHex),
    creatorAccountId: 'acct:owner',
    rights: RIGHTS_REF,
    roles: STANDARD_ROLES_REF, interpreter: QUICKJS_INTERPRETER_REF,
    grants: [{ subject: '@signed-in', role: 'writer', target: 'page' }],
    trustedIssuers: [issuer.publicKeyHex],
    maxAttestationSkewMs: 300_000,
  }
  let regs = AuthorityRegisters.initial(genesis)
  let t = 1_000
  const submit = (assertions: AuthorityAssertion[], author: LogPrincipalIdentity = owner) => {
    t += 1
    const fact = createAuthorityEntry({ logId: genesis.logId, author, authorTimeMs: t, assertions })
    const res = applyAuthorityEntry(genesis, regs, fact.said, t)
    if (res.ok) regs = res.registers
    return res
  }
  const join = (device: LogPrincipalIdentity, accountId: string) => {
    const issuedAtMs = t
    const body = { logId: genesis.logId, deviceHex: device.publicKeyHex, accountId, issuedAtMs, expiresAtMs: issuedAtMs + 60_000 }
    return submit([{ relation: 'join', accountId, issuerHex: issuer.publicKeyHex, issuedAtMs, expiresAtMs: body.expiresAtMs, signatureHex: signJoinAttestation(issuer.signingSeed, body) }], device)
  }
  /** Set what account `accountId` holds on the page: its grants there replaced by `role` (null: none). */
  const accountRole = (accountId: string, role: string | null) => {
    const subject = `acct:${accountId}`
    const held = [...regs.grants.values()].filter(g => g.subject === subject && g.target === 'page')
    const assertions: AuthorityAssertion[] = [
      ...held.filter(g => g.role !== role).map(g => ({ relation: 'revoke_grant' as const, subject, role: g.role, target: 'page' })),
      ...(role !== null && !held.some(g => g.role === role) ? [{ relation: 'grant' as const, subject, role, target: 'page' }] : []),
    ]
    return assertions.length > 0 ? submit(assertions) : null
  }
  return { genesis, submit, join, accountRole, regs: () => regs, now: () => t }
}

type Step =
  | { readonly kind: 'admit'; readonly device: number; readonly role: string; readonly account: number | null }
  | { readonly kind: 'revoke'; readonly device: number }
  | { readonly kind: 'account_role'; readonly account: number; readonly role: string | null }
  | { readonly kind: 'join'; readonly joiner: number; readonly account: number }

const arbStep: fc.Arbitrary<Step> = fc.oneof(
  fc.record({
    kind: fc.constant('admit' as const),
    device: fc.integer({ min: 0, max: 11 }),
    role: fc.constantFrom('admin', 'courier', 'writer', 'reader'),
    account: fc.option(fc.integer({ min: 0, max: 3 })),
  }),
  fc.record({ kind: fc.constant('revoke' as const), device: fc.integer({ min: 0, max: 11 }) }),
  fc.record({
    kind: fc.constant('account_role' as const),
    account: fc.integer({ min: 0, max: 3 }),
    role: fc.option(fc.constantFrom('admin', 'writer', 'reader')),
  }),
  fc.record({ kind: fc.constant('join' as const), joiner: fc.integer({ min: 0, max: 2 }), account: fc.integer({ min: 0, max: 3 }) }),
)

const DEVICES = Array.from({ length: 12 }, (_, i) => deviceHex(`authority-incremental:device:${i}`))

describe('page-log authority: from one entry to the next', () => {
  it('answers as made from the registers alone after every random entry', async () => {
    let run = 0
    await fc.assert(
      fc.asyncProperty(fc.array(arbStep, { minLength: 1, maxLength: 14 }), async steps => {
        const log = authorityLog(`differential:${run++}`)
        for (const step of steps) {
          if (step.kind === 'join') {
            log.join(JOINERS[step.joiner]!, `acct:${step.account}`)
          } else if (step.kind === 'admit') {
            log.submit(admitAs(DEVICES[step.device]!, step.role, step.account !== null ? `acct:${step.account}` : undefined))
          } else if (step.kind === 'revoke') {
            log.submit([{ relation: 'revoke_device', principalHex: DEVICES[step.device]! }])
          } else {
            log.accountRole(`acct:${step.account}`, step.role)
          }
          const kept = authorityStateOf(log.genesis, log.regs()), made = authorityStateOf(log.genesis, AuthorityRegisters.fromRecord(log.regs().toRecord()))
          for (const who of [...DEVICES.map(deviceSubjectOf), ...JOINERS.map(j => deviceSubjectOf(j.publicKeyHex)), 'acct:acct:0', 'acct:acct:1', SIGNED_IN, ANYONE]) for (const target of ['page', 'topic:notes', 'keys:default']) {
            expect(capsOf(kept, who, target, log.now()), `${who.slice(0, 20)} on ${target}`).toEqual(capsOf(made, who, target, log.now()))
          }
        }
      }),
      { numRuns: 40 },
    )
  })

  it('reads as many rows for one more member, or a role given to a set of people, whatever the membership', () => {
    /** What a key admitted by name costs, and what a role given to a set of people does. */
    const reads = (members: number): readonly number[] => {
      const log = authorityLog(`reads:${members}`)
      for (let i = 0; i < members; i += 25) {
        const batch = Array.from({ length: Math.min(25, members - i) }, (_, k) => admitAs(deviceHex(`reads:${members}:${i + k}`), 'writer')).flat()
        expect(log.submit(batch).ok).toBe(true)
      }
      return [admitAs(deviceHex(`reads:${members}:new`), 'writer'), [{ relation: 'grant' as const, subject: 'grp:crew', role: 'writer', target: 'page' }]].map(says => {
        const before = rightsWork.reads
        expect(log.submit(says).ok).toBe(true)
        return rightsWork.reads - before
      })
    }
    const small = reads(10)
    expect(small.every(n => n > 0)).toBe(true)
    expect(reads(60)).toEqual(small)
    expect(reads(200)).toEqual(small)
  })
})
