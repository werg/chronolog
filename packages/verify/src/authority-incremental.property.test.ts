/**
 * Layer 3: page-log authority (`evaluateAuthority`) is maintained incrementally: per strongly
 * connected component of the admission rules, DRed for the Horn parts, from a raw-value diff of the
 * registers. After every random admission, revocation, grant change and account grant, every relation
 * must equal `evaluateReference` over the same base facts. The rules read who shares a
 * set of grants, never who the members are, so letting one more in charges them nothing.
 */
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { evaluateReference, tupleKey } from '@chronolog/datalog'
import {
  genesisSigners,
  STANDARD_AUTHORITY_RULES_REF,
  QUICKJS_INTERPRETER_REF,
  STANDARD_ROLES_REF,
  AuthorityRegisters,
  admitAs,
  applyAuthorityEntry,
  authorityEvaluationInput,
  createAuthorityEntry,
  createLogIdentity,
  evaluateAuthority,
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
    authorityRules: STANDARD_AUTHORITY_RULES_REF,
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
    const res = applyAuthorityEntry(genesis, regs, evaluateAuthority(genesis, regs), fact.said, t)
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

describe('page-log authority: incremental evaluation', () => {
  it('equals a from-scratch evaluation of the same base facts after every random authority fact', async () => {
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
          const incremental = evaluateAuthority(log.genesis, log.regs())
          const input = authorityEvaluationInput(log.genesis, log.regs())
          const oracle = evaluateReference(input.program, input.facts)
          for (const rel of new Set([...oracle.keys(), ...incremental.relationNames()])) {
            expect(incremental.query(rel).map(tupleKey).sort(), rel).toEqual([...oracle.get(rel)?.keys() ?? []].sort())
          }
        }
      }),
      { numRuns: 40 },
    )
  })

  it('charges the rules nothing for one more member who holds what others hold, or one change of the rules, whatever the membership', () => {
    /** What a key admitted by name costs, and what a role given to a set of people does. */
    const fuel = (members: number): readonly number[] => {
      const log = authorityLog(`fuel:${members}`)
      for (let i = 0; i < members; i += 25) {
        const batch = Array.from({ length: Math.min(25, members - i) }, (_, k) => admitAs(deviceHex(`fuel:${members}:${i + k}`), 'writer')).flat()
        expect(log.submit(batch).ok).toBe(true)
      }
      return [log.submit(admitAs(deviceHex(`fuel:${members}:new`), 'writer')), log.submit([{ relation: 'grant', subject: 'grp:crew', role: 'writer', target: 'page' }])]
        .map(res => { expect(res.ok).toBe(true); return res.ok ? res.evaluation.work : -1 })
    }
    const small = fuel(10)
    // Somebody's own role is read where it stands: only a role given to a set of people is a row of the rules
    expect(small[0]).toBe(0)
    expect(small[1]).toBeGreaterThan(0)
    expect(fuel(60)).toEqual(small)
    expect(fuel(200)).toEqual(small)
  })
})
