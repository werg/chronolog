/**
 * Layer 3: page-log authority (`evaluateAuthority`) is maintained incrementally: per strongly
 * connected component of the admission rules, DRed for the Horn parts, from a raw-value diff of the
 * registers. After every random admission, revocation, role change and account role, every relation
 * must equal a from-scratch `evaluateProgram` over the same base facts, and the fuel one admission
 * charges must not depend on how many members the log already has.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { evaluateProgram, tupleKeyHex } from '@chronolog/datalog'
import {
  STANDARD_RULES,
  AuthorityRegisters,
  applyAuthorityFact,
  authorityEvaluationInput,
  createAuthorityFact,
  createLogIdentity,
  evaluateAuthority,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type AuthorityRole,
  type LogPrincipalIdentity,
  signJoinAttestation,
} from '@chronolog/peer-session'

/** A device key as long as an ML-DSA-65 one (1952 bytes, 3904 hex). */
function deviceHex(seed: string): string {
  let hex = ''
  for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`${seed}:${k}`)))
  return hex
}

const owner = createLogIdentity({ accountId: 'acct:owner' })
const issuer = createLogIdentity()
/** Devices that join themselves with an attestation (signed facts need real keys). */
const JOINERS = Array.from({ length: 3 }, () => createLogIdentity())

function authorityLog(name: string) {
  const genesis: AuthorityGenesis = {
    logId: bytesToHex(sha256Sync(utf8(`authority-incremental:${name}`))),
    creatorPublicKeyHex: owner.publicKeyHex,
    creatorAccountId: 'acct:owner',
    authorityRules: STANDARD_RULES.attestedAdmission,
    trustedIssuers: [issuer.publicKeyHex],
    defaultSelfAdmitRole: 'writer',
    openRoles: ['writer', 'reader'],
    maxAttestationSkewMs: 300_000,
  }
  let regs = AuthorityRegisters.initial(genesis)
  let t = 1_000
  const submit = (assertions: AuthorityAssertion[], author: LogPrincipalIdentity = owner) => {
    t += 1
    const fact = createAuthorityFact({ logId: genesis.logId, author, authorTimeMs: t, assertions })
    const res = applyAuthorityFact(genesis, regs, evaluateAuthority(genesis, regs, t), fact, t)
    if (res.ok) regs = res.registers
    return res
  }
  const join = (device: LogPrincipalIdentity, accountId: string) => {
    const issuedAtMs = t
    const body = { logId: genesis.logId, deviceHex: device.publicKeyHex, accountId, issuedAtMs, expiresAtMs: issuedAtMs + 60_000 }
    return submit([{ relation: 'join', accountId, issuerHex: issuer.publicKeyHex, issuedAtMs, expiresAtMs: body.expiresAtMs, signatureHex: signJoinAttestation(issuer.signingSeed, body) }], device)
  }
  return { genesis, submit, join, regs: () => regs, now: () => t }
}

type Step =
  | { readonly kind: 'admit'; readonly device: number; readonly role: AuthorityRole; readonly account: number | null }
  | { readonly kind: 'revoke'; readonly device: number }
  | { readonly kind: 'account_role'; readonly account: number; readonly role: AuthorityRole | null }
  | { readonly kind: 'join'; readonly joiner: number; readonly account: number }

const arbStep: fc.Arbitrary<Step> = fc.oneof(
  fc.record({
    kind: fc.constant('admit' as const),
    device: fc.integer({ min: 0, max: 11 }),
    role: fc.constantFrom<AuthorityRole>('admin', 'key-courier', 'writer', 'reader'),
    account: fc.option(fc.integer({ min: 0, max: 3 })),
  }),
  fc.record({ kind: fc.constant('revoke' as const), device: fc.integer({ min: 0, max: 11 }) }),
  fc.record({
    kind: fc.constant('account_role' as const),
    account: fc.integer({ min: 0, max: 3 }),
    role: fc.option(fc.constantFrom<AuthorityRole>('admin', 'writer', 'reader')),
  }),
  fc.record({ kind: fc.constant('join' as const), joiner: fc.integer({ min: 0, max: 2 }), account: fc.integer({ min: 0, max: 3 }) }),
)

const DEVICES = Array.from({ length: 12 }, (_, i) => deviceHex(`authority-incremental:device:${i}`))

describe('page-log authority: incremental evaluation', () => {
  it('equals a from-scratch evaluation of the same base facts after every random authority fact', () => {
    let run = 0
    fc.assert(
      fc.property(fc.array(arbStep, { minLength: 1, maxLength: 14 }), steps => {
        const log = authorityLog(`differential:${run++}`)
        for (const step of steps) {
          if (step.kind === 'join') {
            log.join(JOINERS[step.joiner]!, `acct:${step.account}`)
          } else {
            const assertion: AuthorityAssertion =
              step.kind === 'admit'
                ? { relation: 'admit', principalHex: DEVICES[step.device]!, role: step.role, ...(step.account !== null ? { accountId: `acct:${step.account}` } : {}) }
                : step.kind === 'revoke'
                  ? { relation: 'revoke_device', principalHex: DEVICES[step.device]! }
                  : { relation: 'account_role', accountId: `acct:${step.account}`, role: step.role }
            log.submit([assertion])
          }
          const t = log.now()
          const incremental = evaluateAuthority(log.genesis, log.regs(), t)
          const input = authorityEvaluationInput(log.genesis, log.regs(), t)
          const oracle = evaluateProgram(input.program, { facts: input.facts, ...input.options })
          for (const rel of new Set([...oracle.relationNames(), ...incremental.relationNames()])) {
            expect(incremental.query(rel).map(tupleKeyHex), rel).toEqual(oracle.query(rel).map(tupleKeyHex))
          }
        }
      }),
      { numRuns: 40 },
    )
  })

  it('charges the same fuel for one admission whatever the membership', () => {
    const admissionFuel = (members: number): number => {
      const log = authorityLog(`fuel:${members}`)
      for (let i = 0; i < members; i += 25) {
        const batch = Array.from({ length: Math.min(25, members - i) }, (_, k) => ({
          relation: 'admit' as const,
          principalHex: deviceHex(`fuel:${members}:${i + k}`),
          role: 'writer' as const,
        }))
        expect(log.submit(batch).ok).toBe(true)
      }
      const res = log.submit([{ relation: 'admit', principalHex: deviceHex(`fuel:${members}:new`), role: 'writer' }])
      expect(res.ok).toBe(true)
      return res.ok ? res.evaluation.totalFuel : -1
    }
    const small = admissionFuel(10)
    expect(small).toBeGreaterThan(0)
    expect(admissionFuel(60)).toBe(small)
    expect(admissionFuel(200)).toBe(small)
  })
})
