/**
 * Layer 3: what a log keeps about rights from one entry to the next answers as what is made from its registers alone, after every random admission, removal, change of a role and
 * sign-in. And one more member costs what they change: nobody else's rows are read for it.
 */
import { ACCOUNTS, ANYONE } from '@chronolog/authority'
import { RIGHTS_REF, rightsWork } from '@chronolog/authority/rights'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { SIGN_INS, genesisSigners, QUICKJS_INTERPRETER_REF, STANDARD_WORDS_REF, AuthorityRegisters, applyAuthorityEntry, authorityStateOf, capsOf, createAuthorityEntry, createLogIdentity, deviceSubjectOf, type AuthorityAssertion, type AuthorityGenesis, type LogPrincipalIdentity, signJoinAttestation } from '@chronolog/peer-session'
import { admitAs } from '../../peer-session/src/authority-page.fixture.js'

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
    words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
    groups: SIGN_INS,
    powers: [{ who: 'acct:acct:owner', may: ['*'], at: '/' }, { who: deviceSubjectOf(issuer.publicKeyHex), may: ['vouch'], at: '/' }, { who: ACCOUNTS, may: ['role:writer'], at: '/' }],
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
    return submit([{ relation: 'join', attestation: { accountId, issuerHex: issuer.publicKeyHex, issuedAtMs, expiresAtMs: body.expiresAtMs, signatureHex: signJoinAttestation(issuer.signingSeed, body) } }], device)
  }
  /** Set what account `accountId` was given on the page: `role` in the place of all that it has there by name (null: nothing). */
  const accountRole = (accountId: string, role: string | null) => {
    const subject = `acct:${accountId}`
    const held = regs.powersOf(subject).filter(power => power.at === '/' && power.from === undefined), has = (power: typeof held[number]) => power.may.join() === `role:${role}`
    const assertions: AuthorityAssertion[] = [
      ...held.filter(power => !has(power)).map(({ id }) => ({ relation: 'end' as const, id })),
      ...(role !== null && !held.some(has) ? [{ relation: 'power' as const, who: subject, may: [`role:${role}`], at: '/' }] : []),
    ]
    return assertions.length > 0 ? submit(assertions) : null
  }
  return { genesis, submit, join, accountRole, regs: () => regs, now: () => t }
}

/** What somebody lends, from what they have: accounts by their number, and the page or a topic. */
type Step =
  | { readonly kind: 'lend'; readonly joiner: number; readonly to: number; readonly words: readonly string[]; readonly at: '/' | 'notes'; readonly from: boolean }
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
  fc.record({
    kind: fc.constant('lend' as const), joiner: fc.integer({ min: 0, max: 2 }), to: fc.integer({ min: 0, max: 3 }),
    words: fc.subarray(['admit', 'read', 'write'], { minLength: 1 }), at: fc.constantFrom('/' as const, 'notes' as const), from: fc.boolean(),
  }),
  fc.record({ kind: fc.constant('join' as const), joiner: fc.integer({ min: 0, max: 2 }), account: fc.integer({ min: 0, max: 3 }) }),
)

/** Eight who lend to the next one each: as many loans as a line has. */
const LINE = Array.from({ length: 8 }, () => createLogIdentity())
/** The id of a key that nobody signs by. */
const sha256Key = (seed: string): string => bytesToHex(sha256Sync(utf8(seed)))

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
          } else if (step.kind === 'lend') {
            // By a power of theirs, or from whatever they have. What they lack is refused
            const by = JOINERS[step.joiner]!, theirs = log.regs().powersOf(`acct:${log.regs().accounts.get(by.id) ?? ''}`)
            log.submit([{ relation: 'power', who: `acct:acct:${step.to}`, may: step.words, at: step.at, from: step.from ? theirs[0]?.id ?? 'me' : 'me' }], by)
          } else if (step.kind === 'admit') {
            log.submit(admitAs(DEVICES[step.device]!, step.role, step.account !== null ? `acct:${step.account}` : undefined))
          } else if (step.kind === 'revoke') {
            log.submit([{ relation: 'revoke_device', principalHex: DEVICES[step.device]! }])
          } else {
            log.accountRole(`acct:${step.account}`, step.role)
          }
          const kept = authorityStateOf(log.genesis, log.regs()), made = authorityStateOf(log.genesis, AuthorityRegisters.fromRecord(log.regs().toRecord()))
          for (const who of [...DEVICES.map(deviceSubjectOf), ...JOINERS.map(j => deviceSubjectOf(j.publicKeyHex)), 'acct:acct:0', 'acct:acct:1', 'acct:acct:2', 'acct:acct:3', ACCOUNTS, ANYONE]) for (const target of ['page', 'topic:notes', 'keys:default']) {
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
      return [admitAs(deviceHex(`reads:${members}:new`), 'writer'), [{ relation: 'power' as const, who: 'grp:crew', may: ['role:writer'], at: '/' }]].map(says => {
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

  it('reads as many rows for a loan at the end of a line, whatever the membership: 10,000 people, and eight loans', () => {
    /** Somebody lends somebody else what came to them over seven others, all of whom may let people in. */
    const reads = (members: number): number => {
      const log = authorityLog(`line:${members}`), line = [...LINE, deviceHex(`line:${members}:last`)], key = (i: number) => (typeof line[i] === 'string' ? line[i] : line[i]!.publicKeyHex)
      for (let i = 0; i < members; i += 100) {
        expect(log.submit(Array.from({ length: Math.min(100, members - i) }, (_, k) => admitAs(sha256Key(`line:${i + k}`), 'writer')).flat()).ok).toBe(true)
      }
      for (const [i] of line.entries()) expect(log.submit(admitAs(key(i), null, `line-${i}`)).ok).toBe(true)
      expect(log.submit([{ relation: 'power', who: 'acct:line-0', may: ['admit', 'write'], at: 'notes' }]).ok).toBe(true)
      for (const [i, by] of LINE.entries()) {
        const before = rightsWork.reads
        expect(log.submit([{ relation: 'power', who: `acct:line-${i + 1}`, may: ['admit', 'write'], at: 'notes', from: 'me' }], by).ok).toBe(true)
        if (i === LINE.length - 1) {
          const cost = rightsWork.reads - before, last = deviceSubjectOf(key(line.length - 1))
          expect(capsOf(authorityStateOf(log.genesis, log.regs()), last, 'topic:notes', log.now())).toContain('admit')
          return cost
        }
      }
      throw new Error('unreachable')
    }
    const small = reads(100)
    expect(small).toBeGreaterThan(0)
    expect(reads(10_000)).toBe(small)
  }, 300_000)
})
