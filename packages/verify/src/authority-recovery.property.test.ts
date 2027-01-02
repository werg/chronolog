import { RIGHTS_REF } from '@chronolog/authority/rights'
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { combineShares } from '@chronolog/crypto/shamir'
import { encodeKernelCbor, type LogEntry } from '@chronolog/kernel'
import {
  genesisSigners,
  QUICKJS_INTERPRETER_REF,
  STANDARD_WORDS_REF,
  AuthorityRegisters,
  applyAuthorityEntry,
  authorityStateOf,
  capsOf,
  deviceSubjectOf,
  createAuthorityEntry,
  createLogIdentity,
  capable,
  groupAdmits,
  replayAuthority,
  signJoinAttestation,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type LogGuardiansConfig,
  type LogPrincipalIdentity,
} from '@chronolog/peer-session'
import { createGuardians, deriveRecoveryKeyring, openRecoveryShare } from '@chronolog/peer-session/entrance'
import { loan } from '../../peer-session/src/authority-page.fixture.js'
import { onlyHere, ruleStatement } from '../../peer-session/src/log-session-rules.js'

const LOG = 'c'.repeat(64)
/** A key group only a named group (`grp:ops`, empty here) is granted: below its cut, only governors read it. */
const OPS = 'f'.repeat(64)

// Keys are slow to make: one pool for every run
const owner = createLogIdentity()
const stranger = createLogIdentity()
const issuer = createLogIdentity()
const guardianKeys = Array.from({ length: 4 }, () => createLogIdentity())
const devices = Array.from({ length: 2 }, () => createLogIdentity())
const hex = (b: Uint8Array) => Buffer.from(b).toString('hex')

/** Three guardian sets (the third drops g2 and adds g3), each with the keyring its shares rebuild. */
async function guardianSets(): Promise<{ readonly config: LogGuardiansConfig; readonly keyring: LogPrincipalIdentity }[]> {
  const specs = [
    { members: [0, 1, 2], threshold: 2, delayMs: 0 },
    { members: [0, 1, 2], threshold: 3, delayMs: 1_000 },
    { members: [0, 1, 3], threshold: 2, delayMs: 500 },
  ]
  const out = []
  for (const s of specs) {
    const config = await createGuardians({
      logId: LOG, guardians: s.members.map(i => ({ publicKeyHex: guardianKeys[i]!.publicKeyHex, wrapPublicKey: guardianKeys[i]!.wrapPublicKey })),
      threshold: s.threshold, delayMs: s.delayMs,
    })
    // The guardians together rebuild the secret (as colluding guardians could, off-log)
    const shares = []
    for (const g of config.guardians) {
      const key = guardianKeys.find(k => k.id === g.principalHex)!
      shares.push({ index: g.shareIndex, bytes: await openRecoveryShare({ logId: LOG, keyringHex: config.keyringHex, shareIndex: g.shareIndex, sealed: g.sealedShare, recipient: key }) })
    }
    const keyring = deriveRecoveryKeyring(combineShares(shares.slice(0, s.threshold)), LOG)
    expect(keyring.id).toBe(config.keyringHex)
    out.push({ config, keyring })
  }
  return out
}

type Step =
  | { readonly kind: 'tick'; readonly dt: number }
  | { readonly kind: 'request'; readonly device: number; readonly signIn: 'acct:owner' | 'acct:eve' | null }
  | { readonly kind: 'share'; readonly guardian: number; readonly device: number }
  | { readonly kind: 'cancel'; readonly by: 'owner' | 'device' | 'stranger'; readonly device: number }
  | { readonly kind: 'replace'; readonly set: number | null }
  | { readonly kind: 'recover'; readonly set: number | 'current'; readonly device: number }

// Mostly one device, and guardians of the first sets, so that recoveries do happen
const device = fc.constantFrom(0, 0, 0, 1)
const step: fc.Arbitrary<Step> = fc.oneof(
  { arbitrary: fc.record({ kind: fc.constant('tick' as const), dt: fc.constantFrom(0, 400, 1_200) }), weight: 2 },
  { arbitrary: fc.record({ kind: fc.constant('request' as const), device, signIn: fc.constantFrom('acct:owner' as const, 'acct:owner' as const, 'acct:eve' as const, null) }), weight: 2 },
  { arbitrary: fc.record({ kind: fc.constant('share' as const), guardian: fc.constantFrom(0, 1, 2, 0, 1, 2, 3, 4), device }), weight: 5 },
  { arbitrary: fc.record({ kind: fc.constant('cancel' as const), by: fc.constantFrom('owner' as const, 'device' as const, 'stranger' as const), device }), weight: 1 },
  { arbitrary: fc.record({ kind: fc.constant('replace' as const), set: fc.option(fc.nat({ max: 2 }), { nil: null, freq: 4 }) }), weight: 1 },
  { arbitrary: fc.record({ kind: fc.constant('recover' as const), set: fc.oneof(fc.constant('current' as const), fc.nat({ max: 2 })), device }), weight: 3 },
)

/**
 * Layer 3: guardian recovery against a reference model. Under random requests (signed in as the
 * guardians' account, another account, or none, with and without an account on the guardians), shares (from current,
 * removed and non-guardians), cancels, guardian replacements, time steps and recover attempts signed
 * by the current or a retired keyring (whose secret colluding guardians hold), the authority recovers
 * a device exactly when its uncancelled request holds shares of at least the threshold of the current
 * guardians, answered after the delay, and the current keyring signs it; every other fact is refused
 * with the model's code and changes nothing. A recovered device takes the guarded identity (the
 * owner's account, or the owner key's powers when it has none): it governs the page and reads its
 * restricted key group. What the owner's account lent stands through all of it. The current keyring reads the page and governs nothing, retired keyrings are
 * removed and hold nothing, guardians hold nothing, and replay reaches the same registers.
 */
describe('guardian recovery (Layer 3)', () => {
  it('recovers exactly at threshold shares of the current set, after the delay, never after cancel or by a retired keyring', async () => {
    const sets = await guardianSets()
    const sealedShare = sets[0]!.config.guardians[0]!.sealedShare
    let recoveries = 0
    await fc.assert(fc.asyncProperty(fc.boolean(), fc.array(step, { minLength: 8, maxLength: 24 }), async (withAccount, steps) => {
      await new Promise(resolve => { setImmediate(resolve) })
      // With an account, the owner's guardians recover it: only a device signed in as it asks
      const genesis: AuthorityGenesis = {
        logId: LOG, creator: owner.id, signers: genesisSigners(owner.publicKeyHex), ...(withAccount ? { creatorAccountId: 'acct:owner' } : {}),
        rights: RIGHTS_REF, words: STANDARD_WORDS_REF, interpreter: QUICKJS_INTERPRETER_REF,
        powers: [{ who: withAccount ? 'acct:acct:owner' : deviceSubjectOf(owner.publicKeyHex), may: ['*'], at: '/' }, { who: deviceSubjectOf(issuer.publicKeyHex), may: ['vouch'], at: '/' }],
        maxAttestationSkewMs: 300_000,
      }
      let regs = AuthorityRegisters.initial(genesis)
      const history: { entry: LogEntry; timeMs: number }[] = []
      let t = 1_000
      const submit = (author: LogPrincipalIdentity, assertions: AuthorityAssertion[]): string => {
        const fact = createAuthorityEntry({ logId: LOG, author, authorTimeMs: t, assertions })
        const before = regs
        const res = applyAuthorityEntry(genesis, regs, fact.said, t)
        if (!res.ok) {
          expect(regs).toBe(before)
          return res.code
        }
        regs = res.registers
        history.push({ entry: fact.said, timeMs: t })
        return 'ok'
      }
      // The model
      let current: number | null = 0
      // Who speaks for the guardians: the owner, and with no account whoever recovery moved the owner to
      let setter = owner
      const used = new Set<number>([0])
      const pending = new Map<number, { at: number; shares: Set<string> }>()
      const recovered = new Set<number>()
      expect(submit(owner, [{ relation: 'guardians', guardians: sets[0]!.config }])).toBe('ok')
      // A restricted key group: only what is given there counts, and that is given to a named group
      expect(submit(owner, [
        ruleStatement(onlyHere(`keys ${OPS}`)),
        { relation: 'power', who: 'grp:ops', may: ['role:reader'], at: `keys ${OPS}` },
      ])).toBe('ok')

      if (withAccount) expect(submit(owner, [loan('acct:helper', ['write'], 'topic:notes')])).toBe('ok')

      // Every run starts with the first device asking
      for (const s of [{ kind: 'request', device: 0, signIn: 'acct:owner' } as const, ...steps]) {
        const cfg = current === null ? null : sets[current]!.config
        switch (s.kind) {
          case 'tick':
            t += s.dt
            break
          case 'request': {
            const d = devices[s.device]!
            const attestation = s.signIn === null ? undefined : {
              issuerHex: issuer.publicKeyHex, issuedAtMs: t, expiresAtMs: t + 60_000,
              signatureHex: signJoinAttestation(issuer.signingSeed, { logId: LOG, deviceHex: d.publicKeyHex, accountId: s.signIn, issuedAtMs: t, expiresAtMs: t + 60_000 }),
            }
            const got = submit(d, [{ relation: 'recovery_request', commitments: Array.from({ length: 16 }, () => '11'.repeat(32)), wrapKeyHex: hex(d.wrapPublicKey), ...(attestation !== undefined ? { attestation } : {}) }])
            if (cfg === null) { expect(got).toBe('AUTHORITY_RECOVERY_NOT_SET'); break }
            // A recovered device holds the setter's account, so the log knows it as that account
            if (withAccount && s.signIn !== 'acct:owner' && !recovered.has(s.device)) { expect(got).toBe('AUTHORITY_RECOVERY_ACCOUNT'); break }
            expect(got).toBe('ok')
            if (!pending.has(s.device)) pending.set(s.device, { at: t, shares: new Set() })
            break
          }
          case 'share': {
            const g = s.guardian === guardianKeys.length ? stranger : guardianKeys[s.guardian]!
            const got = submit(g, [{ relation: 'recovery_share', principalHex: devices[s.device]!.id, sealedShare }])
            const p = pending.get(s.device)
            const expected = cfg === null ? 'AUTHORITY_RECOVERY_NOT_SET'
              : !cfg.guardians.some(x => x.principalHex === g.id) ? 'AUTHORITY_RECOVERY_NOT_GUARDIAN'
              : p === undefined ? 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN'
              : t < p.at + cfg.delayMs ? 'AUTHORITY_RECOVERY_DELAY'
              : 'ok'
            expect(got).toBe(expected)
            if (expected === 'ok') p!.shares.add(g.id)
            break
          }
          case 'cancel': {
            const by = s.by === 'owner' ? setter : s.by === 'device' ? devices[s.device]! : stranger
            const got = submit(by, [{ relation: 'cancel_recovery', principalHex: devices[s.device]!.id }])
            const expected = !pending.has(s.device) ? 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN' : s.by === 'stranger' ? 'AUTHORITY_UNAUTHORIZED' : 'ok'
            expect(got).toBe(expected)
            if (expected === 'ok') pending.delete(s.device)
            break
          }
          case 'replace': {
            const got = submit(setter, [{ relation: 'guardians', guardians: s.set === null ? null : sets[s.set]!.config }])
            // A keyring is a fresh key: a set used before (its keyring retired, or current) is refused
            const expected = s.set !== null && used.has(s.set) ? 'AUTHORITY_MALFORMED' : 'ok'
            expect(got).toBe(expected)
            if (expected !== 'ok') break
            if (current !== null) expect(regs.revoked.has(sets[current]!.keyring.id)).toBe(true)
            current = s.set
            if (s.set !== null) used.add(s.set)
            pending.clear()
            break
          }
          case 'recover': {
            const set = s.set === 'current' ? (current ?? 0) : s.set
            const got = submit(sets[set]!.keyring, [{ relation: 'recover', principalHex: devices[s.device]!.id }])
            const p = pending.get(s.device)
            const counted = p === undefined || cfg === null ? 0 : cfg.guardians.filter(x => p.shares.has(x.principalHex)).length
            const expected = cfg === null ? 'AUTHORITY_RECOVERY_NOT_SET'
              : set !== current ? 'AUTHORITY_UNAUTHORIZED'
              : p === undefined ? 'AUTHORITY_RECOVERY_REQUEST_UNKNOWN'
              : t < p.at + cfg.delayMs ? 'AUTHORITY_RECOVERY_DELAY'
              : counted < cfg.threshold ? 'AUTHORITY_RECOVERY_BELOW_THRESHOLD'
              : 'ok'
            expect(got).toBe(expected)
            if (expected === 'ok') {
              pending.delete(s.device)
              // Without an account the identity is the key's powers, and it moves: whoever was recovered before holds it no more
              if (!withAccount) { recovered.clear(); setter = devices[s.device]! }
              recovered.add(s.device)
            }
            break
          }
        }
        // The registers hold the model's requests, and only shares of current guardians
        expect(new Set(regs.recoveryRequests.keys())).toEqual(new Set([...pending.keys()].map(i => devices[i]!.id)))
        for (const [i, p] of pending) expect(new Set(Object.keys(regs.recoveryRequests.get(devices[i]!.id)!.shares))).toEqual(p.shares)
      }
      recoveries += recovered.size
      // The current keyring reads the page (its keys are sealed to it) and governs nothing; a retired one holds nothing
      for (const [i, set] of sets.entries()) {
        const live = i === current
        expect(capable(genesis, regs, set.keyring.id, 'read', 'page', t)).toBe(live)
        expect(capable(genesis, regs, set.keyring.id, 'govern', 'page', t)).toBe(false)
        expect(regs.revoked.has(set.keyring.id)).toBe(used.has(i) && !live)
      }
      // Exactly the recovered devices hold the owner's identity (govern, and the restricted group as
      // its governor); guardians and devices that were not recovered hold nothing
      for (const [i, d] of devices.entries()) {
        expect(capable(genesis, regs, d.id, 'govern', 'page', t)).toBe(recovered.has(i))
        expect(capable(genesis, regs, d.id, 'read', 'page', t)).toBe(recovered.has(i))
        expect(groupAdmits(genesis, regs, OPS, d.id)).toBe(recovered.has(i))
        if (recovered.has(i) && withAccount) expect(regs.accounts.get(d.id)).toBe('acct:owner')
      }
      if (withAccount) expect(capsOf(authorityStateOf(genesis, regs), 'acct:helper', 'topic:notes', t)).toContain('write')
      for (const g of guardianKeys) expect(capable(genesis, regs, g.id, 'read', 'page', t)).toBe(false)
      const replayed = replayAuthority(genesis, history)
      expect(replayed.rejected).toBe(0)
      expect(encodeKernelCbor(replayed.registers.toRecord())).toEqual(encodeKernelCbor(regs.toRecord()))
    }), { numRuns: 60, examples: [
      // Recovered twice without an account: the second recovery takes the identity from the first
      [false, [{ kind: 'request', device: 1, signIn: 'acct:owner' }, { kind: 'share', guardian: 0, device: 1 }, { kind: 'share', guardian: 2, device: 1 }, { kind: 'recover', set: 0, device: 0 }, { kind: 'share', guardian: 2, device: 0 }, { kind: 'request', device: 0, signIn: 'acct:owner' }, { kind: 'share', guardian: 0, device: 0 }, { kind: 'recover', set: 'current', device: 1 }, { kind: 'recover', set: 0, device: 0 }, { kind: 'recover', set: 'current', device: 0 }, { kind: 'share', guardian: 0, device: 0 }]],
      // After recovery without an account, the new key says who the guardians are
      [false, [{ kind: 'share', guardian: 0, device: 0 }, { kind: 'share', guardian: 0, device: 0 }, { kind: 'tick', dt: 0 }, { kind: 'share', guardian: 2, device: 0 }, { kind: 'request', device: 0, signIn: 'acct:owner' }, { kind: 'recover', set: 'current', device: 0 }, { kind: 'replace', set: null }, { kind: 'share', guardian: 0, device: 0 }]],
    ] })
    // The runs did recover devices, not only refuse
    expect(recoveries).toBeGreaterThan(0)
  }, 300_000)
})
