/**
 * Layer 3: a participant's authority view (`LogAuthorityView`) answers every height from folded
 * states it keeps (sparse checkpoints and a few recently folded states). Whatever order facts
 * arrive in (late, out of height order, in batches) and whatever heights are asked in between
 * (a command's linked height, then the latest, as a domain fold asks), every answer must equal a
 * fresh view's fold of the same settled facts.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  LogAuthorityView,
  createAuthorityFact,
  createLogIdentity,
  type AuthorityAssertion,
  type AuthorityGenesis,
  type AuthorityRole,
  type AuthorityViewEntry,
} from '@chronolog/peer-session'

const owner = createLogIdentity({ accountId: 'acct:owner' })
const issuer = createLogIdentity()
const genesis: AuthorityGenesis = {
  logId: bytesToHex(sha256Sync(utf8('authority-view-cache'))),
  creatorPublicKeyHex: owner.publicKeyHex,
  creatorAccountId: 'acct:owner',
  admissionPreset: 'attestedAdmission',
  trustedIssuers: [issuer.publicKeyHex],
  defaultSelfAdmitRole: 'writer',
  openRoles: ['writer', 'reader'],
  maxAttestationSkewMs: 300_000,
}

/** A device key as long as an ML-DSA-65 one (1952 bytes, 3904 hex). */
function deviceHex(seed: number): string {
  let hex = ''
  for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`view-cache:${seed}:${k}`)))
  return hex
}
const DEVICES = Array.from({ length: 6 }, (_, i) => deviceHex(i))

type Change = { readonly kind: 'admit'; readonly device: number; readonly role: AuthorityRole } | { readonly kind: 'revoke'; readonly device: number }
const arbChange: fc.Arbitrary<Change> = fc.oneof(
  fc.record({ kind: fc.constant('admit' as const), device: fc.integer({ min: 0, max: DEVICES.length - 1 }), role: fc.constantFrom<AuthorityRole>('admin', 'writer', 'reader') }),
  fc.record({ kind: fc.constant('revoke' as const), device: fc.integer({ min: 0, max: DEVICES.length - 1 }) }),
)

/** Signed once per change list: the settled entries at increasing heights (some heights skipped). */
function settledEntries(changes: readonly Change[], gaps: readonly number[]): AuthorityViewEntry[] {
  let height = 0
  return changes.map((change, i) => {
    height += 1 + (gaps[i % gaps.length] ?? 0)
    const timeMs = 1_000 + i
    const assertion: AuthorityAssertion = change.kind === 'admit'
      ? { relation: 'admit', principalHex: DEVICES[change.device]!, role: change.role }
      : { relation: 'revoke_device', principalHex: DEVICES[change.device]! }
    const fact = createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: timeMs, assertions: [assertion] })
    return { height, epoch: 1, timeMs, fact, factId: `${String(i).padStart(4, '0')}-${height}` }
  })
}

/** What a height's answer says: the height, roles, revocations, refusals and capabilities. */
function answer(view: LogAuthorityView, height: number) {
  const at = view.at(height)
  return {
    height: at.height,
    roles: [...at.registers.roles].sort(),
    revoked: [...at.registers.revoked].sort(),
    grants: view.grants(height),
    can: DEVICES.map(d => view.can(d, 'write', genesis.logId, height)),
  }
}

describe('LogAuthorityView: kept folded states never change an answer', () => {
  it('every answer equals a fresh fold, under any arrival order and any sequence of asked heights', () => {
    fc.assert(
      fc.property(
        fc.array(arbChange, { minLength: 1, maxLength: 40 }),
        fc.array(fc.integer({ min: 0, max: 3 }), { minLength: 1, maxLength: 8 }),
        fc.array(fc.oneof(
          fc.record({ kind: fc.constant('ingest' as const), take: fc.integer({ min: 1, max: 12 }), shuffle: fc.boolean(), later: fc.boolean() }),
          fc.record({ kind: fc.constant('ask' as const), at: fc.oneof(fc.integer({ min: 0, max: 200 }), fc.constant(Number.MAX_SAFE_INTEGER)) }),
        ), { minLength: 1, maxLength: 60 }),
        (changes, gaps, steps) => {
          const entries = settledEntries(changes, gaps)
          const view = new LogAuthorityView({ logId: genesis.logId, genesisAt: () => genesis })
          // Entries arrive in batches, sometimes reversed (a later page before an earlier one)
          const pending = [...entries].reverse()
          const ingested: AuthorityViewEntry[] = []
          for (const step of [...steps, { kind: 'ingest' as const, take: entries.length, shuffle: false }, { kind: 'ask' as const, at: Number.MAX_SAFE_INTEGER }]) {
            if (step.kind === 'ingest') {
              // A later page may come before an earlier one
              const batch = 'later' in step && step.later ? pending.splice(0, step.take) : pending.splice(-step.take)
              const ordered = step.shuffle ? batch : [...batch].reverse()
              view.ingest(ordered)
              ingested.push(...ordered)
              continue
            }
            const fresh = new LogAuthorityView({ logId: genesis.logId, genesisAt: () => genesis })
            fresh.ingest(ingested)
            expect(answer(view, step.at)).toEqual(answer(fresh, step.at))
            // Refusals are recorded as heights are folded: after the latest, both folded everything
            if (step.at === Number.MAX_SAFE_INTEGER) expect(view.diverged.map(d => d.factId).sort()).toEqual(fresh.diverged.map(d => d.factId).sort())
          }
        },
      ),
      { numRuns: 60 },
    )
  }, 300_000)
})
