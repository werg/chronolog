import { beforeAll, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  LogAuthorityView,
  createAuthorityFact,
  createLogIdentity,
  type AuthorityAssertion,
  type DomainLogGenesis,
  createLog,
  LogService,
  computeFactId,
  signNotaryReceipt,
  type AuthorityRole,
  type StoredLogEntry,
} from '@chronolog/peer-session'

const owner = createLogIdentity({ accountId: 'acct:owner' })
const issuer = createLogIdentity()
const notary = createLogIdentity()
let genesis: DomainLogGenesis
beforeAll(async () => {
  genesis = await createLog(new LogService({ identity: notary }), { creator: owner, trustedIssuers: [issuer.publicKeyHex] })
})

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

/** Authority facts with real receipts, including equal times and gaps. */
function settledEntries(changes: readonly Change[], gaps: readonly number[]): StoredLogEntry[] {
  let timeMs = 0
  return changes.map((change, i) => {
    timeMs += gaps[i % gaps.length] ?? 0
    const assertion: AuthorityAssertion = change.kind === 'admit'
      ? { relation: 'admit', principalHex: DEVICES[change.device]!, role: change.role }
      : { relation: 'revoke_device', principalHex: DEVICES[change.device]! }
    const fact = createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: i, assertions: [assertion] })
    const factId = computeFactId(fact), domain = 'authority'
    const receipt = signNotaryReceipt(notary, { domain, logId: genesis.logId, factId, receivedAtMs: timeMs })
    return { publicFact: fact, domain, label: 'public', authorTime: i, factId, receipt }
  })
}

function answer(view: LogAuthorityView, timeMs: number) {
  const at = view.atTime(timeMs)
  return {
    timeMs: at.timeMs,
    roles: [...at.registers.roles].sort(),
    revoked: [...at.registers.revoked].sort(),
    grants: view.grants(timeMs),
    can: DEVICES.map(d => view.can(d, 'write', genesis.logId, timeMs)),
  }
}

describe('LogAuthorityView: kept folded states never change an answer', () => {
  it('every answer equals a fresh fold, under any arrival order and any sequence of requested times', () => {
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
          const view = new LogAuthorityView(genesis)
          // Entries arrive in batches, sometimes reversed (a later page before an earlier one)
          const pending = [...entries].reverse()
          const ingested: StoredLogEntry[] = []
          for (const step of [...steps, { kind: 'ingest' as const, take: entries.length, shuffle: false }, { kind: 'ask' as const, at: Number.MAX_SAFE_INTEGER }]) {
            if (step.kind === 'ingest') {
              // A later page may come before an earlier one
              const batch = 'later' in step && step.later ? pending.splice(0, step.take) : pending.splice(-step.take)
              const ordered = step.shuffle ? batch : [...batch].reverse()
              view.ingestReceipted(ordered)
              ingested.push(...ordered)
              continue
            }
            const fresh = new LogAuthorityView(genesis)
            // The cold oracle always receives the canonical order, independent of delivery.
            fresh.ingestReceipted([...ingested].sort((a, b) => a.receipt.receivedAtMs - b.receipt.receivedAtMs || a.factId.localeCompare(b.factId)))
            expect(answer(view, step.at)).toEqual(answer(fresh, step.at))
          }
        },
      ),
      { numRuns: 60 },
    )
  }, 300_000)
})
