import { beforeAll, describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  LogAuthorityView,
  authorityRoot,
  createAuthorityEntry,
  createLogIdentity,
  type AuthorityAssertion,
  type DomainLogGenesis,
  createLog,
  LogService,
  admitAs,
} from '@chronolog/peer-session'
import type { LogEntry } from '@chronolog/kernel'

const owner = createLogIdentity()
const issuer = createLogIdentity()
let genesis: DomainLogGenesis
beforeAll(async () => {
  genesis = await createLog(new LogService({ identity: issuer }), { creator: owner, creatorAccountId: 'acct:owner', trustedIssuers: [issuer.publicKeyHex] })
})

/** A device key as long as an ML-DSA-65 one (1952 bytes, 3904 hex). */
function deviceHex(seed: number): string {
  let hex = ''
  for (let k = 0; k < 61; k++) hex += bytesToHex(sha256Sync(utf8(`view-cache:${seed}:${k}`)))
  return hex
}
const DEVICES = Array.from({ length: 6 }, (_, i) => deviceHex(i))

type Change = { readonly kind: 'admit'; readonly device: number; readonly role: string } | { readonly kind: 'revoke'; readonly device: number }
  | { readonly kind: 'right'; readonly say: AuthorityAssertion }
const PEOPLE = ['acct:ann', 'acct:ben', 'grp:choir', 'acct:job-1']
const arbRight: fc.Arbitrary<AuthorityAssertion> = fc.oneof(
  fc.record({ relation: fc.constantFrom('grant' as const, 'revoke_grant' as const), subject: fc.constantFrom(...PEOPLE), role: fc.constantFrom('writer', 'reader'), target: fc.constant('page') }),
  fc.record({ relation: fc.constant('group_member' as const), group: fc.constant('grp:choir'), member: fc.constantFrom('acct:ann', 'acct:ben', 'acct:job-1'), remove: fc.boolean() }).map(({ remove, ...a }) => ({ ...a, ...(remove ? { remove } : {}) })),
  fc.record({ relation: fc.constant('audience' as const), name: fc.constantFrom('readers', 'writers'), caps: fc.constantFrom(['read'], ['write'], null) }).map(({ caps, ...a }) => ({ ...a, question: caps === null ? null : { caps, target: 'page' } })),
  fc.record({ relation: fc.constant('admit' as const), principalHex: fc.integer({ min: 0, max: 5 }).map(n => deviceHex(n)), accountId: fc.constantFrom('ann', 'ben') }),
  fc.record({ relation: fc.constant('admit' as const), principalHex: fc.integer({ min: 0, max: 5 }).map(n => deviceHex(n)), worksFor: fc.constantFrom('ann', 'ben') }),
  fc.record({ relation: fc.constant('responsible' as const), job: fc.constant('job-1'), person: fc.constantFrom('ann', 'ben') }),
  fc.record({ relation: fc.constant('remove_person' as const), accountId: fc.constantFrom('ann', 'ben') }),
  fc.record({ relation: fc.constant('ban' as const), subject: fc.constantFrom('acct:ann', 'acct:ben'), banned: fc.boolean() }),
)
const arbChange: fc.Arbitrary<Change> = fc.oneof(
  fc.record({ kind: fc.constant('admit' as const), device: fc.integer({ min: 0, max: DEVICES.length - 1 }), role: fc.constantFrom('admin', 'writer', 'reader') }),
  fc.record({ kind: fc.constant('revoke' as const), device: fc.integer({ min: 0, max: DEVICES.length - 1 }) }),
  fc.record({ kind: fc.constant('right' as const), say: arbRight }),
)

/** Signed authority facts, authored at times with ties and gaps. */
function authoredFacts(changes: readonly Change[], gaps: readonly number[]): LogEntry[] {
  let timeMs = 0
  return changes.map((change, i) => {
    timeMs += gaps[i % gaps.length] ?? 0
    const assertions: AuthorityAssertion[] = change.kind === 'admit'
      ? admitAs(DEVICES[change.device]!, change.role)
      : change.kind === 'right' ? [change.say] : [{ relation: 'revoke_device', principalHex: DEVICES[change.device]! }]
    return createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: timeMs, assertions }).said
  })
}

function answer(view: LogAuthorityView, timeMs: number) {
  const at = view.atTime(timeMs), rights = view.whoMay(timeMs)
  return {
    // Rights, seats and audiences are all in it
    root: authorityRoot(at.registers),
    timeMs: at.timeMs,
    devices: [...at.registers.devices.keys()].sort(),
    grantRows: [...at.registers.grants.keys()].sort(),
    revoked: [...at.registers.revoked].sort(),
    words: view.members(timeMs).map(who => [who, rights.words(who, 'page')]),
    can: DEVICES.map(d => view.can(d, 'write', genesis.logId, timeMs)),
  }
}

/** One of each kind that the log takes, so that no run goes without them. */
const right = (say: AuthorityAssertion): Change => ({ kind: 'right', say })
const EACH: readonly Change[] = [
  right({ relation: 'admit', principalHex: deviceHex(0), accountId: 'ann' }), right({ relation: 'admit', principalHex: deviceHex(1), accountId: 'ben' }),
  right({ relation: 'admit', principalHex: deviceHex(2), worksFor: 'ann' }), right({ relation: 'responsible', job: 'job-1', person: 'ann' }),
  right({ relation: 'group_member', group: 'grp:choir', member: 'acct:ann' }), right({ relation: 'audience', name: 'writers', question: { caps: ['write'], target: 'page' } }),
  right({ relation: 'remove_person', accountId: 'ben' }),
]
/** What of these facts the log takes, by its rows. */
const kinds = new Set<string>()

describe('LogAuthorityView: kept folded states never change an answer', () => {
  it('every answer equals a fresh fold, under any arrival order and any sequence of requested times', async () => {
    await fc.assert(
      fc.asyncProperty(
        fc.array(arbChange, { minLength: 1, maxLength: 40 }),
        fc.array(fc.integer({ min: 0, max: 3 }), { minLength: 1, maxLength: 8 }),
        fc.array(fc.oneof(
          fc.record({ kind: fc.constant('ingest' as const), take: fc.integer({ min: 1, max: 12 }), shuffle: fc.boolean(), later: fc.boolean() }),
          fc.record({ kind: fc.constant('ask' as const), at: fc.oneof(fc.integer({ min: 0, max: 200 }), fc.constant(Number.MAX_SAFE_INTEGER)) }),
        ), { minLength: 1, maxLength: 60 }),
        async (changes, gaps, steps) => {
          const entries = authoredFacts(changes, gaps)
          const view = new LogAuthorityView(genesis)
          // Entries arrive in batches, sometimes reversed (a later page before an earlier one)
          const pending = [...entries].reverse()
          const ingested: LogEntry[] = []
          for (const step of [...steps, { kind: 'ingest' as const, take: entries.length, shuffle: false }, { kind: 'ask' as const, at: Number.MAX_SAFE_INTEGER }]) {
            if (step.kind === 'ingest') {
              // A later page may come before an earlier one
              const batch = 'later' in step && step.later ? pending.splice(0, step.take) : pending.splice(-step.take)
              const ordered = step.shuffle ? batch : [...batch].reverse()
              view.ingest(ordered)
              ingested.push(...ordered)
              continue
            }
            const fresh = new LogAuthorityView(genesis)
            // The cold oracle receives everything held so far in one batch.
            fresh.ingest([...ingested])
            const { registers } = fresh.atTime(step.at)
            if (registers.worksFor.has('acct:job-1')) kinds.add('job')
            if ([...registers.worksFor.keys()].some(k => k.startsWith('pid:'))) kinds.add('limited key')
            if (registers.audiences.has('writers')) kinds.add('audience')
            if (registers.groupMembers.size > 0) kinds.add('group')
            if (registers.removedPeople.size > 0) kinds.add('removed')
            expect(answer(view, step.at)).toEqual(answer(fresh, step.at))
          }
        },
      ),
      { numRuns: 60, examples: [[[...EACH], [1], []]] },
    )
    expect([...kinds].sort()).toEqual(['audience', 'group', 'job', 'limited key', 'removed'])
  }, 300_000)
})
