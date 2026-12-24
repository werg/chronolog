import { give } from './entries.fixture.js'
import { bytesToHex, perfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import type { SettlementPolicy } from './log-anchors.js'
import { verifierProgramsSettled } from './finality-runtime.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import type { DomainOptions } from './log-session-types.js'

/**
 * The finality budget (docs/SOVEREIGN_DOMAINS.md §9): what verifier calls a reference workload
 * costs. A write costs no call (no vote can list it yet); each vote is one call.
 */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
// Each vote here closes a little more time (`roundMs`): votes that say nothing new are not given at all
const SLACK = 1_000
const POLICY = { signers: { roles: ['owner', 'admin'] }, slackMs: SLACK, intervalMs: 0, roundMs: 1 } as const satisfies SettlementPolicy
/** The authority domain signs rarely: within the measured windows only the application domain's votes count. */
const AUTHORITY_POLICY = { ...POLICY, intervalMs: 600_000 } as const satisfies SettlementPolicy
const COUNTERS = ['finality.verifierCalls', 'finality.evaluations', 'finality.jetHits', 'finality.fuel', 'finality.violations', 'programs.loads'] as const

function delta<T>(fn: () => Promise<T>): Promise<{ value: T; counts: Record<(typeof COUNTERS)[number], number> }> {
  const before = perfCounters()
  return fn().then(value => {
    const after = perfCounters()
    return { value, counts: Object.fromEntries(COUNTERS.map(k => [k, (after[k] ?? 0) - (before[k] ?? 0)])) as Record<(typeof COUNTERS)[number], number> }
  })
}

async function openLog(domains: readonly DomainOptions[]) {
  const clock = { t: 1_000_000 }
  const owner = createLogIdentity()
  const { genesis, entries: facts } = buildLogGenesis({ creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: AUTHORITY_POLICY, domains: domains.map(d => ({ finality: POLICY, ...d })) })
  const session = new LogSession({
    logId: genesis.logId, genesis, identity: owner, domains: genesis.domains, programs: [LIST],
    initialBindings: genesis.domains.map(d => ({ domain: d.domain, topic: d.topics[0]!, programHash: LIST.hash, initialState: [] })),
    now: () => clock.t,
  })
  await give(session, 'authority', facts)
  // The authority domain's genesis facts final first (a vote listing them, one past their window)
  clock.t += 1
  await session.authorCommand({ domain: 'notes', topic: 'notes', command: 'add', input: 'first' })
  await session.publishVotes()
  clock.t += AUTHORITY_POLICY.intervalMs + 1
  await session.publishVotes()
  expect(session.finality('authority').finalThroughMs).not.toBeNull()
  // The anchor-quorum program compiles in the background from the first binding on (the jet answers meanwhile)
  await verifierProgramsSettled()
  return { clock, session }
}

describe('the finality budget', () => {
  it('1,000 writes and 20 votes: no call on write, one call per vote, at most one evaluation each', async () => {
    const opened = await delta(() => openLog([{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }]))
    const { clock, session } = opened.value
    // The program compiled once, in the background, while the jet answered
    expect(opened.counts['programs.loads']).toBe(1)

    const writes = await delta(async () => {
      for (let i = 0; i < 1_000; i++) {
        clock.t += 1
        await session.authorCommand({ domain: 'notes', topic: 'notes', command: 'add', input: i })
      }
    })
    expect(writes.counts).toMatchObject({ 'finality.verifierCalls': 0, 'finality.evaluations': 0, 'finality.violations': 0, 'programs.loads': 0 })

    // 20 votes of the notes domain: the first lists the 1,000 writes, the last closes their windows
    const votes = await delta(async () => {
      let notes = 0, other = 0
      for (let i = 0; i < 20; i++) {
        clock.t += i === 19 ? SLACK : 10
        for (const s of await session.publishVotes()) {
          if (s.domain === 'notes') notes++
          else other++
        }
      }
      return { notes, other }
    })
    expect(votes.value).toEqual({ notes: 20, other: 0 })
    expect(votes.counts['finality.verifierCalls']).toBe(20)
    expect(votes.counts['finality.evaluations']).toBeLessThanOrEqual(20)
    expect(votes.counts['finality.jetHits']).toBe(20)
    expect(votes.counts['finality.violations']).toBe(0)
    // The jet answered: no program was compiled, no fuel burnt
    expect(votes.counts['programs.loads']).toBe(0)
    expect(votes.counts['finality.fuel']).toBe(0)
    // The notes signers (roles) are known only through the authority domain's cut (§7): the writes
    // are decided, and final, once its next vote passes them
    expect(session.finality('notes').finalCount).toBe(1)
    clock.t += AUTHORITY_POLICY.intervalMs
    await session.publishVotes()
    expect(session.finality('notes').finalCount).toBe(1_001)
    expect([...session.finalityRecord('notes').decisions.values()].filter(d => d === 'accepted')).toHaveLength(1_001)
  }, 120_000)
})
