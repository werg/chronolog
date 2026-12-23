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
 * costs. A write costs no call (no statement can list it yet); each statement is one call; a
 * domain whose binding names no verifier loads nothing and calls nothing.
 */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const SLACK = 1_000
const POLICY = { signers: { roles: ['owner', 'admin'] }, slackMs: SLACK, intervalMs: 0 } as const satisfies SettlementPolicy
/** The authority domain signs rarely: within the measured windows only the application domain's statements count. */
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
  // The authority domain's genesis facts final first (a statement listing them, one past their window)
  clock.t += 1
  await session.authorCommand({ domain: 'notes', topic: 'notes', command: 'add', input: 'first' })
  await session.publishAnchors()
  clock.t += AUTHORITY_POLICY.intervalMs + 1
  await session.publishAnchors()
  expect(session.finality('authority').finalThroughMs).not.toBeNull()
  // The anchor-quorum program compiles in the background from the first binding on (the jet answers meanwhile)
  await verifierProgramsSettled()
  return { clock, session }
}

describe('the finality budget', () => {
  it('1,000 writes and 20 statements: no call on write, one call per statement, at most one evaluation each', async () => {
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

    // 20 statements of the notes domain: the first lists the 1,000 writes, the last closes their windows
    const statements = await delta(async () => {
      let notes = 0, other = 0
      for (let i = 0; i < 20; i++) {
        clock.t += i === 19 ? SLACK : 10
        for (const s of await session.publishAnchors()) {
          if (s.domain === 'notes') notes++
          else other++
        }
      }
      return { notes, other }
    })
    expect(statements.value).toEqual({ notes: 20, other: 0 })
    expect(statements.counts['finality.verifierCalls']).toBe(20)
    expect(statements.counts['finality.evaluations']).toBeLessThanOrEqual(20)
    expect(statements.counts['finality.jetHits']).toBe(20)
    expect(statements.counts['finality.violations']).toBe(0)
    // The jet answered: no program was compiled, no fuel burnt
    expect(statements.counts['programs.loads']).toBe(0)
    expect(statements.counts['finality.fuel']).toBe(0)
    // The notes signers (roles) are known only through the authority domain's cut (§7): the writes
    // are decided, and final, once its next statement passes them
    expect(session.finality('notes').finalCount).toBe(1)
    clock.t += AUTHORITY_POLICY.intervalMs
    await session.publishAnchors()
    expect(session.finality('notes').finalCount).toBe(1_001)
    expect([...session.finalityRecord('notes').decisions.values()].filter(d => d === 'accepted')).toHaveLength(1_001)
  }, 120_000)

  it("a domain whose binding names no verifier loads nothing and calls nothing; the nearest bound domain does", async () => {
    const { clock, session } = await openLog([
      { domain: 'notes', isDefaultDomain: true, topics: ['notes'] },
      { domain: 'scratch', topics: ['list'], finality: 'none' },
    ])
    const none = await delta(async () => {
      for (let i = 0; i < 10; i++) {
        clock.t += SLACK
        await session.authorCommand({ domain: 'scratch', topic: 'list', command: 'add', input: i })
        await session.publishAnchors()
      }
    })
    expect(session.finality('scratch').finalThroughMs).toBeNull()
    expect(session.finalityRecord('scratch').segments.map(s => s.program)).toEqual(['none'])
    expect(session.anchorStatements('scratch')).toHaveLength(0)
    expect(none.counts).toMatchObject({ 'programs.loads': 0, 'finality.verifierCalls': 0, 'finality.evaluations': 0 })
    const bound = await delta(async () => {
      clock.t += 1
      await session.authorCommand({ domain: 'notes', topic: 'notes', command: 'add', input: 'x' })
      clock.t += SLACK + 1
      await session.publishAnchors()
    })
    expect(bound.counts['finality.verifierCalls']).toBeGreaterThan(0)
  }, 120_000)
})
