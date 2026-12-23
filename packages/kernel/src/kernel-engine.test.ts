import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { entryBy } from './entry.fixture.js'
import {
  DomainFoldEngine,
  type AuthorityOracle,
  type DomainProgram,
} from './domain-fold.js'
import { DEFAULT_COST_SCHEDULE } from './fuel.js'
import { NegentropyReconciler, type NegentropyItem } from './negentropy.js'

function makeId(tag: string): { seed: Uint8Array } {
  const seed = sha256Sync(utf8(`ke-seed:${tag}`))
  return { seed }
}

const LOG_ID = bytesToHex(sha256Sync(utf8('log:main')))

describe('@chronolog/kernel fold, fuel, Negentropy', () => {
  it('takes an entry back whole when a command runs out of fuel, with the fuel it used, and when one names a topic of another domain', async () => {
    const alice = makeId('fold-alice')
    const v1Hash = bytesToHex(sha256Sync(utf8('prog:v1')))

    const progV1: DomainProgram = {
      hash: v1Hash,
      reduce(state, cmd, input, ctx) {
        const s = (state as { items: string[]; version: number }) ?? { items: [], version: 1 }
        if (cmd === 'add') {
          ctx.meter.charge('sqlSteps', 10)
          return { state: { ...s, items: [...s.items, String((input as { v: string }).v)] } }
        }
        if (cmd === 'burn_gas') {
          ctx.meter.charge('pageWrites', 100) // triggers fuel exhaustion
          return { state: { ...s, items: [...s.items, 'NEVER_COMMITTED'] } }
        }
        return { state: s }
      },
    }
    const engine = new DomainFoldEngine({
      domain: 'default',
      label: 'public',
      topics: ['notes'],
      logId: LOG_ID,
      costSchedule: DEFAULT_COST_SCHEDULE,
    })
    engine.registerProgram(progV1)
    engine.bindInitial('notes', v1Hash, { items: ['a'], version: 1 })

    const oracle: AuthorityOracle = {
      can: () => true,
      isSealed: () => false,
      fuelBudget: () => ({ mode: 'metered', max: 1000 }),
    }

    // 1. Out-of-gas command -> state rolls back, deterministic UsageVector recorded
    const oomFact = entryBy(alice.seed, 300, { commands: [{ topic: 'notes', command: 'burn_gas', input: {}, fuel: 500 }] })
    const oomRes = await engine.fold([{ entry: oomFact, authority: oracle, authorityPosition: 3 }])
    expect(oomRes[0]?.status).toBe('fuel_exhausted')
    expect(oomRes[0]?.totalFuel).toBe(500)
    expect(engine.getOutcome(oomFact.id, 0)?.usage.pageWrites).toBe(100)
    expect((engine.getTopicState('notes') as { items: string[] }).items).toEqual(['a'])

    // 2. Cross-domain write rejected deterministically
    const crossFact = entryBy(alice.seed, 500, { commands: [{ topic: 'notes', command: 'add', input: { v: 'x' } }, { topic: 'ledger', command: 'pay', input: { amt: 1 } }] })
    const before = engine.exportState()
    const crossed = await engine.fold([{ entry: crossFact, authority: oracle, authorityPosition: 3 }])
    expect(crossed.map(o => o.reason)).toEqual(['ATOMIC_FACT_ROLLED_BACK', 'UNKNOWN_TOPIC_IN_DOMAIN:ledger'])
    expect(engine.exportState()).toEqual(before)
  })

  it('refuses a program whose hash is none, before anything names it', () => {
    const engine = new DomainFoldEngine({ domain: 'app', label: 'public', topics: ['notes'], logId: LOG_ID })
    for (const hash of ['notes/v1', 'n'.repeat(64), 'A'.repeat(64), 'a'.repeat(63)]) expect(() => { engine.registerProgram({ hash, reduce: state => ({ state }) }) }, hash).toThrow('PROGRAM_HASH_INVALID')
  })

  it('reconciles sets with content-intrinsic Negentropy (converging with hidden authorTime=0)', () => {
    const shared: NegentropyItem[] = Array.from({ length: 40 }, (_, i) => ({
      timestamp: 0, // hidden authorTime under Hardened Metadata
      id: bytesToHex(sha256Sync(utf8(`shared:${i}`))),
    }))
    const onlyA: NegentropyItem[] = Array.from({ length: 5 }, (_, i) => ({
      timestamp: 0,
      id: bytesToHex(sha256Sync(utf8(`onlyA:${i}`))),
    }))
    const onlyB: NegentropyItem[] = Array.from({ length: 4 }, (_, i) => ({
      timestamp: 0,
      id: bytesToHex(sha256Sync(utf8(`onlyB:${i}`))),
    }))

    const peerA = new NegentropyReconciler([...shared, ...onlyA])
    const peerB = new NegentropyReconciler([...shared, ...onlyB])

    const aNeeds = new Set<string>()
    const bNeeds = new Set<string>()

    let msg = peerA.initiate()
    let turn: 'B' | 'A' = 'B'
    for (let round = 0; round < 10; round++) {
      const res = turn === 'B' ? peerB.reconcile(msg) : peerA.reconcile(msg)
      if (turn === 'B') {
        for (const id of res.needIds) bNeeds.add(id)
        for (const id of res.haveIds) aNeeds.add(id)
      } else {
        for (const id of res.needIds) aNeeds.add(id)
        for (const id of res.haveIds) bNeeds.add(id)
      }
      if (res.nextMessage === null) break
      msg = res.nextMessage
      turn = turn === 'B' ? 'A' : 'B'
    }

    expect([...aNeeds].sort()).toEqual(onlyB.map(x => x.id).sort())
    expect([...bNeeds].sort()).toEqual(onlyA.map(x => x.id).sort())
  })
})
