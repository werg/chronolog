import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import {
  computeFactId,
  signFact,
} from './codec.js'
import {
  DomainFoldEngine,
  threeWayRowMerge,
  type AuthorityOracle,
  type DomainProgram,
} from './domain-fold.js'
import { DEFAULT_COST_SCHEDULE } from './fuel.js'
import { NegentropyReconciler, type NegentropyItem } from './negentropy.js'

function makeId(tag: string): { seed: Uint8Array; pub: Uint8Array; hex: string } {
  const seed = sha256Sync(utf8(`ke-seed:${tag}`))
  const pub = mldsa65PublicKeyFromSeedSync(seed)
  return { seed, pub, hex: bytesToHex(pub) }
}

const LOG_ID = bytesToHex(sha256Sync(utf8('log:main')))

describe('@chronolog/kernel fold upgrades, fuel hooks, forks, Negentropy', () => {
  it('executes atomic reducer upgrade + verify rollback, out-of-gas rollback with recorded usage, cross_domain_write isolation, offline local fork, and 3-way row merge', async () => {
    const alice = makeId('fold-alice')
    const v1Hash = bytesToHex(sha256Sync(utf8('prog:v1')))
    const v2BadHash = bytesToHex(sha256Sync(utf8('prog:v2-bad')))
    const v2GoodHash = bytesToHex(sha256Sync(utf8('prog:v2-good')))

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
    const progV2Bad: DomainProgram = {
      hash: v2BadHash,
      reduce: (s, c, i, ctx) => progV1.reduce(s, c, i, ctx),
      migrate(prev) {
        const s = prev as { items: string[]; version: number }
        return { items: s.items, version: 2, broken: true }
      },
      verify(_before, after) {
        return !(after as { broken?: boolean }).broken // postcondition FAILS!
      },
    }
    const progV2Good: DomainProgram = {
      hash: v2GoodHash,
      reduce: (s, c, i, ctx) => progV1.reduce(s, c, i, ctx),
      migrate(prev) {
        const s = prev as { items: string[]; version: number }
        return { items: s.items, version: 2 }
      },
      verify(before, after) {
        return (after as { version: number }).version === 2 &&
          (after as { items: string[] }).items.length >= (before as { items: string[] }).items.length
      },
    }

    const engine = new DomainFoldEngine({
      domain: 'default',
      label: 'public',
      isDefaultDomain: true,
      topics: ['notes'],
      logId: LOG_ID,
      costSchedule: DEFAULT_COST_SCHEDULE,
    })
    engine.registerProgram(progV1)
    engine.registerProgram(progV2Bad)
    engine.registerProgram(progV2Good)
    engine.bindInitial('notes', v1Hash, { items: ['a'], version: 1 })

    const oracle: AuthorityOracle = {
      can: () => true,
      isSealed: () => false,
      fuelBudget: () => ({ mode: 'metered', max: 1000 }),
    }

    // 1. Failed atomic upgrade -> BOTH binding (still v1Hash) and state (still version 1) roll back!
    const badUpFact = signFact(
      {
        v: 1, author: alice.pub, authorTime: 100, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [{ kind: 'upgrade', topic: 'notes', newProgramHash: v2BadHash, migrationInput: null }],
      },
      alice.seed,
    )
    const badUpRes = await engine.applyBatch({ facts: [badUpFact], authorityPosition: 1, authority: oracle, statementTimeMs: 100, isSettled: true, height: 1 })
    expect(badUpRes.outcomes[0]?.status).toBe('rejected')
    expect(engine.getBinding('notes')).toBe(v1Hash)
    expect((engine.getTopicState('notes') as { version: number }).version).toBe(1)

    // 2. Successful atomic upgrade -> binding v2GoodHash + version 2 committed together!
    const goodUpFact = signFact(
      {
        v: 1, author: alice.pub, authorTime: 200, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [{ kind: 'upgrade', topic: 'notes', newProgramHash: v2GoodHash, migrationInput: null }],
      },
      alice.seed,
    )
    const goodUpRes = await engine.applyBatch({ facts: [goodUpFact], authorityPosition: 2, authority: oracle, statementTimeMs: 200, isSettled: true, height: 2 })
    expect(goodUpRes.outcomes[0]?.status).toBe('accepted')
    expect(engine.getBinding('notes')).toBe(v2GoodHash)
    expect((engine.getTopicState('notes') as { version: number }).version).toBe(2)

    // 3. Out-of-gas command -> state rolls back, deterministic UsageVector recorded
    const oomFact = signFact(
      {
        v: 1, author: alice.pub, authorTime: 300, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [{ kind: 'command', topic: 'notes', command: 'burn_gas', input: {}, gasLimit: 500 }],
      },
      alice.seed,
    )
    const oomRes = await engine.applyBatch({ facts: [oomFact], authorityPosition: 3, authority: oracle, statementTimeMs: 300, isSettled: true, height: 3 })
    expect(oomRes.outcomes[0]?.status).toBe('fuel_exhausted')
    expect(oomRes.outcomes[0]?.totalFuel).toBe(500)
    expect(engine.getOutcome(computeFactId(oomFact), 0)?.usage.pageWrites).toBe(100)
    expect((engine.getTopicState('notes') as { items: string[] }).items).toEqual(['a'])

    // 4. Offline local provisional write + local-cut fork (`session.simulate`) sees unsynced write!
    const offlineWrite = signFact(
      {
        v: 1, author: alice.pub, authorTime: 400, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { v: 'offline-draft' } }],
      },
      alice.seed,
    )
    await engine.applyBatch({ facts: [offlineWrite], authorityPosition: 3, authority: oracle, statementTimeMs: 400, isSettled: false })
    const sim = engine.fork({ parentLogId: LOG_ID, scope: 'log', lifetime: 'in-memory', baseCut: 'local', following: 'none' })
    expect(sim.descriptor.provisional).toBe(true)
    expect((sim.engine.getTopicState('notes') as { items: string[] }).items).toEqual(['a', 'offline-draft'])

    // 5. Cross-domain write rejected deterministically
    const crossFact = signFact(
      {
        v: 1, author: alice.pub, authorTime: 500, target: { kind: 'log', logId: LOG_ID }, label: 'public',
        parts: [
          { kind: 'command', topic: 'notes', command: 'add', input: { v: 'x' } },
          { kind: 'command', topic: 'ledger', command: 'pay', input: { amt: 1 } },
        ],
      },
      alice.seed,
    )
    const before = engine.computeStateRoot()
    const crossed = await engine.applyBatch({
      facts: [crossFact], authorityPosition: 3, authority: oracle, statementTimeMs: 500, isSettled: false,
      topicDomainLookup: t => (t === 'ledger' ? 'ledger-domain' : 'default'),
    })
    expect(crossed.outcomes.map(o => o.reason)).toEqual(['CROSS_DOMAIN_WRITE:default,ledger-domain', 'CROSS_DOMAIN_WRITE:default,ledger-domain'])
    expect(engine.computeStateRoot()).toBe(before)

    // 6. Dolt-style 3-way row state merge
    const base = new Map([['k1', { v: 1 }], ['k2', { v: 2 }], ['k3', { v: 3 }]])
    const ours = new Map([['k1', { v: 10 }], ['k2', { v: 20 }], ['k3', { v: 3 }]])
    const theirs = new Map([['k1', { v: 1 }], ['k2', { v: 200 }], ['k3', { v: 30 }]])
    const merged = threeWayRowMerge(base, ours, theirs)
    expect(merged.merged.get('k1')).toEqual({ v: 10 })
    expect(merged.merged.get('k3')).toEqual({ v: 30 })
    expect(merged.conflicts).toHaveLength(1)
    expect(merged.conflicts[0]?.key).toBe('k2')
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
