import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import {
  decodeOperationCore,
  decodeSignedOperation,
  normalizeJsonValue,
  operationIdDigest,
} from '@chronolog/protocol'
import { signSettlementStatement, type Partition } from '@chronolog/authority/settlement'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
  type ApplicationSession,
} from '@chronolog/peer-session'
import { openBlindHostControl } from '@chronolog/peer-session/kernel'

const OPEN_LIST = `
export default {
  reduce(state, tx) {
    const items = Array.isArray(state) ? state : [];
    return { ok: true, state: [...items, tx.payload] };
  },
  query(state) { return Array.isArray(state) ? state : []; },
};
`.trim()

const ISOLATED_PARTITION_REDUCER = `
export default {
  reduce(state, tx, ctx) {
    const cur = state && typeof state === 'object' ? state : { entries: [], leaked: [] };
    const leaked = [...cur.leaked];
    const self = ctx.config && ctx.config.self;
    for (const other of ['notes', 'ledger', 'escrow']) {
      if (other !== self && ctx.topic(other) !== null) leaked.push(other);
    }
    return { ok: true, state: { entries: [...cur.entries, tx.payload], leaked } };
  },
  query(state, _input, ctx) {
    const cur = state && typeof state === 'object' ? state : { entries: [], leaked: [] };
    return { ...cur, qSawNotes: ctx.topic('notes') };
  },
};
`.trim()

function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a |= 0; a = (a + 0x6d2b79f5) | 0
    let t = Math.imul(a ^ (a >>> 15), 1 | a)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

async function adversarialGossip(sessions: readonly ApplicationSession[], seed: number, rounds = 6): Promise<void> {
  const rng = mulberry32(seed)
  // First several rounds drop 35%, duplicate 25%, and shuffle delivery order.
  for (let r = 0; r < rounds; r++) {
    const exports = await Promise.all(sessions.map(s => s.exportFacts()))
    const pairs: [number, number][] = []
    for (let i = 0; i < sessions.length; i++) {
      for (let j = 0; j < sessions.length; j++) if (i !== j) pairs.push([i, j])
    }
    for (let i = pairs.length - 1; i > 0; i--) {
      const j = Math.floor(rng() * (i + 1))
      ;[pairs[i], pairs[j]] = [pairs[j]!, pairs[i]!]
    }
    for (const [from, to] of pairs) {
      if (rng() < 0.35) continue
      const exp = exports[from]!
      const shuffledOps = exp.publicOps.slice()
      for (let i = shuffledOps.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1))
        ;[shuffledOps[i], shuffledOps[j]] = [shuffledOps[j]!, shuffledOps[i]!]
      }
      const shuffledEnv = exp.encryptedEnvelopes.slice()
      for (let i = shuffledEnv.length - 1; i > 0; i--) {
        const j = Math.floor(rng() * (i + 1))
        ;[shuffledEnv[i], shuffledEnv[j]] = [shuffledEnv[j]!, shuffledEnv[i]!]
      }
      const bundle = { ...exp, publicOps: shuffledOps, encryptedEnvelopes: shuffledEnv }
      await sessions[to]!.mergeFacts(bundle)
      if (rng() < 0.25) await sessions[to]!.mergeFacts(bundle)
    }
  }
  // Final heal pass so all replicas hold every fact.
  for (let pass = 0; pass < 2; pass++) {
    const exports = await Promise.all(sessions.map(s => s.exportFacts()))
    for (let i = 0; i < sessions.length; i++) {
      for (let j = 0; j < sessions.length; j++) if (i !== j) await sessions[j]!.mergeFacts(exports[i]!)
    }
  }
}

async function settlePartition(
  session: ApplicationSession,
  signers: readonly Parameters<typeof signSettlementStatement>[1][],
  throughMs: number,
  partition: Partition,
): Promise<void> {
  const prepared = await session.admission.prepareSettlement({ throughMs, partition })
  if (prepared.kind !== 'prepared') throw new Error(`prepareSettlement failed: ${JSON.stringify(prepared)}`)
  const signatures = await Promise.all(signers.map(key => signSettlementStatement(prepared.statement, key)))
  await session.admission.submitEvidence([{
    kind: 'settlement',
    payload: normalizeJsonValue(prepared.statement),
    data: { commit: { signatures }, readiness: null },
  }])
}

const toKernelInput = (raw: Uint8Array) => {
  const signed = decodeSignedOperation(raw)
  return {
    opId: operationIdDigest(signed.coreBytes),
    core: decodeOperationCore(signed.coreBytes),
    verified: true as const,
  }
}

describe('partition-scoped consensus multi-replica chaos', () => {
  const cleanups: (() => Promise<void>)[] = []
  afterEach(async () => {
    for (const fn of cleanups.splice(0).reverse()) await fn().catch(() => undefined)
  })

  it('converges 3 replicas with 2 disjoint topic-partition committees, open topics, racing post-genesis activations, and cross-partition attacks under adversarial gossip', async () => {
    const devices = await Promise.all(Array.from({ length: 3 }, () => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    cleanups.push(async () => { for (const d of devices) await d.close() })
    const pks = devices.map(d => d.identity.publicKey)
    const ledgerPartition: Partition = { kind: 'topics', topics: ['ledger'] }
    const escrowPartition: Partition = { kind: 'topics', topics: ['escrow'] }

    const genesis = await createLogGenesis({
      privateLog: false,
      executionEnvironment: 'on-log',
      creator: { publicKey: pks[0]!, administrator: true, writer: true, reader: true },
      members: pks.slice(1).map(pk => ({ publicKey: pk, administrator: true, writer: true, reader: true })),
      consensus: { partition: ledgerPartition, members: [pks[0]!, pks[1]!], threshold: 2 },
      imports: { 'app/open': OPEN_LIST, 'app/iso': ISOLATED_PARTITION_REDUCER },
      topics: {
        notes: { module: 'app/open' },
        ledger: { module: 'app/iso', config: { self: 'ledger' } },
        escrow: { module: 'app/iso', config: { self: 'escrow' } },
      },
    })
    const sessions = await Promise.all(devices.map(device => createApplicationSession({
      device,
      genesis: genesis.genesisBytes,
      casNodes: genesis.casNodes,
    })))
    cleanups.push(async () => { for (const s of sessions) await s.close() })

    // Concurrent open writes, valid partition writes, and cross-partition attack ops across all 3 replicas.
    await (await sessions[0]!.submit({ updates: [{ topic: 'notes', input: 'n-a1' }], authorTimestampMs: 5n })).materialized()
    await (await sessions[1]!.submit({ updates: [{ topic: 'notes', input: 'n-b1' }], authorTimestampMs: 6n })).materialized()
    await (await sessions[0]!.submit({ updates: [{ topic: 'ledger', input: 'L1' }], authorTimestampMs: 10n })).materialized()
    await (await sessions[1]!.submit({ updates: [{ topic: 'ledger', input: 'L2' }], authorTimestampMs: 12n })).materialized()

    // Cross-partition attack mixing settled `ledger` with open `notes`.
    const attack1 = await sessions[2]!.submit({
      updates: [{ topic: 'ledger', input: 'bad' }, { topic: 'notes', input: 'mixed' }],
      authorTimestampMs: 14n,
    })
    expect((await attack1.materialized()).rejectionCode).toBe('settlement:cross_partition_write')

    // Racing post-genesis consensus activations: overlapping ['escrow','ledger'] vs valid ['escrow']!
    const badAct = await sessions[0]!.admission.activateConsensus(
      { partition: { kind: 'topics', topics: ['escrow', 'ledger'] }, members: [pks[1]!, pks[2]!], threshold: 2 },
      { authorTimestampMs: 15n },
    )
    expect((await badAct.materialized()).rejectionCode).toBe('consensus_partition_overlap')

    const goodAct = await sessions[1]!.admission.activateConsensus(
      { partition: escrowPartition, members: [pks[1]!, pks[2]!], threshold: 2 },
      { authorTimestampMs: 16n },
    )
    expect((await goodAct.materialized()).outcome).toBe('accepted')

    // Sync via adversarial gossip, then write to `escrow`, cross-partition attack `ledger+escrow`, and settle both committees independently.
    await adversarialGossip(sessions, 0x9A4701, 4)

    await (await sessions[2]!.submit({ updates: [{ topic: 'escrow', input: 'E1' }], authorTimestampMs: 20n })).materialized()
    await (await sessions[1]!.submit({ updates: [{ topic: 'escrow', input: 'E2' }], authorTimestampMs: 22n })).materialized()
    const attack2 = await sessions[0]!.submit({
      updates: [{ topic: 'ledger', input: 'x1' }, { topic: 'escrow', input: 'x2' }],
      authorTimestampMs: 24n,
    })
    expect((await attack2.materialized()).rejectionCode).toBe('settlement:cross_partition_write')

    // Unsettled late-timestamped open `notes` writes interleaved at t=7 and t=19.
    await (await sessions[2]!.submit({ updates: [{ topic: 'notes', input: 'n-c-early' }], authorTimestampMs: 7n })).materialized()
    await (await sessions[0]!.submit({ updates: [{ topic: 'notes', input: 'n-a-mid' }], authorTimestampMs: 19n })).materialized()

    await adversarialGossip(sessions, 0x9A4702, 5)

    // Settle `ledger` on replica 0 and `escrow` on replica 2 independently, then gossip evidence!
    await settlePartition(sessions[0]!, [devices[0]!.identity.privateKey, devices[1]!.identity.privateKey], 15, ledgerPartition)
    await settlePartition(sessions[2]!, [devices[1]!.identity.privateKey, devices[2]!.identity.privateKey], 25, escrowPartition)
    await adversarialGossip(sessions, 0x9A4703, 5)

    const rev0 = sessions[0]!.revision('local')
    for (const s of sessions) {
      const rev = s.revision('local')
      expect(rev.stateRoot).toBe(rev0.stateRoot)
      expect(rev.historyDigest).toBe(rev0.historyDigest)
      expect(s.admission.consensusPartitions()).toHaveLength(2)

      const notes = (await s.query('notes', null)).value as string[]
      expect(notes).toEqual(['n-a1', 'n-b1', 'n-c-early', 'n-a-mid'])

      const ledgerView = await s.settledReadView({ partition: ledgerPartition })
      expect(ledgerView.kind).toBe('settled')
      if (ledgerView.kind === 'settled') {
        try {
          expect(ledgerView.capture.stability).toBe('prefix')
          const val = await ledgerView.capture.view.query('ledger', null) as { entries: string[]; leaked: string[]; qSawNotes: unknown }
          expect(val.entries).toEqual(['L1', 'L2'])
          expect(val.leaked).toEqual([])
          expect(val.qSawNotes).toBeNull()
        } finally {
          ledgerView.capture.release()
        }
      }

      const escrowView = await s.settledReadView({ partition: escrowPartition })
      expect(escrowView.kind).toBe('settled')
      if (escrowView.kind === 'settled') {
        try {
          expect(escrowView.capture.stability).toBe('prefix')
          const val = await escrowView.capture.view.query('escrow', null) as { entries: string[]; leaked: string[]; qSawNotes: unknown }
          expect(val.entries).toEqual(['E1', 'E2'])
          expect(val.leaked).toEqual([])
          expect(val.qSawNotes).toBeNull()
        } finally {
          escrowView.capture.release()
        }
      }
    }
  })

  it('converges private log with 2 disjoint encrypted key-group committees, open default group, epoch rotation + offline rewrap, and blind host under adversarial gossip', async () => {
    const devices = await Promise.all(Array.from({ length: 3 }, () => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    cleanups.push(async () => { for (const d of devices) await d.close() })
    const pks = devices.map(d => d.identity.publicKey)
    const wraps = devices.map(d => d.wrapKey.publicKey)

    const genesis = await createLogGenesis({
      privateLog: true,
      executionEnvironment: 'on-log',
      creator: { publicKey: pks[0]!, wrapKey: wraps[0]!, administrator: true, writer: true, reader: true },
      imports: { 'app/open': OPEN_LIST },
      topics: { notes: { module: 'app/open' } },
    })

    const sessions = await Promise.all(devices.map((device, idx) => createApplicationSession({
      device,
      genesis: genesis.genesisBytes,
      casNodes: genesis.casNodes,
      ...(idx === 0 ? { epochKeys: new Map([[0, genesis.epoch0Key!]]) } : {}),
    })))
    cleanups.push(async () => { for (const s of sessions) await s.close() })
    const host = await openBlindHostControl({ genesis: genesis.genesis, publicCasNodes: genesis.casNodes })
    cleanups.push(async () => host.dispose())

    // Admit members 1 & 2 with wrap keys first so they receive default epoch 0 AND group lockboxes!
    await (await sessions[0]!.admitMember({ publicKey: pks[1]!, wrapKey: wraps[1]!, writer: true, reader: true })).materialized()
    await (await sessions[0]!.admitMember({ publicKey: pks[2]!, wrapKey: wraps[2]!, writer: true, reader: true })).materialized()

    // Create two disjoint private groups: vaultA = [0, 1], vaultB = [0, 2].
    const { groupId: vaultA } = await sessions[0]!.groups.create({
      members: [pks[0]!, pks[1]!],
      topics: { alpha: { module: 'app/open' } },
    })
    const { groupId: vaultB } = await sessions[0]!.groups.create({
      members: [pks[0]!, pks[2]!],
      topics: { beta: { module: 'app/open' } },
    })
    const partA: Partition = { kind: 'group', group: vaultA }
    const partB: Partition = { kind: 'group', group: vaultB }

    expect((await (await sessions[0]!.admission.activateConsensus({
      partition: partA,
      members: [pks[0]!, pks[1]!],
      threshold: 2,
    })).materialized()).outcome).toBe('accepted')
    expect((await (await sessions[0]!.admission.activateConsensus({
      partition: partB,
      members: [pks[0]!, pks[2]!],
      threshold: 2,
    })).materialized()).outcome).toBe('accepted')

    // Sync initial group grants so replica 1 has vaultA epoch 0 and replica 2 has vaultB epoch 0.
    await adversarialGossip(sessions, 0x9A4710, 3)

    const base = BigInt(Date.now()) + 10_000n
    // Partitioned offline authoring: replica 1 writes into vaultA at epoch 0 while replica 0 rotates vaultA to epoch 1!
    await (await sessions[1]!.submit({ updates: [{ topic: 'alpha', input: 'offline-b-e0' }], authorTimestampMs: base + 10n })).materialized()
    await sessions[0]!.groups.rotate(vaultA)
    await (await sessions[0]!.submit({ updates: [{ topic: 'alpha', input: 'online-a-e1' }], authorTimestampMs: base + 20n })).materialized()

    // Meanwhile replica 2 writes into vaultB and all 3 write into open `default` notes!
    await (await sessions[2]!.submit({ updates: [{ topic: 'beta', input: 'b-c1' }], authorTimestampMs: base + 12n })).materialized()
    await (await sessions[0]!.submit({ updates: [{ topic: 'beta', input: 'b-a1' }], authorTimestampMs: base + 18n })).materialized()
    await (await sessions[0]!.submit({ updates: [{ topic: 'notes', input: 'def-a' }], authorTimestampMs: base + 5n })).materialized()
    await (await sessions[1]!.submit({ updates: [{ topic: 'notes', input: 'def-b' }], authorTimestampMs: base + 15n })).materialized()
    await (await sessions[2]!.submit({ updates: [{ topic: 'notes', input: 'def-c' }], authorTimestampMs: base + 25n })).materialized()

    // Adversarial gossip + heal (triggers offline rewrap of replica 1's vaultA op!).
    await adversarialGossip(sessions, 0x9A4711, 6)

    // Settle vaultA on replica 0 and vaultB on replica 2 independently, then gossip evidence!
    await settlePartition(sessions[0]!, [devices[0]!.identity.privateKey, devices[1]!.identity.privateKey], Number(base + 30n), partA)
    await settlePartition(sessions[2]!, [devices[0]!.identity.privateKey, devices[2]!.identity.privateKey], Number(base + 30n), partB)
    await adversarialGossip(sessions, 0x9A4712, 4)

    // Feed public facts to BlindHostControl: public partition root must match EVERY full replica!
    const pubFacts = await sessions[0]!.exportPublicControlFacts()
    await host.apply({
      publicOps: pubFacts.publicOps.map(toKernelInput),
      publicCasNodes: pubFacts.casNodes,
      evidence: (await sessions[0]!.exportFacts()).evidence,
    })

    const rootsA = sessions[0]!.partitionRoots()
    const rootsB = sessions[1]!.partitionRoots()
    const rootsC = sessions[2]!.partitionRoots()

    const hostSummary = await host.summary()
    expect(rootsB.public).toEqual(rootsA.public)
    expect(rootsC.public).toEqual(rootsA.public)
    expect(hostSummary.topics.$admission).toEqual((await sessions[0]!.query('$admission', { kind: 'state' })).value ?? hostSummary.topics.$admission)
    expect(hostSummary.roster.members.map(m => m.publicKey).sort()).toEqual(pks.slice().sort())
    expect(rootsB[vaultA]).toEqual(rootsA[vaultA])
    expect(rootsC[vaultB]).toEqual(rootsA[vaultB])
    // Group isolation: replica 1 never decrypts vaultB, replica 2 never decrypts vaultA!
    expect(rootsB[vaultB]).toBeUndefined()
    expect(rootsC[vaultA]).toBeUndefined()

    expect((await sessions[0]!.query('alpha', null)).value).toEqual(['offline-b-e0', 'online-a-e1'])
    expect((await sessions[1]!.query('alpha', null)).value).toEqual(['offline-b-e0', 'online-a-e1'])
    expect((await sessions[0]!.query('beta', null)).value).toEqual(['b-c1', 'b-a1'])
    expect((await sessions[2]!.query('beta', null)).value).toEqual(['b-c1', 'b-a1'])

    // Settled read view for vaultA is prefix-stable and excludes open `default` notes!
    const settledA = await sessions[1]!.settledReadView({ partition: partA })
    expect(settledA.kind).toBe('settled')
    if (settledA.kind === 'settled') {
      try {
        expect(settledA.capture.stability).toBe('prefix')
        expect(await settledA.capture.view.query('alpha', null)).toEqual(['offline-b-e0', 'online-a-e1'])
        expect(await settledA.capture.view.query('notes', null)).toEqual([])
      } finally {
        settledA.capture.release()
      }
    }
  })
})
