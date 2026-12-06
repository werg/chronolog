import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { decodeOperationCore, decodeSignedOperation, normalizeJsonValue, operationIdDigest } from '@chronolog/protocol'
import { normalizePartition, partitionKey, partitionsOverlap, signSettlementStatement, type Partition } from '@chronolog/authority/settlement'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
  type ApplicationSession,
} from '@chronolog/peer-session'
import { createSessionEffects, effectPayloadDigest, effectReleaseProgram } from '../../peer-session/src/effects.js'

const NOTES_REDUCER = `
export default {
  reduce(state, tx) {
    const items = Array.isArray(state) ? state : [];
    return { ok: true, state: [...items, tx.payload] };
  },
  query(state) { return Array.isArray(state) ? state : []; },
};
`

const LEDGER_REDUCER = `
export default {
  reduce(state, tx, ctx) {
    const cur = state && typeof state === 'object' ? state : { entries: [], sawNotes: null };
    const sawNotes = ctx.topic('notes');
    return { ok: true, state: { entries: [...cur.entries, tx.payload], sawNotes } };
  },
  query(state, _input, ctx) {
    const cur = state && typeof state === 'object' ? state : { entries: [], sawNotes: null };
    return { ...cur, querySawNotes: ctx.topic('notes') };
  },
};
`

const PAYMENT_REDUCER = `
import { defineReducer } from 'chronolog/reducer';
export default defineReducer({
  initialState: null,
  commands: {
    pay: {
      input: { type: 'object', properties: { amount: { type: 'integer' }, priority: { type: 'integer' } }, required: ['amount'] },
      run(state, args, _tx, ctx) {
        return {
          state: { id: ctx.effectId('pay'), topic: 'payment', payload: args },
          events: [{ slot: 'pay', topic: 'payment', payload: args }],
        };
      },
    },
  },
  queries: {
    intention: {
      input: { type: 'object', properties: { effectId: { type: 'string' } }, required: ['effectId'] },
      run(state, input) { return state?.id === input.effectId ? state : null; },
    },
  },
});
`

const PRIORITY_ORDER_KEY_INTERPRETER = `
export const priorityOrder = {
  orderKey(fact) {
    const first = fact.updates && fact.updates[0] && fact.updates[0].input;
    if (first && typeof first === 'object' && first.skip === true) return null;
    const prio = first && typeof first === 'object' && Number.isSafeInteger(first.priority) ? first.priority : 0;
    return [-prio, fact.author];
  },
};
`

const LAMPORT_ORDER_KEY_INTERPRETER = `
export const lamportOrder = {
  orderKey(fact) {
    const first = fact.updates && fact.updates[0] && fact.updates[0].input;
    const clock = first && typeof first === 'object' && Number.isSafeInteger(first.lamport) ? first.lamport : 0;
    return [clock, fact.author];
  },
};
`

const FEE_BATCH_APPEND_INTERPRETER = `
export const feeBatchOrder = {
  orderBatch(facts) {
    const feeOf = f => {
      const first = f.updates && f.updates[0] && f.updates[0].input;
      return first && typeof first === 'object' && Number.isSafeInteger(first.fee) ? first.fee : 0;
    };
    return facts.slice().sort((a, b) => {
      const fa = feeOf(a), fb = feeOf(b);
      if (fa !== fb) return fb - fa;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    }).map(f => f.id);
  },
};
`

async function settleScope(
  session: ApplicationSession,
  signerKey: Parameters<typeof signSettlementStatement>[1],
  throughMs: number,
  scope?: Partition,
) {
  const prepared = await session.admission.prepareSettlement({ throughMs, ...(scope === undefined ? {} : { partition: scope }) })
  if (prepared.kind !== 'prepared') throw new Error(`prepareSettlement failed: ${JSON.stringify(prepared)}`)
  const sig = await signSettlementStatement(prepared.statement, signerKey)
  await session.admission.submitEvidence([{
    kind: 'settlement',
    payload: normalizeJsonValue(prepared.statement),
    data: { commit: { signatures: [sig] }, readiness: null },
  }])
  return prepared.statement
}

describe('partition-scoped consensus inside one log', () => {
  it('settles one topic partition with strict read/write isolation while keeping other topics open, and runs two disjoint committees in one log', async () => {
    const store = new MemoryBytesStore()
    const deviceA = await openApplicationDevice({ store, create: true })
    const deviceB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let session: ApplicationSession | undefined
    try {
      const ledgerScope: Partition = { kind: 'topics', topics: ['ledger'] }
      const escrowScope: Partition = { kind: 'topics', topics: ['escrow'] }
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: deviceA.identity.publicKey, wrapKey: deviceA.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { partition: ledgerScope, members: [deviceA.identity.publicKey], threshold: 1 },
        imports: { 'app/notes': NOTES_REDUCER, 'app/ledger': LEDGER_REDUCER },
        topics: {
          notes: { module: 'app/notes' },
          ledger: { module: 'app/ledger' },
          escrow: { module: 'app/notes' },
        },
      })
      session = await createApplicationSession({ device: deviceA, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })

      // 1. Open topic `notes` works freely without consensus.
      const n1 = await session.submit({ updates: [{ topic: 'notes', input: 'draft-1' }], authorTimestampMs: 5n })
      expect((await n1.materialized()).outcome).toBe('accepted')

      // 2. Kernel rejects cross-scope writes mixing settled `ledger` with open `notes`.
      const cross = await session.submit({
        updates: [{ topic: 'ledger', input: 'bad' }, { topic: 'notes', input: 'mixed' }],
        authorTimestampMs: 8n,
      })
      const crossOut = await cross.materialized()
      expect(crossOut.outcome).toBe('rejected')
      expect(crossOut.rejectionCode).toBe('settlement:cross_partition_write')

      // 3. Single-scope write to `ledger` succeeds and CANNOT read open `notes` (strict read isolation!).
      const l1 = await session.submit({ updates: [{ topic: 'ledger', input: 'tx-1' }], authorTimestampMs: 10n })
      expect((await l1.materialized()).outcome).toBe('accepted')
      const localLedger = (await session.query('ledger', null)).value as { entries: string[]; sawNotes: unknown; querySawNotes: unknown }
      expect(localLedger.entries).toEqual(['tx-1'])
      expect(localLedger.sawNotes).toBeNull()
      expect(localLedger.querySawNotes).toBeNull()

      // 4. Settle `ledger` through t=10; unsettled `notes` writes NEVER interfere with `ledger`'s prefix-stable settled read view.
      await settleScope(session, deviceA.identity.privateKey, 10, ledgerScope)
      const n2 = await session.submit({ updates: [{ topic: 'notes', input: 'draft-2' }], authorTimestampMs: 7n })
      expect((await n2.materialized()).outcome).toBe('accepted')

      const settledLedger = await session.settledReadView({ partition: ledgerScope })
      expect(settledLedger.kind).toBe('settled')
      if (settledLedger.kind === 'settled') {
        try {
          expect(settledLedger.capture.stability).toBe('prefix')
          const val = await settledLedger.capture.view.query('ledger', null) as { entries: string[]; sawNotes: unknown }
          expect(val.entries).toEqual(['tx-1'])
          expect(val.sawNotes).toBeNull()
        } finally {
          settledLedger.capture.release()
        }
      }

      // 5. Post-genesis activation of a SECOND disjoint committee on `escrow` in the exact same log!
      const overlap = await session.admission.activateConsensus(
        { partition: { kind: 'topics', topics: ['escrow', 'ledger'] }, members: [deviceB.identity.publicKey], threshold: 1 },
        { authorTimestampMs: 12n },
      )
      expect((await overlap.materialized()).rejectionCode).toBe('consensus_partition_overlap')

      const actEscrow = await session.admission.activateConsensus(
        { partition: escrowScope, members: [deviceB.identity.publicKey], threshold: 1 },
        { authorTimestampMs: 14n },
      )
      expect((await actEscrow.materialized()).outcome).toBe('accepted')
      expect(session.admission.consensusPartitions()).toHaveLength(2)

      const e1 = await session.submit({ updates: [{ topic: 'escrow', input: 'hold-1' }], authorTimestampMs: 18n })
      expect((await e1.materialized()).outcome).toBe('accepted')
      await settleScope(session, deviceB.identity.privateKey, 20, escrowScope)

      const settledEscrow = await session.settledReadView({ partition: escrowScope })
      expect(settledEscrow.kind).toBe('settled')
      if (settledEscrow.kind === 'settled') {
        try {
          expect(settledEscrow.capture.stability).toBe('prefix')
          expect(await settledEscrow.capture.view.query('escrow', null)).toEqual(['hold-1'])
        } finally {
          settledEscrow.capture.release()
        }
      }
      // `notes` still has both open writes untouched by either committee!
      expect((await session.query('notes', null)).value).toEqual(['draft-1', 'draft-2'])
    } finally {
      await session?.close()
      await deviceA.close()
      await deviceB.close()
    }
  })

  it('supports sealed external effects scoped strictly to a co-settled topic partition', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let session: ApplicationSession | undefined
    try {
      const fx = effectReleaseProgram({
        format: 'chronolog-effect-program/v1',
        source: { topic: 'payment', query: 'intention' },
        capability: 'administrator',
        destinations: ['bank'],
      })
      const payScope: Partition = { kind: 'topics', topics: ['effects', 'payment'] }
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { partition: payScope, members: [device.identity.publicKey], threshold: 1 },
        imports: { 'app/payment': PAYMENT_REDUCER, 'app/notes': NOTES_REDUCER, ...fx.imports },
        topics: { payment: { module: 'app/payment' }, notes: { module: 'app/notes' }, ...fx.topics },
        seals: fx.seals,
      })
      session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
      await (await session.submit({ updates: [{ topic: 'notes', input: 'unsettled-note' }], authorTimestampMs: 5n })).materialized()
      await (await session.command('payment:pay', { amount: 99 }, { authorTimestampMs: 10n })).materialized()
      const ev = session.readEvents({ topics: ['payment'] }).events.at(-1)!
      const effects = createSessionEffects(session, { partition: payScope })
      await (await effects.request({ effectId: ev.id, payloadDigest: effectPayloadDigest(ev.payload), destination: 'bank' }, { authorTimestampMs: 15n })).materialized()
      await settleScope(session, device.identity.privateKey, 15, payScope)

      const released = await effects.release(ev.id)
      expect(released.kind).toBe('released')
      if (released.kind === 'released') {
        expect(released.release.record.payload).toEqual({ amount: 99 })
      }
    } finally {
      await session?.close()
      await device.close()
    }
  })

  it('settles one encrypted key-group partition on a private log while leaving default group open and forbidding topic scopes', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    let session: ApplicationSession | undefined
    try {
      await expect(createLogGenesis({
        privateLog: true,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { partition: { kind: 'topics', topics: ['secret'] }, members: [device.identity.publicKey], threshold: 1 },
        imports: { 'app/notes': NOTES_REDUCER },
        topics: { secret: { module: 'app/notes' } },
      })).rejects.toThrow('CONSENSUS_PRIVATE_TOPIC_SCOPE_FORBIDDEN')

      const genesis = await createLogGenesis({
        privateLog: true,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        imports: { 'app/notes': NOTES_REDUCER },
        topics: { notes: { module: 'app/notes' } },
      })
      session = await createApplicationSession({
        device,
        genesis: genesis.genesisBytes,
        casNodes: genesis.casNodes,
        epochKeys: new Map([[0, genesis.epoch0Key!]]),
      })
      const { groupId: ledgerGroup } = await session.groups.create({
        members: [device.identity.publicKey],
        topics: { ledger: { module: 'app/notes' } },
      })
      const groupScope: Partition = { kind: 'group', group: ledgerGroup }

      // Post-genesis activation of consensus strictly for `ledgerGroup`!
      const act = await session.admission.activateConsensus({
        partition: groupScope,
        members: [device.identity.publicKey],
        threshold: 1,
      })
      expect((await act.materialized()).outcome).toBe('accepted')

      // Write both an unsettled `default`-group op and a `ledgerGroup` op.
      const base = BigInt(Date.now()) + 2000n
      expect((await (await session.submit({ updates: [{ topic: 'notes', input: 'open-private' }], authorTimestampMs: base })).materialized()).outcome).toBe('accepted')
      expect((await (await session.submit({ updates: [{ topic: 'ledger', input: 'settled-private' }], authorTimestampMs: base + 10n })).materialized()).outcome).toBe('accepted')

      await settleScope(session, device.identity.privateKey, Number(base + 10n), groupScope)

      const settled = await session.settledReadView({ partition: groupScope })
      expect(settled.kind).toBe('settled')
      if (settled.kind === 'settled') {
        try {
          expect(settled.capture.stability).toBe('prefix')
          expect(await settled.capture.view.query('ledger', null)).toEqual(['settled-private'])
          // Default-group open op was NOT pulled into `ledgerGroup`'s settled view!
          expect(await settled.capture.view.query('notes', null)).toEqual([])
        } finally {
          settled.capture.release()
        }
      }
      // Local view still sees both!
      expect((await session.query('notes', null)).value).toEqual(['open-private'])
      expect((await session.query('ledger', null)).value).toEqual(['settled-private'])
    } finally {
      await session?.close()
      await device.close()
    }
  })
})

describe('generalized fast-path interpreters (order-key and append-only)', () => {
  it('runs custom order-key(primary: authorTimestampMs) incrementally with filtering, folding, and prefix-stable effects', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let session: ApplicationSession | undefined
    try {
      const fx = effectReleaseProgram({
        format: 'chronolog-effect-program/v1',
        source: { topic: 'payment', query: 'intention' },
        capability: 'administrator',
        destinations: ['bank'],
      })
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
        interpretation: { module: 'app/interp', export: 'priorityOrder', mode: 'order-key', primary: 'authorTimestampMs' },
        imports: { 'app/interp': PRIORITY_ORDER_KEY_INTERPRETER, 'app/notes': NOTES_REDUCER, 'app/payment': PAYMENT_REDUCER, ...fx.imports },
        topics: { notes: { module: 'app/notes' }, payment: { module: 'app/payment' }, ...fx.topics },
        seals: fx.seals,
      })
      session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })

      // Same timestamp t=10: higher priority (10) MUST sort before lower priority (1), and skip:true is omitted!
      await (await session.submit({ updates: [{ topic: 'notes', input: { label: 'low', priority: 1 } }], authorTimestampMs: 10n })).materialized()
      await session.submit({ updates: [{ topic: 'notes', input: { label: 'omitted', skip: true, priority: 99 } }], authorTimestampMs: 10n })
      await (await session.submit({ updates: [{ topic: 'notes', input: { label: 'high', priority: 10 } }], authorTimestampMs: 10n })).materialized()
      await (await session.submit({ updates: [{ topic: 'notes', input: { label: 'later-max-prio', priority: 100 } }], authorTimestampMs: 20n })).materialized()

      const ordered = (await session.query('notes', null)).value as Array<{ label: string }>
      // Primary authorTimestampMs=10 ops come strictly before t=20 even though t=20 has priority=100!
      expect(ordered.map(x => x.label)).toEqual(['high', 'low', 'later-max-prio'])

      // Verify prefix stability & sealed effect release under custom order-key(primary: 'authorTimestampMs')!
      await (await session.command('payment:pay', { amount: 55, priority: 5 }, { authorTimestampMs: 25n })).materialized()
      const ev = session.readEvents({ topics: ['payment'] }).events.at(-1)!
      const effects = createSessionEffects(session)
      await (await effects.request({ effectId: ev.id, payloadDigest: effectPayloadDigest(ev.payload), destination: 'bank' }, { authorTimestampMs: 30n })).materialized()
      await settleScope(session, device.identity.privateKey, 30)

      const settled = await session.settledReadView()
      expect(settled.kind).toBe('settled')
      if (settled.kind === 'settled') {
        try {
          expect(settled.capture.stability).toBe('prefix')
        } finally {
          settled.capture.release()
        }
      }
      const released = await effects.release(ev.id)
      expect(released.kind).toBe('released')

      // Verify O(1) incremental orderKey scaling: 20 sequential appends invoke vm.orderKey once per op (NOT O(N^2)!).
      resetPerfCounters()
      for (let i = 0; i < 20; i++) {
        await (await session.submit({
          updates: [{ topic: 'notes', input: { label: `inc-${i}`, priority: i } }],
          authorTimestampMs: BigInt(100 + i),
        })).materialized()
      }
      const counts = perfCounters()
      expect(counts['vm.orderKey']).toBeLessThanOrEqual(40)
      expect(counts['vm.orderKey']).toBeGreaterThanOrEqual(20)
      expect(counts['vm.derive'] ?? 0).toBe(0)
    } finally {
      await session?.close()
      await device.close()
    }
  })

  it('keeps general order-key (without primary: authorTimestampMs) incremental but honestly reports membership stability', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let session: ApplicationSession | undefined
    try {
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
        interpretation: { module: 'app/lamport', export: 'lamportOrder', mode: 'order-key' },
        imports: { 'app/lamport': LAMPORT_ORDER_KEY_INTERPRETER, 'app/notes': NOTES_REDUCER },
        topics: { notes: { module: 'app/notes' } },
      })
      session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
      // Lamport clock 2 authored at t=10, Lamport clock 1 authored at t=20 -> sorts by Lamport clock [1, 2]!
      await (await session.submit({ updates: [{ topic: 'notes', input: { label: 'second', lamport: 2 } }], authorTimestampMs: 10n })).materialized()
      await (await session.submit({ updates: [{ topic: 'notes', input: { label: 'first', lamport: 1 } }], authorTimestampMs: 20n })).materialized()
      const ordered = (await session.query('notes', null)).value as Array<{ label: string }>
      expect(ordered.map(x => x.label)).toEqual(['first', 'second'])

      await settleScope(session, device.identity.privateKey, 20)
      const settled = await session.settledReadView()
      expect(settled.kind).toBe('settled')
      if (settled.kind === 'settled') {
        try {
          expect(settled.capture.stability).toBe('membership')
        } finally {
          settled.capture.release()
        }
      }
    } finally {
      await session?.close()
      await device.close()
    }
  })

  it('runs append-only SMR settlementOrder and custom orderBatch without rewinding settled heights and unlocks prefix-stable effects', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let session: ApplicationSession | undefined
    try {
      const fx = effectReleaseProgram({
        format: 'chronolog-effect-program/v1',
        source: { topic: 'payment', query: 'intention' },
        capability: 'administrator',
        destinations: ['bank'],
      })
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
        interpretation: { module: 'chronolog/interpretation', export: 'settlementOrder', mode: 'append-only' },
        imports: { 'app/notes': NOTES_REDUCER, 'app/payment': PAYMENT_REDUCER, ...fx.imports },
        topics: { notes: { module: 'app/notes' }, payment: { module: 'app/payment' }, ...fx.topics },
        seals: fx.seals,
      })
      session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })

      // Height 1 settles op B (authored at t=100).
      await (await session.submit({ updates: [{ topic: 'notes', input: 'height1-t100' }], authorTimestampMs: 100n })).materialized()
      await settleScope(session, device.identity.privateKey, 100)

      // Height 2 settles op A (authored at t=150) AND op C (authored at t=105) -> strictly appended AFTER height 1!
      // Also author an op with OLDER timestamp t=120 that enters height 2: height 1 MUST stay first!
      await (await session.submit({ updates: [{ topic: 'notes', input: 'height2-t120' }], authorTimestampMs: 120n })).materialized()
      await (await session.submit({ updates: [{ topic: 'notes', input: 'height2-t105' }], authorTimestampMs: 105n })).materialized()
      await (await session.command('payment:pay', { amount: 77 }, { authorTimestampMs: 130n })).materialized()
      const ev = session.readEvents({ topics: ['payment'] }).events.at(-1)!
      const effects = createSessionEffects(session)
      await (await effects.request({ effectId: ev.id, payloadDigest: effectPayloadDigest(ev.payload), destination: 'bank' }, { authorTimestampMs: 140n })).materialized()
      await settleScope(session, device.identity.privateKey, 140)

      const settled = await session.settledReadView()
      expect(settled.kind).toBe('settled')
      if (settled.kind === 'settled') {
        try {
          expect(settled.capture.stability).toBe('prefix')
          expect(await settled.capture.view.query('notes', null)).toEqual(['height1-t100', 'height2-t105', 'height2-t120'])
        } finally {
          settled.capture.release()
        }
      }
      const released = await effects.release(ev.id)
      expect(released.kind).toBe('released')

      // Verify O(1) incremental append-only SMR scaling across 10 sequential heights (no full-cut derive, no settled rewinds).
      resetPerfCounters()
      for (let i = 0; i < 10; i++) {
        const ts = 200 + i
        await (await session.submit({
          updates: [{ topic: 'notes', input: `height-seq-${i}` }],
          authorTimestampMs: BigInt(ts),
        })).materialized()
        await settleScope(session, device.identity.privateKey, ts)
      }
      const counts = perfCounters()
      expect(counts['vm.derive'] ?? 0).toBe(0)
      expect(counts['vm.orderKey'] ?? 0).toBe(0)
      expect(counts['kernel.rewind'] ?? 0).toBe(0)
      const finalSettled = await session.settledReadView()
      expect(finalSettled.kind).toBe('settled')
      if (finalSettled.kind === 'settled') {
        try {
          const allNotes = await finalSettled.capture.view.query('notes', null) as string[]
          expect(allNotes.slice(0, 3)).toEqual(['height1-t100', 'height2-t105', 'height2-t120'])
          expect(allNotes.slice(3)).toEqual(Array.from({ length: 10 }, (_, i) => `height-seq-${i}`))
        } finally {
          finalSettled.capture.release()
        }
      }
    } finally {
      await session?.close()
      await device.close()
    }
  })

  it('orders each settled height by custom orderBatch(fee) and converges across arbitrary peer arrival permutations', async () => {
    await fc.assert(fc.asyncProperty(
      fc.array(fc.record({ id: fc.integer({ min: 1, max: 50 }), fee: fc.integer({ min: 0, max: 20 }) }), { minLength: 2, maxLength: 5 }),
      fc.array(fc.record({ id: fc.integer({ min: 51, max: 100 }), fee: fc.integer({ min: 0, max: 20 }) }), { minLength: 2, maxLength: 5 }),
      async (batch1, batch2) => {
        const devA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
        const devB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
        let a: ApplicationSession | undefined
        let b: ApplicationSession | undefined
        try {
          const genesis = await createLogGenesis({
            privateLog: false,
            executionEnvironment: 'on-log',
            creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, administrator: true, writer: true, reader: true },
            members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, writer: true, reader: true }],
            consensus: { partition: 'log', members: [devA.identity.publicKey], threshold: 1 },
            interpretation: { module: 'app/feebatch', export: 'feeBatchOrder', mode: 'append-only' },
            imports: { 'app/feebatch': FEE_BATCH_APPEND_INTERPRETER, 'app/notes': NOTES_REDUCER },
            topics: { notes: { module: 'app/notes' } },
          })
          a = await createApplicationSession({ device: devA, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
          b = await createApplicationSession({ device: devB, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })

          for (const [idx, item] of batch1.entries()) {
            await (await a.submit({ updates: [{ topic: 'notes', input: item }], authorTimestampMs: BigInt(100 + idx) })).materialized()
          }
          await settleScope(a, devA.identity.privateKey, 200)

          for (const [idx, item] of batch2.entries()) {
            await (await a.submit({ updates: [{ topic: 'notes', input: item }], authorTimestampMs: BigInt(250 + idx) })).materialized()
          }
          await settleScope(a, devA.identity.privateKey, 300)

          // Deliver facts in reverse order to peer B (adversarial arrival order!)
          const exported = await a.exportFacts()
          await b.mergeFacts({
            ...exported,
            publicOps: [...exported.publicOps].reverse(),
            evidence: [...exported.evidence].reverse(),
          })

          const sa = await a.settledReadView()
          const sb = await b.settledReadView()
          expect(sa.kind).toBe('settled')
          expect(sb.kind).toBe('settled')
          if (sa.kind === 'settled' && sb.kind === 'settled') {
            try {
              const va = await sa.capture.view.query('notes', null) as Array<{ id: number; fee: number }>
              const vb = await sb.capture.view.query('notes', null) as Array<{ id: number; fee: number }>
              expect(vb).toEqual(va)
              // Batch 1 fees must be descending and strictly precede Batch 2!
              const part1 = va.slice(0, batch1.length)
              const part2 = va.slice(batch1.length)
              expect(part1.every(x => x.id <= 50)).toBe(true)
              expect(part2.every(x => x.id >= 51)).toBe(true)
              for (let i = 1; i < part1.length; i++) expect(part1[i - 1]!.fee).toBeGreaterThanOrEqual(part1[i]!.fee)
              for (let i = 1; i < part2.length; i++) expect(part2[i - 1]!.fee).toBeGreaterThanOrEqual(part2[i]!.fee)
            } finally {
              sa.capture.release()
              sb.capture.release()
            }
          }
        } finally {
          await a?.close()
          await b?.close()
          await devA.close()
          await devB.close()
        }
      },
    ), { numRuns: 5 })
  })

  it('halts append-only height advancement when a settled batch member is missing and converges identically once delivered', async () => {
    const devA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let a: ApplicationSession | undefined
    let b: ApplicationSession | undefined
    try {
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, writer: true, reader: true }],
        consensus: { partition: 'log', members: [devA.identity.publicKey], threshold: 1 },
        interpretation: { module: 'chronolog/interpretation', export: 'settlementOrder', mode: 'append-only' },
        imports: { 'app/notes': NOTES_REDUCER },
        topics: { notes: { module: 'app/notes' } },
      })
      a = await createApplicationSession({ device: devA, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
      b = await createApplicationSession({ device: devB, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })

      // Height 1: op1 (authored at t=100)
      const op1 = await a.submit({ updates: [{ topic: 'notes', input: 'h1-t100' }], authorTimestampMs: 100n })
      await op1.materialized()
      await settleScope(a, devA.identity.privateKey, 100)

      // Height 2: op2 (t=150) & op3 (t=120) settled AFTER height 1!
      const op2 = await a.submit({ updates: [{ topic: 'notes', input: 'h2-t150' }], authorTimestampMs: 150n })
      const op3 = await a.submit({ updates: [{ topic: 'notes', input: 'h2-t120' }], authorTimestampMs: 120n })
      await op2.materialized()
      await op3.materialized()
      await settleScope(a, devA.identity.privateKey, 200)

      const exported = await a.exportFacts()
      const opIdOfRaw = (raw: Uint8Array): string => bytesToHex(operationIdDigest(decodeOperationCore(decodeSignedOperation(raw).coreBytes)))
      const op1Bytes = exported.publicOps.find(raw => opIdOfRaw(raw) === op1.id)!
      expect(op1Bytes).toBeDefined()
      const withoutOp1 = exported.publicOps.filter(raw => opIdOfRaw(raw) !== op1.id)
      expect(withoutOp1.length).toBe(exported.publicOps.length - 1)

      // Deliver height 1 & height 2 certificates + op2/op3, while WITHHOLDING op1!
      await b.mergeFacts({ ...exported, publicOps: withoutOp1 })
      const incomplete = await b.settledReadView()
      expect(incomplete.kind).not.toBe('settled')

      // Now deliver op1: replica B MUST advance height 1 then height 2 and match replica A byte-for-byte
      // (without our fix, B would have advanced height 2 first and appended op1 in the tail -> [h2-t120, h2-t150, h1-t100]!).
      await b.mergeFacts({ publicOps: [op1Bytes], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [] })
      const sa = await a.settledReadView()
      const sb = await b.settledReadView()
      expect(sa.kind).toBe('settled')
      expect(sb.kind).toBe('settled')
      if (sa.kind === 'settled' && sb.kind === 'settled') {
        try {
          const va = await sa.capture.view.query('notes', null)
          const vb = await sb.capture.view.query('notes', null)
          expect(va).toEqual(['h1-t100', 'h2-t120', 'h2-t150'])
          expect(vb).toEqual(va)
          expect(sb.capture.view.revision.stateRoot).toBe(sa.capture.view.revision.stateRoot)
        } finally {
          sa.capture.release()
          sb.capture.release()
        }
      }
      expect((await b.query('notes', null)).value).toEqual(['h1-t100', 'h2-t120', 'h2-t150'])
    } finally {
      await a?.close()
      await b?.close()
      await devA.close()
      await devB.close()
    }
  })

  it('prevents a single adversarial fact from stalling order-key or append-only logs', async () => {
    const POISON_ORDER_KEY = `
export const fragileOrder = {
  orderKey(fact) {
    const p = fact.updates[0]?.input;
    if (p && typeof p === 'object') {
      if (p.poison) throw new Error('boom');
      if (p.badOutput) return { notAnArray: true };
      if (p.spin) { let x = 0; while (true) x++; }
      return [p.priority ?? 0, fact.author];
    }
    return [0, fact.author];
  },
  derive() { throw new Error('never called'); },
};
`.trim()
    const POISON_APPEND_BATCH = `
export const fragileBatch = {
  orderBatch(facts) {
    if (facts.some(f => f.updates[0]?.input?.poison)) throw new Error('batch-boom');
    return [...facts].sort((a, b) => (b.updates[0]?.input?.fee ?? 0) - (a.updates[0]?.input?.fee ?? 0) || (a.id < b.id ? -1 : 1)).map(f => f.id);
  },
  derive() { throw new Error('never called'); },
};
`.trim()

    const devA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devA2 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devB2 = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let a1: ApplicationSession | undefined
    let b1: ApplicationSession | undefined
    let a2: ApplicationSession | undefined
    let b2: ApplicationSession | undefined
    try {
      // 1. order-key DoS resistance: throw, bad output, and infinite-loop fuel exhaustion omit ONLY the poison fact.
      const g1 = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, writer: true, reader: true }],
        interpretation: { module: 'app/fragile', export: 'fragileOrder', mode: 'order-key', primary: 'authorTimestampMs' },
        imports: { 'app/fragile': POISON_ORDER_KEY, 'app/notes': NOTES_REDUCER },
        topics: { notes: { module: 'app/notes' } },
        limits: { maxFuel: 1_500, maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 1024 * 1024, maxUpdatesPerOp: 16 },
      })
      a1 = await createApplicationSession({ device: devA, genesis: g1.genesisBytes, casNodes: g1.casNodes })
      b1 = await createApplicationSession({ device: devB, genesis: g1.genesisBytes, casNodes: g1.casNodes })
      await a1.submit({ updates: [{ topic: 'notes', input: { poison: true } }], authorTimestampMs: 10n })
      await a1.submit({ updates: [{ topic: 'notes', input: { badOutput: true } }], authorTimestampMs: 11n })
      await a1.submit({ updates: [{ topic: 'notes', input: { spin: true } }], authorTimestampMs: 12n })
      await (await a1.submit({ updates: [{ topic: 'notes', input: { ok: 'good-1', priority: 1 } }], authorTimestampMs: 20n })).materialized()
      await (await a1.submit({ updates: [{ topic: 'notes', input: { ok: 'good-2', priority: 2 } }], authorTimestampMs: 30n })).materialized()
      await b1.mergeFacts(await a1.exportFacts())
      expect((await a1.query('notes', null)).value).toEqual([{ ok: 'good-1', priority: 1 }, { ok: 'good-2', priority: 2 }])
      expect((await b1.query('notes', null)).value).toEqual((await a1.query('notes', null)).value)

      // 2. append-only DoS resistance: poison batch falls back deterministically to canonical order without stalling consensus.
      const g2 = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: devA2.identity.publicKey, wrapKey: devA2.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        members: [{ publicKey: devB2.identity.publicKey, wrapKey: devB2.wrapKey.publicKey, writer: true, reader: true }],
        consensus: { partition: 'log', members: [devA2.identity.publicKey], threshold: 1 },
        interpretation: { module: 'app/fragilebatch', export: 'fragileBatch', mode: 'append-only' },
        imports: { 'app/fragilebatch': POISON_APPEND_BATCH, 'app/notes': NOTES_REDUCER },
        topics: { notes: { module: 'app/notes' } },
      })
      a2 = await createApplicationSession({ device: devA2, genesis: g2.genesisBytes, casNodes: g2.casNodes })
      b2 = await createApplicationSession({ device: devB2, genesis: g2.genesisBytes, casNodes: g2.casNodes })
      await (await a2.submit({ updates: [{ topic: 'notes', input: { id: 'first', poison: true } }], authorTimestampMs: 10n })).materialized()
      await (await a2.submit({ updates: [{ topic: 'notes', input: { id: 'second', fee: 100 } }], authorTimestampMs: 20n })).materialized()
      await settleScope(a2, devA2.identity.privateKey, 20)
      await b2.mergeFacts(await a2.exportFacts())
      const sa2 = await a2.settledReadView()
      const sb2 = await b2.settledReadView()
      expect(sa2.kind).toBe('settled')
      expect(sb2.kind).toBe('settled')
      if (sa2.kind === 'settled' && sb2.kind === 'settled') {
        try {
          const va2 = await sa2.capture.view.query('notes', null)
          const vb2 = await sb2.capture.view.query('notes', null)
          expect(va2).toEqual([{ id: 'first', poison: true }, { id: 'second', fee: 100 }])
          expect(vb2).toEqual(va2)
        } finally {
          sa2.capture.release()
          sb2.capture.release()
        }
      }
    } finally {
      await a1?.close()
      await b1?.close()
      await a2?.close()
      await b2?.close()
      await devA.close()
      await devB.close()
      await devA2.close()
      await devB2.close()
    }
  })

  it('rejects raw on-log $admission.activateConsensus with topic scope on private logs without blocking later log consensus', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let session: ApplicationSession | undefined
    try {
      const genesis = await createLogGenesis({
        privateLog: true,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        imports: { 'app/notes': NOTES_REDUCER },
        topics: { notes: { module: 'app/notes' } },
      })
      session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes, epochKeys: new Map([[0, genesis.epoch0Key!]]) })
      const fakeVerifier = 'cas:sha256-' + 'a'.repeat(64)
      const rawBad = await (await session.submit({
        updates: [{
          topic: '$admission',
          input: {
            action: 'activateConsensus',
            consensus: {
              format: 'chronolog-consensus-contract/v1',
              epoch: 0,
              partition: { kind: 'topics', topics: ['notes'] },
              verifier: { module: fakeVerifier, export: 'default' },
              config: { members: [device.identity.publicKey], threshold: 1 },
            },
          },
        }],
      })).materialized()
      expect(rawBad.outcome).toBe('rejected')
      expect(rawBad.rejectionCode).toBe('consensus_private_topic_partition_forbidden')
      expect(session.admission.consensusPartitions()).toEqual([])

      // Activating valid 'log' consensus afterward MUST still succeed!
      const ok = await (await session.admission.activateConsensus({
        partition: 'log',
        members: [device.identity.publicKey],
        threshold: 1,
      })).materialized()
      expect(ok.outcome).toBe('accepted')
      expect(session.admission.consensus('log')?.contract.partition).toBe('log')
    } finally {
      await session?.close()
      await device.close()
    }
  })

  it('applies multiple disjoint append-only scopes coherently to both live view and settled views, and keeps order-key blind-host parity on private logs', async () => {
    const devA = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devB = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devFull = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const devBlind = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    let a: ApplicationSession | undefined
    let b: ApplicationSession | undefined
    let full: ApplicationSession | undefined
    let blind: ApplicationSession | undefined
    try {
      // 1. Multi-scope append-only live view coherence (using fee-descending orderBatch so settled order DIFFERS from chronological tail!)
      const scopeLedger: Partition = { kind: 'topics', topics: ['ledger'] }
      const scopeEscrow: Partition = { kind: 'topics', topics: ['escrow'] }
      const g = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, writer: true, reader: true }],
        consensus: [
          { partition: scopeLedger, members: [devA.identity.publicKey], threshold: 1 },
          { partition: scopeEscrow, members: [devB.identity.publicKey], threshold: 1 },
        ],
        interpretation: { module: 'app/feebatch', export: 'feeBatchOrder', mode: 'append-only' },
        imports: { 'app/feebatch': FEE_BATCH_APPEND_INTERPRETER, 'app/notes': NOTES_REDUCER },
        topics: { ledger: { module: 'app/notes' }, escrow: { module: 'app/notes' } },
      })
      a = await createApplicationSession({ device: devA, genesis: g.genesisBytes, casNodes: g.casNodes })
      b = await createApplicationSession({ device: devB, genesis: g.genesisBytes, casNodes: g.casNodes })

      // Ledger (scope 1): t=100 has low fee=1, t=120 has high fee=99 -> settled batch puts fee=99 FIRST!
      await (await a.submit({ updates: [{ topic: 'ledger', input: { id: 'L-low', fee: 1 } }], authorTimestampMs: 100n })).materialized()
      await (await a.submit({ updates: [{ topic: 'ledger', input: { id: 'L-high', fee: 99 } }], authorTimestampMs: 120n })).materialized()
      await settleScope(a, devA.identity.privateKey, 120, scopeLedger)

      // Escrow (scope 2 — previously ignored in live view!): t=100 has low fee=1, t=120 has high fee=99 -> settled batch MUST put fee=99 FIRST in live view too!
      await (await b.submit({ updates: [{ topic: 'escrow', input: { id: 'E-low', fee: 1 } }], authorTimestampMs: 100n })).materialized()
      await (await b.submit({ updates: [{ topic: 'escrow', input: { id: 'E-high', fee: 99 } }], authorTimestampMs: 120n })).materialized()
      await settleScope(b, devB.identity.privateKey, 120, scopeEscrow)

      // Cross-sync in opposite orders
      const expA = await a.exportFacts()
      const expB = await b.exportFacts()
      await a.mergeFacts(expB)
      await b.mergeFacts(expA)

      // BOTH scopes must reflect fee-descending settled order in BOTH live views AND settledReadView!
      expect((await a.query('ledger', null)).value).toEqual([{ id: 'L-high', fee: 99 }, { id: 'L-low', fee: 1 }])
      expect((await a.query('escrow', null)).value).toEqual([{ id: 'E-high', fee: 99 }, { id: 'E-low', fee: 1 }])
      expect((await b.query('ledger', null)).value).toEqual([{ id: 'L-high', fee: 99 }, { id: 'L-low', fee: 1 }])
      expect((await b.query('escrow', null)).value).toEqual([{ id: 'E-high', fee: 99 }, { id: 'E-low', fee: 1 }])
      const se = await a.settledReadView({ partition: scopeEscrow })
      expect(se.kind).toBe('settled')
      if (se.kind === 'settled') {
        try { expect(await se.capture.view.query('escrow', null)).toEqual([{ id: 'E-high', fee: 99 }, { id: 'E-low', fee: 1 }]) }
        finally { se.capture.release() }
      }
      await a.close(); a = undefined
      await b.close(); b = undefined

      // 2. Blind host + order-key comparator consistency on a private log
      const gp = await createLogGenesis({
        privateLog: true,
        executionEnvironment: 'on-log',
        creator: { publicKey: devFull.identity.publicKey, wrapKey: devFull.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        interpretation: { module: 'app/priority', export: 'priorityOrder', mode: 'order-key', primary: 'authorTimestampMs' },
        imports: { 'app/priority': PRIORITY_ORDER_KEY_INTERPRETER, 'app/notes': NOTES_REDUCER },
        topics: { notes: { module: 'app/notes' } },
      })
      full = await createApplicationSession({ device: devFull, genesis: gp.genesisBytes, casNodes: gp.casNodes, epochKeys: new Map([[0, gp.epoch0Key!]]) })
      blind = await createApplicationSession({ device: devBlind, genesis: gp.genesisBytes, casNodes: gp.casNodes, blindHostMode: true })
      await (await full.submit({ updates: [{ topic: 'notes', input: { label: 'priv-1', priority: 2 } }], authorTimestampMs: 10n })).materialized()
      await (await full.submit({ updates: [{ topic: 'notes', input: { label: 'priv-2', priority: 1 } }], authorTimestampMs: 10n })).materialized()
      await blind.mergeFacts(await full.exportFacts({ includePrivateCas: false }))
      expect(blind.partitionRoots().public).toEqual(full.partitionRoots().public)
      expect(((await full.query('notes', null)).value as Array<{ label: string }>).map(x => x.label)).toEqual(['priv-1', 'priv-2'])
    } finally {
      await a?.close()
      await b?.close()
      await full?.close()
      await blind?.close()
      await devA.close()
      await devB.close()
      await devFull.close()
      await devBlind.close()
    }
  })

  it('fast-check: on-log $admission partition normalization & overlap matches @chronolog/authority/settlement identically', async () => {
    const partitionArb: fc.Arbitrary<Partition> = fc.oneof(
      fc.constant('public' as const),
      fc.constant('log' as const),
      fc.uniqueArray(fc.constantFrom('alpha', 'beta', 'gamma', 'delta'), { minLength: 1, maxLength: 3 })
        .map(topics => ({ kind: 'topics' as const, topics })),
    )
    await fc.assert(fc.asyncProperty(partitionArb, partitionArb, async (s1, s2) => {
      const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      try {
        const g = await createLogGenesis({
          privateLog: false,
          executionEnvironment: 'on-log',
          creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, administrator: true, writer: true, reader: true },
          consensus: { partition: s1, members: [dev.identity.publicKey], threshold: 1 },
          imports: { 'app/notes': NOTES_REDUCER },
          topics: { alpha: { module: 'app/notes' }, beta: { module: 'app/notes' }, gamma: { module: 'app/notes' }, delta: { module: 'app/notes' } },
        })
        const s = await createApplicationSession({ device: dev, genesis: g.genesisBytes, casNodes: g.casNodes })
        try {
          const n1 = normalizePartition(s1)
          const n2 = normalizePartition(s2)
          const sameKey = partitionKey(n1) === partitionKey(n2)
          const overlaps = partitionsOverlap(n1, n2)
          const res = await (await s.admission.activateConsensus({
            partition: s2,
            members: [dev.identity.publicKey],
            threshold: 1,
          })).materialized()
          if (sameKey) {
            expect(res.outcome).toBe('rejected')
            expect(res.rejectionCode).toBe('consensus_already_active')
          } else if (overlaps) {
            expect(res.outcome).toBe('rejected')
            expect(res.rejectionCode).toBe('consensus_partition_overlap')
          } else {
            expect(res.outcome).toBe('accepted')
            // Query with reversed topic order to verify canonical normalization in $admission.query!
            const lookup = typeof s2 === 'object' && s2.kind === 'topics'
              ? { kind: 'topics' as const, topics: [...s2.topics].reverse() }
              : s2
            const queried = (await s.query('$admission', { kind: 'consensus', partition: lookup })).value as { partition: Partition } | null
            expect(queried).not.toBeNull()
            expect(partitionKey(normalizePartition(queried!.partition))).toBe(partitionKey(n2))
          }
        } finally {
          await s.close()
        }
      } finally {
        await dev.close()
      }
    }), { numRuns: 12 })
  })
})
