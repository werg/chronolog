import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { normalizeJsonValue } from '@chronolog/protocol'
import { signSettlementStatement, type SettlementScope } from '@chronolog/authority/settlement'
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
  scope?: SettlementScope,
) {
  const prepared = await session.admission.prepareSettlement({ throughMs, ...(scope === undefined ? {} : { scope }) })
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
      const ledgerScope: SettlementScope = { kind: 'topics', topics: ['ledger'] }
      const escrowScope: SettlementScope = { kind: 'topics', topics: ['escrow'] }
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: deviceA.identity.publicKey, wrapKey: deviceA.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { scope: ledgerScope, members: [deviceA.identity.publicKey], threshold: 1 },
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
      expect(crossOut.rejectionCode).toBe('settlement:cross_scope_write')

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

      const settledLedger = await session.settledReadView({ scope: ledgerScope })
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
        { scope: { kind: 'topics', topics: ['escrow', 'ledger'] }, members: [deviceB.identity.publicKey], threshold: 1 },
        { authorTimestampMs: 12n },
      )
      expect((await overlap.materialized()).rejectionCode).toBe('consensus_scope_overlap')

      const actEscrow = await session.admission.activateConsensus(
        { scope: escrowScope, members: [deviceB.identity.publicKey], threshold: 1 },
        { authorTimestampMs: 14n },
      )
      expect((await actEscrow.materialized()).outcome).toBe('accepted')
      expect(session.admission.consensusScopes()).toHaveLength(2)

      const e1 = await session.submit({ updates: [{ topic: 'escrow', input: 'hold-1' }], authorTimestampMs: 18n })
      expect((await e1.materialized()).outcome).toBe('accepted')
      await settleScope(session, deviceB.identity.privateKey, 20, escrowScope)

      const settledEscrow = await session.settledReadView({ scope: escrowScope })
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
      const payScope: SettlementScope = { kind: 'topics', topics: ['effects', 'payment'] }
      const genesis = await createLogGenesis({
        privateLog: false,
        executionEnvironment: 'on-log',
        creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
        consensus: { scope: payScope, members: [device.identity.publicKey], threshold: 1 },
        imports: { 'app/payment': PAYMENT_REDUCER, 'app/notes': NOTES_REDUCER, ...fx.imports },
        topics: { payment: { module: 'app/payment' }, notes: { module: 'app/notes' }, ...fx.topics },
        seals: fx.seals,
      })
      session = await createApplicationSession({ device, genesis: genesis.genesisBytes, casNodes: genesis.casNodes })
      await (await session.submit({ updates: [{ topic: 'notes', input: 'unsettled-note' }], authorTimestampMs: 5n })).materialized()
      await (await session.command('payment:pay', { amount: 99 }, { authorTimestampMs: 10n })).materialized()
      const ev = session.readEvents({ topics: ['payment'] }).events.at(-1)!
      const effects = createSessionEffects(session, { scope: payScope })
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
        consensus: { scope: { kind: 'topics', topics: ['secret'] }, members: [device.identity.publicKey], threshold: 1 },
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
      const groupScope: SettlementScope = { kind: 'group', group: ledgerGroup }

      // Post-genesis activation of consensus strictly for `ledgerGroup`!
      const act = await session.admission.activateConsensus({
        scope: groupScope,
        members: [device.identity.publicKey],
        threshold: 1,
      })
      expect((await act.materialized()).outcome).toBe('accepted')

      // Write both an unsettled `default`-group op and a `ledgerGroup` op.
      const base = BigInt(Date.now()) + 2000n
      expect((await (await session.submit({ updates: [{ topic: 'notes', input: 'open-private' }], authorTimestampMs: base })).materialized()).outcome).toBe('accepted')
      expect((await (await session.submit({ updates: [{ topic: 'ledger', input: 'settled-private' }], authorTimestampMs: base + 10n })).materialized()).outcome).toBe('accepted')

      await settleScope(session, device.identity.privateKey, Number(base + 10n), groupScope)

      const settled = await session.settledReadView({ scope: groupScope })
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
        consensus: { scope: 'log', members: [device.identity.publicKey], threshold: 1 },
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
        consensus: { scope: 'log', members: [device.identity.publicKey], threshold: 1 },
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
        consensus: { scope: 'log', members: [device.identity.publicKey], threshold: 1 },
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
            consensus: { scope: 'log', members: [devA.identity.publicKey], threshold: 1 },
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
})
