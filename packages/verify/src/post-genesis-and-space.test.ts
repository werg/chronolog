import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'
import { MemoryBytesStore } from '@chronolog/records'
import { decodeEncryptedEnvelope, decodeSignedOperation, encodeEncryptedEnvelope, encodeSignedOperation, envelopeAad, type JsonValue } from '@chronolog/protocol'
import { signSettlementStatement } from '@chronolog/authority/settlement'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
} from '@chronolog/peer-session'
import { createApplicationOwner } from '@chronolog/peer-session/worker'
import { connectApplicationOwner } from '@chronolog/peer-session/browser'
import {
  createEffectDeliverySupervisor,
  createSessionEffects,
  createTransactionalEffectSink,
  effectPayloadDigest,
  effectReleaseProgram,
  type EffectSink,
} from '@chronolog/peer-session/effects'
import {
  createApplicationSpace,
  defineApplicationSpace,
  openDefinedApplicationSpace,
} from '@chronolog/peer-session/space'

const COUNTER_SOURCE = `
import { defineReducer } from 'chronolog/reducer';
export default defineReducer({
  initialState: 0,
  commands: {
    add: {
      input: { type: 'integer' },
      run(state, delta) { return state + delta; },
    },
  },
  queries: {
    total: {
      input: { type: 'null' },
      run(state) { return state; },
    },
  },
});
`.trim()

const PAYMENT_SOURCE = `
import { defineReducer } from 'chronolog/reducer';
export default defineReducer({
  initialState: null,
  commands: {
    pay: {
      input: { type: 'object', properties: { amount: { type: 'integer' } }, required: ['amount'] },
      run(state, args, tx, ctx) {
        return {
          state: { id: ctx.effectId('payment'), topic: 'payment', payload: args },
          events: [{ slot: 'payment', topic: 'payment', payload: args }],
        };
      },
    },
  },
  queries: {
    intention: {
      input: { type: 'object', properties: { effectId: { type: 'string' } }, required: ['effectId'] },
      run(state, input) { return state && state.id === input.effectId ? state : null; },
    },
  },
});
`.trim()

class FaultyBatchStore extends MemoryBytesStore {
  failNext = false
  override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>): Promise<boolean> {
    const res = await super.conditionalBatch(...args)
    if (this.failNext) {
      this.failNext = false
      throw new Error('injected-lost-ack')
    }
    return res
  }
}

describe('post-genesis on-log consensus activation, WorkerApplicationSession forwarding, and declarative ApplicationSpace', () => {
  it('monotonically activates consensus post-genesis in $admission, rejects re-activation, and unlocks settledReadView + effects', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const effectsProgram = effectReleaseProgram({
      format: 'chronolog-effect-program/v1',
      source: { topic: 'payment', query: 'intention' },
      capability: 'administrator',
      destinations: ['ledger'],
    })
    const created = await createLogGenesis({
      privateLog: false,
      executionEnvironment: 'on-log',
      creator: { publicKey: device.identity.publicKey, administrator: true, writer: true },
      imports: { 'app/payment': PAYMENT_SOURCE, ...effectsProgram.imports },
      topics: { payment: { module: 'app/payment' }, ...effectsProgram.topics },
      seals: effectsProgram.seals,
    })
    const session = await createApplicationSession({
      device,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
    })
    try {
      // Starts purely local-first with zero consensus contract.
      expect(session.admission.consensus()).toBeNull()
      expect((await session.settledReadView()).kind).toBe('unsupported')

      // Author an ordinary command before activating consensus.
      const pay = await session.command('payment:pay', { amount: 42 }, { authorTimestampMs: 10n })
      expect((await pay.materialized()).outcome).toBe('accepted')

      // Activate epoch-0 consensus on-log post-genesis via $admission.
      const act1 = await session.admission.activateConsensus(
        { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
        { authorTimestampMs: 15n },
      )
      expect((await act1.materialized()).outcome).toBe('accepted')
      expect(session.admission.consensus()?.contract.epoch).toBe(0)
      expect(session.admission.consensus()?.contract.partition).toBe('log')

      // Write-once & disjointness invariants: overlapping scope and duplicate scope are rejected.
      const actOverlap = await session.admission.activateConsensus(
        { partition: 'public', members: [device.identity.publicKey], threshold: 1 },
        { authorTimestampMs: 16n },
      )
      const actOverlapOutcome = await actOverlap.materialized()
      expect(actOverlapOutcome.outcome).toBe('rejected')
      expect(actOverlapOutcome.rejectionCode).toBe('consensus_partition_overlap')

      const actDup = await session.admission.activateConsensus(
        { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
        { authorTimestampMs: 17n },
      )
      const actDupOutcome = await actDup.materialized()
      expect(actDupOutcome.outcome).toBe('rejected')
      expect(actDupOutcome.rejectionCode).toBe('consensus_already_active')
      expect(session.admission.consensus()?.contract.partition).toBe('log')

      // Request and settle an effect under the newly activated consensus contract.
      const ev = session.readEvents({ topics: ['payment'] }).events.at(-1)!
      const effects = createSessionEffects(session)
      const req = await effects.request(
        { effectId: ev.id, payloadDigest: effectPayloadDigest(ev.payload), destination: 'ledger' },
        { authorTimestampMs: 20n },
      )
      expect((await req.materialized()).outcome).toBe('accepted')

      const prepared = await session.admission.prepareSettlement({ throughMs: 20 })
      expect(prepared.kind).toBe('prepared')
      if (prepared.kind !== 'prepared') return
      const sig = await signSettlementStatement(prepared.statement, device.identity.privateKey)
      await session.admission.submitEvidence([{
        kind: 'settlement',
        payload: prepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [sig] }, readiness: null },
      }])

      const settled = await session.settledReadView()
      expect(settled.kind).toBe('settled')
      if (settled.kind !== 'settled') return
      expect(settled.capture.stability).toBe('prefix')
      settled.capture.release()

      const released = await effects.release(ev.id)
      expect(released.kind).toBe('released')
      if (released.kind !== 'released') return
      const sink = createTransactionalEffectSink({
        store: new MemoryBytesStore(),
        session,
        destination: 'ledger',
        initialState: 0,
        transition: (s, p) => ({ state: Number(s) + Number((p as { amount: number }).amount), result: { ok: true } }),
      })
      const sup = createEffectDeliverySupervisor({ store: new MemoryBytesStore(), owner: effects.owner, sink })
      expect((await sup.execute({ release: released.release })).status).toBe('completed')
      expect(await sink.readState()).toBe(42)
    } finally {
      await session.close()
      await device.close()
    }
  })

  it('enforces exact envelope authentication across warm store reopen after post-genesis private log consensus activation', async () => {
    const store = new MemoryBytesStore()
    let device = await openApplicationDevice({ store, create: true })
    const created = await createLogGenesis({
      privateLog: true,
      executionEnvironment: 'on-log',
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true },
      imports: { 'app/counter': COUNTER_SOURCE },
      topics: { counter: { module: 'app/counter' } },
    })
    let session = await createApplicationSession({
      device,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]),
    })
    try {
      const rot = await session.rotateEpoch({ newEpochKey: created.epoch0Key!, authorTimestampMs: 1n })
      expect((await rot.operation.materialized()).outcome).toBe('accepted')
      const addGood = await session.command('counter:add', 10, { operationId: 'good-op', authorTimestampMs: 10n })
      expect((await addGood.materialized()).outcome).toBe('accepted')

      // Activate log-scoped consensus post-genesis on the private log.
      const activate = await session.admission.activateConsensus(
        { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
        { authorTimestampMs: 12n },
      )
      expect((await activate.materialized()).outcome).toBe('accepted')

      // Craft an AEAD-valid forged envelope carrying the exact same coreBytes as good-op with a corrupted ML-DSA signature.
      const exported = await session.exportFacts({ includePrivateCas: true })
      const goodEnvRaw = exported.encryptedEnvelopes[0]!
      const goodEnv = decodeEncryptedEnvelope(goodEnvRaw)
      const aad = envelopeAad(goodEnv.logId, goodEnv.opId, goodEnv.author, 'default')
      const plain = await decryptEpochPayload(created.epoch0Key!, { epoch: BigInt(goodEnv.epoch), nonce: goodEnv.nonce, ciphertext: goodEnv.ciphertext }, aad)
      const decoded = decodeSignedOperation(plain)
      const badSig = Uint8Array.from(decoded.signature)
      badSig[0] = (badSig[0]! ^ 0xff) & 0xff
      const forgedPlaintext = encodeSignedOperation({ coreBytes: decoded.coreBytes, signature: badSig })
      const encrypted = await encryptEpochPayload(created.epoch0Key!, BigInt(goodEnv.epoch), forgedPlaintext, aad)
      const forgedEnv = encodeEncryptedEnvelope({
        version: 1,
        logId: goodEnv.logId,
        opId: goodEnv.opId,
        author: goodEnv.author,
        epoch: goodEnv.epoch,
        nonce: encrypted.nonce,
        ciphertext: encrypted.ciphertext,
      })
      await session.close()

      // Settle ONLY forgedEnv on a clean blind/verifier session, then import that certificate into the reopened warm store!
      const verifierStore = new MemoryBytesStore()
      const verifierDev = await openApplicationDevice({ store: verifierStore, create: true })
      const verifier = await createApplicationSession({
        device: verifierDev,
        genesis: created.genesisBytes,
        casNodes: created.casNodes,
        epochKeys: new Map([[0, created.epoch0Key!]]),
      })
      await verifier.mergeFacts({
        publicOps: exported.publicOps,
        encryptedEnvelopes: [forgedEnv],
        casNodes: exported.casNodes,
        retentions: [],
        evidence: [],
      })
      const prepared = await verifier.admission.prepareSettlement({ throughMs: 20 })
      expect(prepared.kind).toBe('prepared')
      if (prepared.kind !== 'prepared') throw new Error('expected prepared')
      device = await openApplicationDevice({ store })
      const sig = await signSettlementStatement(prepared.statement, device.identity.privateKey)
      const cert = {
        kind: 'settlement' as const,
        payload: prepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [sig] }, readiness: null },
      }
      const deltaCasNodes = (await verifier.exportFacts({ includePrivateCas: false })).casNodes
      await verifier.close()

      // Remove E_good from the store so only local-pending + materialized-cache + forgedEnv remain, then reopen!
      for (const key of await store.keys('')) {
        if (key.includes('/enc-env/')) await store.delete(key)
      }
      session = await createApplicationSession({
        device,
        genesis: created.genesisBytes,
        casNodes: created.casNodes,
        epochKeys: new Map([[0, created.epoch0Key!]]),
      })
      await session.mergeFacts({
        publicOps: [],
        encryptedEnvelopes: [forgedEnv],
        casNodes: deltaCasNodes,
        retentions: [],
        evidence: [cert],
      })
      const settled = await session.settledReadView()
      expect(settled.kind).toBe('settled')
      if (settled.kind !== 'settled') return
      // forgedEnv MUST resolve as a non-operation (0), NEVER authenticated via cached core ID (10)!
      expect(await settled.capture.view.query('counter', { query: 'total', arguments: null })).toBe(0)
      settled.capture.release()
    } finally {
      await session.close()
      await device.close()
    }
  })

  it('forwards admission.consensus, activateConsensus, prepareSettlement, and settledReadView over WorkerApplicationSession with capability gates', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const created = await createLogGenesis({
      privateLog: false,
      executionEnvironment: 'on-log',
      creator: { publicKey: device.identity.publicKey, administrator: true, writer: true },
      imports: { 'app/counter': COUNTER_SOURCE },
      topics: { counter: { module: 'app/counter' } },
    })
    const session = await createApplicationSession({
      device,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
    })
    const owner = createApplicationOwner(session)
    const chFull = new MessageChannel()
    const chRestricted = new MessageChannel()
    owner.attach(chFull.port1)
    owner.attach(chRestricted.port1, { capabilities: ['queries'] })
    const full = await connectApplicationOwner(chFull.port2, { applicationId: session.applicationId })
    const restricted = await connectApplicationOwner(chRestricted.port2, { applicationId: session.applicationId })
    try {
      expect(await full.admission.consensus()).toBeNull()
      expect((await full.settledReadView()).kind).toBe('unsupported')

      // Restricted endpoint cannot activateConsensus or prepareSettlement.
      await expect(restricted.admission.activateConsensus({ partition: 'log', members: [device.identity.publicKey], threshold: 1 }))
        .rejects.toThrow('ENDPOINT_CAPABILITY_FORBIDDEN')
      await expect(restricted.admission.prepareSettlement({ throughMs: 10 }))
        .rejects.toThrow('ENDPOINT_CAPABILITY_FORBIDDEN')

      // Full endpoint activates consensus on-log, authors a command, settles, and reads via WorkerSettledReadView.
      const act = await full.admission.activateConsensus({ partition: 'log', members: [device.identity.publicKey], threshold: 1 }, { authorTimestampMs: 5n })
      expect((await act.materialized()).outcome).toBe('accepted')
      expect((await full.admission.consensus())?.contract.epoch).toBe(0)

      const op = await full.command('counter:add', 7, { authorTimestampMs: 10n })
      expect((await op.materialized()).outcome).toBe('accepted')

      const prepared = await full.admission.prepareSettlement({ throughMs: 10 })
      expect(prepared.kind).toBe('prepared')
      if (prepared.kind !== 'prepared') return
      const sig = await signSettlementStatement(prepared.statement, device.identity.privateKey)
      await full.admission.submitEvidence([{
        kind: 'settlement',
        payload: prepared.statement as unknown as JsonValue,
        data: { commit: { signatures: [sig] }, readiness: null },
      }])

      const settled = await restricted.settledReadView()
      expect(settled.kind).toBe('settled')
      if (settled.kind !== 'settled') return
      expect(settled.capture.stability).toBe('prefix')
      expect(await settled.capture.view.query('counter', { query: 'total', arguments: null })).toBe(7)
      await settled.capture.release()
    } finally {
      await full.detach()
      await restricted.detach()
      await owner.close()
      await device.close()
    }
  })

  it('composes mixed open, consensus, and sealed-effects owners in defineApplicationSpace with sovereign on-log directory & dynamic addOwner', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const def = defineApplicationSpace({
      owners: {
        documents: {
          privateLog: true,
          consensus: 'open',
          imports: { 'app/counter': COUNTER_SOURCE },
          topics: { counter: { module: 'app/counter' } },
        },
        payouts: {
          privateLog: false,
          consensus: { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
          imports: { 'app/payment': PAYMENT_SOURCE },
          topics: { payment: { module: 'app/payment' } },
          effects: {
            config: {
              format: 'chronolog-effect-program/v1',
              source: { topic: 'payment', query: 'intention' },
              capability: 'administrator',
              destinations: ['bank'],
            },
          },
        },
      },
    })
    const created = await createApplicationSpace(def, {
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true },
    })
    const managed = await openDefinedApplicationSpace({
      store,
      device,
      directory: created.directory,
      owners: created.owners,
    })
    try {
      const list = await managed.owners()
      expect(list.map(o => [o.name, o.consensusPartition])).toEqual([
        ['documents', 'open'],
        ['payouts', 'log'],
      ])

      const docs = await managed.owner('documents')
      const payouts = await managed.owner('payouts')
      try {
        expect(docs.session.admission.consensus()).toBeNull()
        expect(payouts.session.admission.consensus()?.contract.partition).toBe('log')
        expect(payouts.session.genesis.executionEnvironment).toBe('on-log')

        await (await docs.session.command('counter:add', 3)).materialized()
        expect((await docs.session.query('counter:total', null)).value).toBe(3)

        // Dynamically introduce a brand-new consensus-backed owner on-log post-genesis!
        const added = await managed.addOwner('bookings', {
          privateLog: false,
          executionEnvironment: 'on-log',
          consensus: { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
          imports: { 'app/counter': COUNTER_SOURCE },
          topics: { counter: { module: 'app/counter' } },
        })
        try {
          expect(added.lease.session.admission.consensus()?.contract.epoch).toBe(0)
          expect((await managed.owners()).map(o => o.name)).toEqual(['bookings', 'documents', 'payouts'])
        } finally {
          await added.lease.release()
        }

        // Another peer syncing ONLY the directory log discovers all 3 owners automatically.
        const peerStore = new MemoryBytesStore()
        const peerDevice = await openApplicationDevice({ store: peerStore, create: true })
        const peerDir = await createApplicationSession({
          device: peerDevice,
          genesis: created.directory.genesisBytes,
          casNodes: created.directory.casNodes,
        })
        try {
          await peerDir.mergeFacts(await managed.directory.exportFacts())
          const discovered = (await peerDir.query('space', { kind: 'owners' })).value as readonly { name: string; logId: string }[]
          expect(discovered.map(o => o.name)).toEqual(['bookings', 'documents', 'payouts'])
        } finally {
          await peerDir.close()
          await peerDevice.close()
        }

        // Retiring an owner hides it from active listings while retaining provenance.
        await managed.retireOwner('bookings')
        expect((await managed.owners()).map(o => o.name)).toEqual(['documents', 'payouts'])
        expect((await managed.owners({ includeRetired: true })).map(o => [o.name, o.retired])).toEqual([
          ['bookings', true],
          ['documents', false],
          ['payouts', false],
        ])
      } finally {
        await docs.release()
        await payouts.release()
      }
    } finally {
      await managed.close()
      await device.close()
    }
  })

  it('fuzzes multi-worker effect delivery across injected lost-ACKs, lease expirations, and concurrent retries', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const effectsProgram = effectReleaseProgram({
      format: 'chronolog-effect-program/v1',
      source: { topic: 'payment', query: 'intention' },
      capability: 'administrator',
      destinations: ['ledger'],
    })
    const created = await createLogGenesis({
      privateLog: false,
      executionEnvironment: 'on-log',
      creator: { publicKey: device.identity.publicKey, administrator: true, writer: true },
      consensus: { partition: 'log', members: [device.identity.publicKey], threshold: 1 },
      imports: { 'app/payment': PAYMENT_SOURCE, ...effectsProgram.imports },
      topics: { payment: { module: 'app/payment' }, ...effectsProgram.topics },
      seals: effectsProgram.seals,
    })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    try {
      const pay = await session.command('payment:pay', { amount: 25 }, { authorTimestampMs: 10n })
      expect((await pay.materialized()).outcome).toBe('accepted')
      const ev = session.readEvents({ topics: ['payment'] }).events.at(-1)!
      const effects = createSessionEffects(session)
      expect((await (await effects.request({ effectId: ev.id, payloadDigest: effectPayloadDigest(ev.payload), destination: 'ledger' }, { authorTimestampMs: 20n })).materialized()).outcome).toBe('accepted')
      const prepared = await session.admission.prepareSettlement({ throughMs: 20 })
      if (prepared.kind !== 'prepared') throw new Error('expected prepared')
      const sig = await signSettlementStatement(prepared.statement, device.identity.privateKey)
      await session.admission.submitEvidence([{ kind: 'settlement', payload: prepared.statement as unknown as JsonValue, data: { commit: { signatures: [sig] }, readiness: null } }])
      const rel = await effects.release(ev.id)
      if (rel.kind !== 'released') throw new Error('expected released')

      await fc.assert(fc.asyncProperty(
        fc.array(fc.record({ lostAck: fc.boolean(), lostReply: fc.boolean(), advanceClockMs: fc.integer({ min: 0, max: 2000 }) }), { minLength: 1, maxLength: 8 }),
        async schedule => {
          const senderStore = new FaultyBatchStore()
          const sinkStore = new MemoryBytesStore()
          const target = createTransactionalEffectSink({
            store: sinkStore,
            session,
            destination: 'ledger',
            initialState: 0,
            transition: (s, p) => ({ state: Number(s) + Number((p as { amount: number }).amount), result: { posted: true } }),
          })
          let clock = 1000
          for (const step of schedule) {
            clock += step.advanceClockMs
            senderStore.failNext = step.lostAck
            const sink: EffectSink = {
              contract: target.contract,
              lookup: req => target.lookup(req),
              dispatch: async req => {
                const receipt = await target.dispatch(req)
                if (step.lostReply) throw new Error('reply-dropped')
                return receipt
              },
            }
            const sup = createEffectDeliverySupervisor({ store: senderStore, owner: effects.owner, sink, now: () => clock, dispatchTimeoutMs: 500 })
            try { await sup.execute({ release: rel.release }) } catch { /* injected lost-ack */ }
          }
          // Final clean reconciliation must always reach completed with EXACTLY ONE business transition (25).
          senderStore.failNext = false
          clock += 5000
          const finalSup = createEffectDeliverySupervisor({ store: senderStore, owner: effects.owner, sink: target, now: () => clock, dispatchTimeoutMs: 500 })
          const finalRec = await finalSup.execute({ release: rel.release })
          expect(finalRec.status).toBe('completed')
          expect(await target.readState()).toBe(25)
          expect(bytesToHex(hexToBytes(finalRec.effectId))).toBe(ev.id)
        },
      ), { numRuns: 15 })
    } finally {
      await session.close()
      await device.close()
    }
  })
})
