import { mkdtempSync, rmSync, lstatSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { generateSigningKeyPair, normalizeJsonValue } from '@chronolog/protocol'
import { signSettlementStatement } from '../../authority/src/settlement.js'
import { effectFixture, effectOwner, payment, PAYMENT_SOURCE } from '../../../test/effect-fixtures.js'
import { MemoryBytesStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { createEffectDeliverySupervisor, createTransactionalEffectSink, type EffectSink } from '../../peer-session/src/effect-delivery.js'
import { createSessionEffects, type VerifiedEffectRelease } from '../../peer-session/src/effect-release.js'
import type { ApplicationSession } from '../../peer-session/src/session.js'
import { effectPayloadDigest } from '../../protocol/src/effect-values.js'

class LostAcknowledgmentStore extends MemoryBytesStore {
  failAt = 0
  calls = 0
  override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>): Promise<boolean> {
    const result = await super.conditionalBatch(...args)
    if (++this.calls === this.failAt) throw new Error('lost-durable-acknowledgment')
    return result
  }
}
function recipient(session: ApplicationSession, store = new MemoryBytesStore()) {
  return createTransactionalEffectSink({ store, session, destination: 'ledger', initialState: 0,
    transition: (state, payload) => ({ state: Number(state) + Number((payload as { amount: number }).amount),
      result: { posted: true } }) })
}

describe('effects through the common source settlement', () => {
  it('requires an exact accepted on-log release and a genuine source-settled capture, never inclusion flags or copied tokens', async () => {
    const f = await effectOwner(), projection = await payment(f.session)
    try {
      expect((await f.effects.release(projection.id)).kind).toBe('pending')
      const op = await f.effects.request({ effectId: projection.id, destination: 'ledger', payloadDigest: effectPayloadDigest(projection.payload) }, { authorTimestampMs: 20n })
      expect((await op.materialized()).outcome).toBe('accepted')
      expect((await f.effects.release(projection.id)).kind).toBe('pending')
      await f.settle(20)
      const result = await f.effects.release(projection.id)
      expect(result.kind).toBe('released')
      if (result.kind !== 'released') return
      const supervisor = createEffectDeliverySupervisor({ store: new MemoryBytesStore(), owner: f.effects.owner, sink: recipient(f.session) })
      for (const token of [structuredClone(result.release), { finalized: true, materialized: { outcome: 'accepted' } }])
        await expect(supervisor.execute({ release: token as VerifiedEffectRelease })).rejects.toThrow('EFFECT_RELEASE_NOT_VERIFIED')
      const substituted = { ...f.session.genesis, initialTopics: { ...f.session.genesis.initialTopics, effects: { forged: true } } }
      expect(() => createSessionEffects({ logId: f.session.logId, genesis: substituted } as unknown as ApplicationSession)).toThrow('EFFECT_SOURCE_MISMATCH')
      const settled = await f.session.settledReadView()
      if (settled.kind !== 'settled') throw new Error(JSON.stringify(settled))
      const fake = { logId: f.session.logId, genesis: f.session.genesis,
        settledReadView: async () => ({ ...settled, capture: { ...settled.capture } }) } as unknown as ApplicationSession
      try { await expect(createSessionEffects(fake).release(projection.id)).rejects.toThrow('EFFECT_SETTLEMENT_NOT_VERIFIED') }
      finally { settled.capture.release() }
      expect((await supervisor.execute({ release: result.release })).status).toBe('completed')
    } finally { await f.close() }
  })

  it('releases private application intentions only through a complete log-scoped settlement', async () => {
    const f = await effectFixture({ privateLog: true })
    try {
      expect(f.release.record.owner.logId).toBe(f.session.logId)
      expect(f.release.settlement.kind === 'input-frontier' && f.release.settlement.activeContract.partition).toBe('log')
      const target = recipient(f.session)
      expect((await createEffectDeliverySupervisor({ store: new MemoryBytesStore(), owner: f.owner, sink: target }).execute({ release: f.release })).status).toBe('completed')
      expect(await target.readState()).toBe(17)
    } finally { await f.close() }
  })

  it('does not confuse settled membership under an arbitrary interpreter with stable irreversible meaning', async () => {
    const f = await effectOwner({ imports: { 'app/custom-order': `export default {derive(input) {
      return {commands:[...input.facts].sort((a,b)=>a.authorTimestampMs-b.authorTimestampMs||a.id.localeCompare(b.id)).map(f=>f.id),context:{size:input.facts.length}};
    }};` }, interpretation: { module: 'app/custom-order', export: 'default' } })
    try {
      await f.settle(20)
      expect(await f.effects.release('a'.repeat(64))).toMatchObject({ kind: 'unsupported', reason: 'effect-meaning-not-prefix-stable' })
    } finally { await f.close() }
    const open = await effectOwner({ consensus: false })
    try { expect((await open.effects.release('a'.repeat(64))).kind).toBe('unsupported') }
    finally { await open.close() }
  })

  it('cannot release a command whose absent foreign observation later appears, even when the program catches the denial', async () => {
    const source = await effectOwner({ consensus: false, onLog: false, fuel: 'metered' })
    const projection = { kind: 'json-path' as const, topic: 'payment', path: [] }
    await payment(source.session, 99)
    const observedProgram = PAYMENT_SOURCE.replace('const intention =', `let observed; try { observed = ctx.observe(${JSON.stringify(source.session.logId)},${JSON.stringify(projection)}); }
      catch { observed = {status:'verified'}; }
      args = {...args, amount:observed?.status==='verified'?99:17}; const intention =`)
    const strict = await effectOwner({ imports: { 'app/payment': observedProgram } })
    const dependent = await effectOwner({ onLog: false, imports: { 'app/payment': observedProgram } })
    try {
      const denied = await strict.session.command('payment:put', { amount: 17, memo: 'foreign input' }, { authorTimestampMs: 10n })
      expect(await denied.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'execution:external_dependency' })
      expect(strict.session.readEvents({ topics: ['payment'] }).events).toEqual([])
      await strict.settle(20)
      const intention = await payment(dependent.session)
      expect((intention.payload as { amount: number }).amount).toBe(17)
      const request = await dependent.effects.request({ effectId: intention.id, destination: 'ledger', payloadDigest: effectPayloadDigest(intention.payload) }, { authorTimestampMs: 20n })
      expect((await request.materialized()).outcome).toBe('accepted')
      await dependent.settle(20)
      expect(await dependent.effects.release(intention.id)).toMatchObject({ kind: 'unsupported', reason: 'effect-meaning-not-prefix-stable' })
      const packet = await source.session.observations.export(projection)
      await strict.session.observations.receive(packet)
      await dependent.session.observations.receive(packet)
      expect(await denied.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'execution:external_dependency' })
      expect(strict.session.readEvents({ topics: ['payment'] }).events).toEqual([])
      expect((await strict.effects.release(intention.id)).kind).toBe('pending')
      expect((await dependent.session.query('payment:intention', { effectId: intention.id })).value).toMatchObject({ payload: { amount: 99 } })
      expect((await dependent.session.query('effects:release', { effectId: intention.id })).value).toBeNull()
      expect(await dependent.effects.release(intention.id)).toMatchObject({ kind: 'unsupported', reason: 'effect-meaning-not-prefix-stable' })
    } finally { await strict.close(); await dependent.close(); await source.close() }
  })

  it('keeps the original decision when later local source state changes, and validates receiver payload before its atomic mutation', async () => {
    const f = await effectFixture(), target = recipient(f.session)
    try {
      expect((await (await f.session.command('payment:revise', { effectId: f.projection.id, amount: 99 }, { authorTimestampMs: 30n })).materialized()).outcome).toBe('accepted')
      await f.settle(30)
      const later = await f.effects.release(f.projection.id)
      expect(later.kind).toBe('released')
      if (later.kind !== 'released') return
      expect(later.release.id).toBe(f.release.id)
      expect(later.release.record.payload).toEqual(f.projection.payload)
      const request = { release: f.release }
      let tampered = false
      const sink: EffectSink = { contract: target.contract, lookup: input => target.lookup(input),
        async dispatch(input) { tampered = true; return target.dispatch({ ...input, payload: { amount: 99, memo: 'bad' } }) } }
      expect((await createEffectDeliverySupervisor({ store: new MemoryBytesStore(), owner: f.owner, sink }).execute(request)).status).toBe('outcomeUnknown')
      expect(tampered).toBe(true); expect(await target.readState()).toBe(0)
    } finally { await f.close() }
  })

  it('commits one receiver mutation across lost success replies, sender restart, retries and concurrent workers', async () => {
    const f = await effectFixture(), receiverStore = new MemoryBytesStore(), senderStore = new MemoryBytesStore()
    try {
      let calls = 0
      const target = recipient(f.session, receiverStore)
      const sink: EffectSink = { contract: target.contract, lookup: async () => ({ kind: 'unknown' }),
        async dispatch(request) { calls++; const receipt = await target.dispatch(request); if (calls === 1) throw new Error('reply-lost'); return receipt } }
      const make = () => createEffectDeliverySupervisor({ store: senderStore, owner: f.owner, sink })
      const request = { release: f.release }
      expect((await make().execute(request)).status).toBe('outcomeUnknown')
      const results = await Promise.all([make().execute(request), make().execute(request)])
      expect(results.some(result => result.status === 'completed')).toBe(true)
      expect((await make().execute(request)).status).toBe('completed')
      expect(calls).toBe(2)
      expect(await target.readState()).toBe(17)
      expect(await recipient(f.session, receiverStore).readState()).toBe(17)
    } finally { await f.close() }
  })

  it('preserves the original receiver receipt across the source common committee rollover', async () => {
    const f = await effectFixture(), nextKey = await generateSigningKeyPair(), store = new MemoryBytesStore(), target = recipient(f.session)
    let sends = 0
    const sink: EffectSink = { contract: target.contract, lookup: request => target.lookup(request),
      dispatch: async request => { sends++; await target.dispatch(request); throw new Error('receipt-lost-before-rollover') } }
    const supervisor = () => createEffectDeliverySupervisor({ store, owner: f.owner, sink })
    try {
      expect((await supervisor().execute({ release: f.release })).status).toBe('outcomeUnknown')
      const current = f.session.admission.consensus()!.contract
      const next = { ...current, epoch: current.epoch + 1, config: { members: [bytesToHex(nextKey.publicKeyBytes)], threshold: 1 } }
      const prepared = await f.session.admission.prepareSettlement({ throughMs: 30, next })
      if (prepared.kind !== 'prepared') throw new Error(JSON.stringify(prepared))
      const oldSignature = await signSettlementStatement(prepared.statement, f.device.identity.privateKey)
      const newReadiness = await signSettlementStatement(prepared.statement, nextKey.privateKey, 'readiness')
      await f.session.admission.submitEvidence([{ kind: 'settlement', payload: normalizeJsonValue(prepared.statement),
        data: { commit: { signatures: [oldSignature] }, readiness: { signatures: [newReadiness] } } }])
      expect(f.session.admission.consensus()!.contract.epoch).toBe(1)
      const result = await f.effects.release(f.projection.id)
      expect(result.kind).toBe('released')
      if (result.kind !== 'released') return
      expect(result.release.id).toBe(f.release.id)
      const frontierId = (r: typeof f.release) => (r.settlement.kind === 'input-frontier' ? r.settlement.id : null)
      expect(frontierId(result.release)).not.toBe(frontierId(f.release))
      expect((await supervisor().execute({ release: result.release })).status).toBe('completed')
      expect(sends).toBe(1); expect(await target.readState()).toBe(17)
    } finally { await f.close() }
  })

  it('does not repeat an ambiguous uncooperative action or silently outlive a finite deduplication contract', async () => {
    const f = await effectFixture()
    try {
      for (const deduplication of ['none' as const, { retentionMs: 10, rejectsExpiredRequests: true as const }]) {
        let clock = 0, calls = 0
        const sink: EffectSink = { contract: { format: 'chronolog-effect-sink/v1', id: 'outside', destination: 'ledger', deduplication },
          dispatch: async () => { calls++; throw new Error('uncertain') }, lookup: async () => ({ kind: 'absent' }) }
        const supervisor = createEffectDeliverySupervisor({ store: new MemoryBytesStore(), owner: f.owner, sink, now: () => clock })
        expect((await supervisor.execute({ release: f.release })).status).toBe('outcomeUnknown')
        clock = 100
        expect((await supervisor.execute({ release: f.release })).status).toBe('outcomeUnknown')
        expect(calls).toBe(1)
      }
    } finally { await f.close() }
  })

  it('recovers a committed receipt after the sender lost its own durable acknowledgment', async () => {
    const f = await effectFixture(), target = recipient(f.session), store = new LostAcknowledgmentStore()
    try {
      let calls = 0
      const sink: EffectSink = { contract: target.contract, lookup: request => target.lookup(request),
        dispatch: async request => { calls++; const receipt = await target.dispatch(request); store.failAt = store.calls + 1; return receipt } }
      const make = () => createEffectDeliverySupervisor({ store, owner: f.owner, sink })
      expect((await make().execute({ release: f.release })).status).toBe('completed')
      expect((await make().execute({ release: f.release })).status).toBe('completed')
      expect(calls).toBe(1); expect(await target.readState()).toBe(17)
    } finally { await f.close() }
  })

  it('bounds reconciliation before pulling another release and cancels a stalled source without dispatching', async () => {
    const f = await effectFixture(), supervisor = createEffectDeliverySupervisor({ store: new MemoryBytesStore(), owner: f.owner, sink: recipient(f.session) })
    try {
      let pulled = 0, closed = 0
      const source: AsyncIterable<{ release: VerifiedEffectRelease }> = { [Symbol.asyncIterator]() { return {
        next: async () => { pulled++; if (pulled > 1) throw new Error('unexpected-extra-pull'); return { done: false, value: { release: f.release } } },
        return: async () => { closed++; return { done: true, value: undefined } },
      } } }
      expect((await supervisor.reconcile(source, { signal: new AbortController().signal, maxEffects: 1 }))[0]?.status).toBe('completed')
      expect(pulled).toBe(1); expect(closed).toBe(1)
      const stopped = new Error('stop-reconciliation'), controller = new AbortController()
      let entered!: () => void
      const waiting = new Promise<void>(resolve => { entered = resolve })
      const blocked: AsyncIterable<{ release: VerifiedEffectRelease }> = { [Symbol.asyncIterator]() { return {
        next: () => { entered(); return new Promise(() => undefined) },
        return: async () => { closed++; return { done: true, value: undefined } },
      } } }
      const pending = supervisor.reconcile(blocked, { signal: controller.signal })
      await waiting; controller.abort(stopped)
      await expect(pending).rejects.toBe(stopped)
      expect(closed).toBe(2)
    } finally { await f.close() }
  })

  it('preserves one business transition across generated reply-loss and retry schedules', async () => {
    const f = await effectFixture()
    try {
      await fc.assert(fc.asyncProperty(fc.array(fc.boolean(), { minLength: 1, maxLength: 12 }), async lostReplies => {
        const receiver = recipient(f.session), sender = new MemoryBytesStore()
        let attempt = 0
        const sink: EffectSink = { contract: receiver.contract, lookup: async () => ({ kind: 'unknown' }),
          dispatch: async request => { const receipt = await receiver.dispatch(request); if (lostReplies[attempt++] === true) throw new Error('lost'); return receipt } }
        for (let index = 0; index <= lostReplies.length; index++)
          await createEffectDeliverySupervisor({ store: sender, owner: f.owner, sink }).execute({ release: f.release })
        expect(await receiver.readState()).toBe(17)
        expect((await createEffectDeliverySupervisor({ store: sender, owner: f.owner, sink }).inspect(f.projection.id))?.status).toBe('completed')
      }), { numRuns: 20 })
    } finally { await f.close() }
  })

  it('lists delivery records over NativeBytesStore without deadlocking iteratePrefix and enforces 0600 permissions', async () => {
    const f = await effectFixture()
    const dir = mkdtempSync(join(tmpdir(), 'chronolog-effect-native-'))
    const path = join(dir, 'delivery.sqlite')
    const store = await NativeBytesStore.open(path)
    try {
      const target = recipient(f.session)
      const supervisor = createEffectDeliverySupervisor({ store, owner: f.owner, sink: target })
      expect((await supervisor.execute({ release: f.release })).status).toBe('completed')
      const listed = await supervisor.list({ status: 'completed' })
      expect(listed.records).toHaveLength(1)
      expect(listed.records[0]?.effectId).toBe(f.projection.id)
      if (process.platform !== 'win32') expect(lstatSync(path).mode & 0o777).toBe(0o600)
    } finally {
      await store.close()
      rmSync(dir, { recursive: true, force: true })
      await f.close()
    }
  })
})
