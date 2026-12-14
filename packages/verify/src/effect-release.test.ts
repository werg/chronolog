import { mkdtempSync, rmSync, lstatSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { LogApplicationSession, LogService, createLog, createLogIdentity } from '@chronolog/peer-session'
import { bindLogEffects } from '../../peer-session/src/log-effects.js'
import { notaryPolicy } from '../../peer-session/src/log-anchors.js'
import { createEffectDeliverySupervisor, createTransactionalEffectSink, type EffectSink } from '../../peer-session/src/effect-delivery.js'
import type { VerifiedEffectRelease } from '../../peer-session/src/effect-release.js'
import { effectPayloadDigest, type EffectIntention } from '../../protocol/src/effect-values.js'

class LostAcknowledgmentStore extends MemoryBytesStore {
  failAt = 0
  calls = 0
  override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>): Promise<boolean> {
    const result = await super.conditionalBatch(...args)
    if (++this.calls === this.failAt) throw new Error('lost-durable-acknowledgment')
    return result
  }
}

/** One payment intention per `put` (named by `ctx.effectId`); `revise` changes it after a release. */
const PAYMENTS = `export default {
  reduce(state, tx, ctx) {
    const s = state && state.intentions ? state : { intentions: {} };
    if (tx.payload.revise) {
      const old = s.intentions[tx.payload.revise];
      return { ok: true, state: { intentions: { ...s.intentions, [old.id]: { ...old, payload: { ...old.payload, amount: tx.payload.amount } } } } };
    }
    const id = ctx.effectId('payment:' + tx.updateIndex);
    return { ok: true, state: { intentions: { ...s.intentions, [id]: { id, topic: 'payment', payload: { amount: tx.payload.amount, memo: tx.payload.memo } } } } };
  },
  query(state, input) {
    if (input && input.query === 'intention') return (state && state.intentions && state.intentions[input.arguments.effectId]) || null;
    return state;
  },
};`

/** A page log whose payment's release is final (opted into here: the service anchors alone with a short window). */
async function effectFixture() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(host, { creator: identity, settlement: notaryPolicy(host.info().anchorKeyHex, { slackMs: 2_500, intervalMs: 0 }),
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['payment'] }] })
  const session = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await session.sync()
  const module = `cas:sha256-${await session.cas.put(utf8(PAYMENTS), [], 'public')}`
  if (!(await session.session.bindTopic({ domain: 'app', topic: 'payment', module, initialState: { intentions: {} } })).ok) throw new Error('PAYMENT_BIND_REFUSED')
  await bindLogEffects(session, { format: 'chronolog-effect-program/v1', source: { topic: 'payment', query: 'intention' },
    capability: 'administrator', destinations: ['ledger', 'other'] })
  await session.sync()
  const put = await session.write('payment', 'put', { amount: 17, memo: 'invoice \ud83d\udcb6' })
  if ((await put.materialized()).outcome !== 'accepted') throw new Error('PAYMENT_FIXTURE_REJECTED')
  const projection = Object.values((await session.query<{ intentions: Record<string, EffectIntention> }>('payment', null)).intentions)[0]!
  const effects = session.effects()
  const operation = await effects.request({ effectId: projection.id, destination: 'ledger', payloadDigest: effectPayloadDigest(projection.payload) })
  if ((await operation.finalized()).outcome !== 'accepted') throw new Error('RELEASE_FIXTURE_REJECTED')
  const result = await effects.release(projection.id)
  if (result.kind !== 'released') throw new Error(JSON.stringify(result))
  return { session, effects, projection, release: result.release, owner: effects.owner, close: () => session.close() }
}

function recipient(session: LogApplicationSession, store = new MemoryBytesStore()) {
  return createTransactionalEffectSink({ store, session, destination: 'ledger', initialState: 0,
    transition: (state, payload) => ({ state: Number(state) + Number((payload as { amount: number }).amount),
      result: { posted: true } }) })
}

describe('effect delivery of final page-log releases', () => {
  it('keeps the original decision when later source state changes, and validates receiver payload before its atomic mutation', async () => {
    const f = await effectFixture(), target = recipient(f.session)
    try {
      const revised = await f.session.write('payment', 'revise', { revise: f.projection.id, amount: 99 })
      expect((await revised.finalized()).outcome).toBe('accepted')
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
  }, 120_000)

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
  }, 120_000)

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
  }, 120_000)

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
  }, 120_000)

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
  }, 120_000)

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
  }, 120_000)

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
  }, 120_000)
})
