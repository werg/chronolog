import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { effectPayloadDigest, type EffectProgramConfig } from '../../protocol/src/effect-values.js'
import { bindLogEffects, readSessionEffects, seedStandardModules } from './log-effects.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { createTransactionalEffectSink, type EffectSink } from './effect-delivery.js'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'
import { EFFECTS_PROGRAM_REF, isVerifiedEffectRelease } from './effect-release.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

/** A payments program: each request names its effect by `ctx.effectId`, so a retry names the same one. */
const PAYMENTS = `export default {
  reduce(state, tx, ctx) {
    const s = state && state.intentions ? state : { intentions: {} };
    const id = ctx.effectId('pay:' + tx.updateIndex);
    if (s.intentions[id]) return { ok: true, state: s };
    return { ok: true, state: { intentions: { ...s.intentions, [id]: { id, topic: 'payments', payload: { amount: tx.payload.amount, to: tx.payload.to } } } } };
  },
  query(state, input) {
    if (input && input.query === 'intention') return (state && state.intentions && state.intentions[input.arguments.effectId]) || null;
    return state;
  },
};`

const CONFIG: EffectProgramConfig = {
  format: 'chronolog-effect-program/v1', source: { topic: 'payments', query: 'intention' }, capability: 'administrator', destinations: ['audit', 'ledger'],
}

async function setup() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host),
    creator: owner,
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['payments'] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const device = new MemoryBytesStore()
  const open = (who = owner, store = device) => LogApplicationSession.open({ genesis, identity: who, host, store, syncIntervalMs: 0 })
  const app = await open()
  await app.sync()
  const module = `cas:sha256-${await app.cas.put(utf8(PAYMENTS), [], 'public')}`
  expect((await app.session.bindTopic({ domain: 'app', topic: 'payments', module, initialState: { intentions: {} } })).ok).toBe(true)
  await bindLogEffects(app, CONFIG)
  await app.sync()
  return { host, owner, writer, genesis, app, device, open }
}

const intentions = async (app: LogApplicationSession) =>
  Object.values((await app.query<{ intentions: Record<string, { id: string; payload: { amount: number } }> }>('payments', null)).intentions)

/** A ledger whose balance is the sum of delivered amounts, applied with its receipt in one transaction. */
function ledger(app: LogApplicationSession, store = new MemoryBytesStore()) {
  return createTransactionalEffectSink({ store, session: app, destination: 'ledger', initialState: 0,
    transition: (state, payload) => {
      const balance = (state as number) + (payload as { amount: number }).amount
      return { state: balance, result: { balance } }
    } })
}

describe('effects on the page log', () => {
  it('settles a private effect and lets a cold member read only the encrypted response reference', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const group = 'a1'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, initialGroups: [groupEpoch(group, key)],
      domains: [{ domain: 'app', privacy: { content: { group } }, isDefaultDomain: true, topics: ['payments', 'responses', 'effects'] }],
    })
    const open = async () => {
      const app = await LogApplicationSession.open({ genesis, host, identity: owner, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      context.onTestFinished(() => app.close())
      app.session.setGroupKey(group, 1, key)
      await app.sync()
      return app
    }
    const gateway = await open()
    for (const [topic, source] of [
      ['payments', PAYMENTS],
      ['responses', 'export default { reduce(state, tx) { return { ok: true, state: tx.payload }; }, query(state) { return state; } };'],
    ] as const) {
      const module = 'cas:sha256-' + await gateway.cas.put(utf8(source), [], 'public')
      expect((await gateway.session.bindTopic({ domain: 'app', topic, module, initialState: null })).ok).toBe(true)
    }
    await bindLogEffects(gateway, CONFIG)
    await gateway.sync()
    const payment = await gateway.write('payments', 'pay', { amount: 7, to: 'team' })
    expect(await payment.finalized()).toMatchObject({ outcome: 'accepted' })
    const [intent] = await intentions(gateway)
    const effects = gateway.effects()
    const request = await effects.request({ effectId: intent!.id, payloadDigest: effectPayloadDigest(intent!.payload), destination: 'ledger' })
    expect(await request.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await effects.release(intent!.id)).toMatchObject({ kind: 'released' })
    const body = utf8('private result '.repeat(2048))
    const content = await gateway.content.put(body, { visibility: 'private', group, deduplicate: true })
    if (!('id' in content)) throw new Error('expected encrypted content')
    expect(content).toMatchObject({ profile: 'authored-content-v1', group, epoch: 1, bytes: body.length })
    const receipt = { effectId: intent!.id, bodyRef: 'cas:sha256-' + content.id, content }
    const recorded = await gateway.write('responses', 'observe', receipt)
    expect(await recorded.finalized()).toMatchObject({ outcome: 'accepted' })
    const reader = await open()
    const stored = await reader.query<typeof receipt>('responses', null)
    expect(stored).toEqual(receipt)
    expect(await reader.content.get(stored.content, { maxBytes: body.length })).toEqual(body)
    expect(await reader.effects().release(intent!.id)).toMatchObject({ kind: 'released' })
  }, 60_000)

  it('releases a request\'s effect once its release is final, and delivers it exactly once', async () => {
    const { app, writer, open } = await setup()
    await app.write('payments', 'pay', { amount: 5, to: 'bob' }, { operationId: 'pay-1' })
    const [intention] = await intentions(app)
    const effects = app.effects()
    const request = { effectId: intention!.id, payloadDigest: effectPayloadDigest(intention!.payload), destination: 'ledger' }

    // Nothing is released before a release is recorded, nor before it is final
    expect(await effects.release(intention!.id)).toMatchObject({ kind: 'pending' })
    const releaseOp = await effects.request(request, { operationId: 'release-1' })
    expect(await releaseOp.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(await effects.release(intention!.id)).toMatchObject({ kind: 'pending' })
    await releaseOp.finalized()
    const released = await effects.release(intention!.id)
    if (released.kind !== 'released') throw new Error(JSON.stringify(released))
    expect(released.release.record).toMatchObject({ effectId: intention!.id, destination: 'ledger', payload: { amount: 5, to: 'bob' } })
    expect(released.release.settlement).toMatchObject({ kind: 'log-final', logId: app.logId, domain: 'app' })

    // A writer is not the configured capability: its release is refused by the program
    const other = await open(writer, new MemoryBytesStore())
    await other.sync()
    const refused = await other.effects().request({ ...request, destination: 'ledger' })
    expect((await refused.finalized())).toMatchObject({ outcome: 'rejected', rejectionCode: 'effect_capability_required: administrator' })

    // A retried request (signed again under the same command id) names the same effect
    const retried = await app.session.authorCommand({ domain: 'app', topic: 'payments', command: 'pay', input: { amount: 5, to: 'bob' }, commandId: 'pay-1' })
    expect(retried.provisionalOutcome?.status).toBe('accepted')
    expect(await intentions(app)).toHaveLength(1)
    await (await effects.request(request, { operationId: 'release-2' })).finalized()
    const page = await effects.releases()
    expect(page).toMatchObject({ kind: 'final', more: false })
    expect(page.kind === 'final' && page.releases.map(r => r.record.effectId)).toEqual([intention!.id])

    const sinkStore = new MemoryBytesStore()
    const sink = ledger(app, sinkStore)
    const first = await app.deliverEffects({ sink })
    expect(first.records.map(r => r.status)).toEqual(['completed'])
    expect(await sink.readState()).toBe(5)
    expect((await app.deliverEffects({ sink })).records).toEqual([])
    expect(await sink.readState()).toBe(5)

    // A second payment, the sink's reply lost after it committed, the device restarted
    await app.write('payments', 'pay', { amount: 7, to: 'carol' }, { operationId: 'pay-2' })
    const second = (await intentions(app)).find(i => i.payload.amount === 7)!
    await (await effects.request({ effectId: second.id, payloadDigest: effectPayloadDigest(second.payload), destination: 'ledger' })).finalized()
    let lose = true
    const lossy: EffectSink = { contract: sink.contract, lookup: r => sink.lookup(r),
      dispatch: async r => { const receipt = await sink.dispatch(r); if (lose) { lose = false; throw new Error('connection reset') } return receipt } }
    expect((await app.deliverEffects({ sink: lossy })).records.map(r => r.status)).toEqual(['outcomeUnknown'])
    expect(await sink.readState()).toBe(12)
    await app.close()
    const restarted = await open()
    await restarted.sync()
    // The restarted device finds the unfinished delivery, and the sink's receipt completes it
    const resumed = await restarted.deliverEffects({ sink: ledger(restarted, sinkStore) })
    expect(resumed.records.map(r => [r.effectId, r.status])).toEqual([[second.id, 'completed']])
    expect(await ledger(restarted, sinkStore).readState()).toBe(12)
    expect((await restarted.deliverEffects({ sink: ledger(restarted, sinkStore) })).records).toEqual([])
    // A sink of another destination shares the device store: it meets none of the ledger's records
    const audit: EffectSink = { contract: { format: 'chronolog-effect-sink/v1', id: 'audit', destination: 'audit', deduplication: 'durable' },
      lookup: () => Promise.resolve({ kind: 'absent' }), dispatch: () => Promise.reject(new Error('nothing to audit')) }
    expect(await restarted.deliverEffects({ sink: audit })).toEqual({ records: [], pending: null, more: false })
    await restarted.close()
    await other.close()
  }, 240_000)

  it('reads the same verified releases on a replica with no service, synced from a peer', async () => {
    const { app, genesis } = await setup()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await cas.put(utf8(PAYMENTS), [], 'public')
    await seedStandardModules(cas, ['chronolog/effects'])
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { createBuiltinRuntime, sqliteProvider } = await import('./index.js')
    const sandbox = new QuickJsSandbox({ builtins: createBuiltinRuntime({ providers: [sqliteProvider()] }) })
    const replica = new LogSession({ logId: genesis.logId, genesis, identity: createLogIdentity(), domains: genesis.domains, modules: { cas, sandbox } })
    const releases = readSessionEffects(replica)
    await app.write('payments', 'pay', { amount: 5, to: 'bob' }, { operationId: 'pay-1' })
    const [intention] = await intentions(app)
    const request = await app.effects().request({ effectId: intention!.id, payloadDigest: effectPayloadDigest(intention!.payload), destination: 'ledger' })
    await request.materialized()
    await reconcilePeerSessions(app.session, replica)
    expect(await releases.release(intention!.id)).toMatchObject({ kind: 'pending' })
    await request.finalized()
    await reconcilePeerSessions(app.session, replica)
    // The replica folds the new final prefix in its own time
    await expect.poll(async () => (await releases.release(intention!.id)).kind, { timeout: 20_000 }).toBe('released')
    const [here, there] = [await releases.release(intention!.id), await app.effects().release(intention!.id)]
    if (here.kind !== 'released' || there.kind !== 'released') throw new Error(JSON.stringify([here, there]))
    expect(here.release.record).toEqual(there.release.record)
    expect(isVerifiedEffectRelease(here.release)).toBe(true)
    expect((await releases.releases())).toMatchObject({ kind: 'final', more: false, releases: [{ id: here.release.id }] })
    await replica.close()
    await app.close()
  }, 60_000)

  it('releases nothing from an effects topic whose program is not the sealed effects program', async () => {
    const { app } = await setup()
    expect((await app.session.bindTopic({ domain: 'app', topic: 'loose', module: EFFECTS_PROGRAM_REF, exportName: 'effects', initialState: {}, config: CONFIG })).ok).toBe(true)
    await app.sync()
    expect(await app.effects({ topic: 'loose' }).release('a'.repeat(64))).toEqual({ kind: 'unsupported', reason: 'EFFECT_PROGRAM_UNQUALIFIED' })
    expect(await app.effects({ topic: 'nowhere' }).release('a'.repeat(64))).toEqual({ kind: 'unsupported', reason: 'effect-topic-unknown' })
    await app.close()
  }, 120_000)
})
