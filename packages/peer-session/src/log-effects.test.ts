import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { effectPayloadDigest, type EffectProgramConfig } from '../../protocol/src/effect-values.js'
import { bindLogEffects, createSessionEffects, readSessionEffects, seedStandardModules } from './log-effects.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { createTransactionalEffectSink, type EffectSink } from './effect-delivery.js'
import { LogApplicationSession } from './log-application.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { EFFECTS_PROGRAM_REF, isVerifiedEffectRelease } from './effect-release.js'
import { notaryPolicy } from './log-anchors.js'
import { createInProcessSandbox } from '@chronolog/materializer'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly voterId: string } }) => notaryPolicy(service.info().voterId, { quietMs: SLACK_MS, intervalMs: 0 })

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
  format: 'chronolog-effect-program/v1', source: { topic: 'payments', query: 'intention' }, word: 'bind', destinations: ['audit', 'ledger'],
}

async function setup() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host),
    creator: owner,
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })
  const device = new MemoryBytesStore()
  const open = (who = owner, store = device) => LogApplicationSession.open({ genesis, identity: who, host, store, syncIntervalMs: 0 })
  const app = await open()
  await app.sync()
  const module = `cas:sha256-${await app.cas.put(utf8(PAYMENTS), [], 'public')}`
  expect((await app.session.bindTopic({ topic: 'payments', module, initialState: { intentions: {} } })).ok).toBe(true)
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
  it('releases a request\'s effect once its release is final, and delivers it exactly once', async () => {
    const { app, writer, open } = await setup()
    await app.write('payments', 'pay', { amount: 5, to: 'bob' }, { once: { name: 'pay-1', ends: null } })
    const [intention] = await intentions(app)
    const effects = createSessionEffects(app)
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
    expect(released.release.settlement).toMatchObject({ kind: 'log-final', logId: app.logId, domain: '/' })

    // A writer lacks the word that the config names: the program refuses its release
    const other = await open(writer, new MemoryBytesStore())
    await other.sync()
    const refused = await createSessionEffects(other).request({ ...request, destination: 'ledger' })
    expect((await refused.finalized())).toMatchObject({ outcome: 'rejected', rejectionCode: 'AUTHORITY_ASK:bind@topic:effects', lacks: { word: 'bind', at: 'topic:effects' } })

    // A payment asked for again, on this device or another of the same person, counts once and has one effect
    const again = await app.session.authorCommand({ topic: 'payments', command: 'pay', input: { amount: 5, to: 'bob' }, request: app.session.requestNamed('pay-1', null) })
    expect(again.provisionalOutcome).toMatchObject({ status: 'rejected', reason: expect.stringMatching(/^operation:counted:/u) as string })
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
    const { createBuiltinRuntime, sqliteProvider } = await import('./index.js')
    const sandbox = createInProcessSandbox({ builtins: createBuiltinRuntime({ providers: [sqliteProvider()] }) })
    const replica = new LogSession({ logId: genesis.logId, genesis, identity: createLogIdentity(), modules: { cas, sandbox } })
    const releases = readSessionEffects(replica)
    await app.write('payments', 'pay', { amount: 5, to: 'bob' }, { operationId: 'pay-1' })
    const [intention] = await intentions(app)
    const request = await createSessionEffects(app).request({ effectId: intention!.id, payloadDigest: effectPayloadDigest(intention!.payload), destination: 'ledger' })
    await request.materialized()
    await reconcilePeerSessions(app.session, replica)
    expect(await releases.release(intention!.id)).toMatchObject({ kind: 'pending' })
    await request.finalized()
    await reconcilePeerSessions(app.session, replica)
    // The replica folds the new final prefix in its own time
    await expect.poll(async () => (await releases.release(intention!.id)).kind, { timeout: 20_000 }).toBe('released')
    const [here, there] = [await releases.release(intention!.id), await createSessionEffects(app).release(intention!.id)]
    if (here.kind !== 'released' || there.kind !== 'released') throw new Error(JSON.stringify([here, there]))
    expect(here.release.record).toEqual(there.release.record)
    expect(isVerifiedEffectRelease(here.release)).toBe(true)
    expect((await releases.releases())).toMatchObject({ kind: 'final', more: false, releases: [{ id: here.release.id }] })
    await replica.close()
    await app.close()
  }, 60_000)

  it('releases nothing from an effects topic whose program is not the sealed effects program', async () => {
    const { app } = await setup()
    expect((await app.session.bindTopic({ topic: 'loose', module: EFFECTS_PROGRAM_REF, exportName: 'effects', initialState: {}, config: CONFIG })).ok).toBe(true)
    await app.sync()
    expect(await createSessionEffects(app, { topic: 'loose' }).release('a'.repeat(64))).toEqual({ kind: 'unsupported', reason: 'EFFECT_PROGRAM_UNQUALIFIED' })
    expect(await createSessionEffects(app, { topic: 'nowhere' }).release('a'.repeat(64))).toEqual({ kind: 'unsupported', reason: 'effect-topic-unknown' })
    await app.close()
  }, 120_000)
})
