import { afterEach, beforeAll, describe, expect, it } from 'vitest'
import { createSigningIdentity, type AdmissionEvidence } from '@chronolog/authority'
import { bytesToHex, decodeSignedOperation, verifySignedOperation } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { MissingDependencyError, observationId, UnsupportedReducerRuntimeError } from '@chronolog/materializer'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import { dryRunReducerUpgrade, openBlindHostControl, replayBlindHostControl } from '../../peer-session/src/blind-host.js'
import { createReplaySqliteDriver } from '@chronolog/peer-session/kernel'

let sqliteDriver: Awaited<ReturnType<typeof createReplaySqliteDriver>>
const closes: (() => void | Promise<void>)[] = []
beforeAll(async () => { sqliteDriver = await createReplaySqliteDriver() })
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close() })

async function privateControlFixture() {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey }, privateLog: true,
    limits: { maxFuel: 200_000, maxMemoryBytes: 64 * 1024 * 1024 },
    authority: { format: 'chronolog-authority/v1', controllers: [device.identity.publicKey], threshold: 1 },
    outbox: { format: 'chronolog-outbox/v1', authority: 'self', channels: ['messages'] },
    topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
  })
  const session = await createApplicationSession({ device, genesis: created.genesisBytes,
    casNodes: created.casNodes, epochKeys: new Map([[0, created.epoch0Key!]]), sqliteDriver })
  closes.push(() => session.close())
  session.observations.stopMaintenance()
  const issued = await session.authority.endorse({ operationId: 'blind-host-grant', command: { action: 'issue', epoch: 'root',
    grant: { nonce: '51'.repeat(16), publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey,
      capabilities: ['member'], audiences: 'any', outbox: [{ channel: 'messages', sources: 'self', destinations: 'any' }] } } })
  expect((await issued.operation.materialized()).outcome).toBe('accepted')
  // Reverification of this ordinary control witness imports the same pinned SQLite admission bundle.
  const packet = await session.observations.export({ kind: 'authority', query: { kind: 'grant', generation: issued.id } })
  const sent = await session.outbox.send({ operationId: 'blind-host-message', generation: issued.id, target: '39'.repeat(32),
    channel: 'messages', recipientPublicKey: device.wrapKey.publicKey, recipientEpoch: 0, messages: ['ciphertext for the recipient'] })
  expect((await sent.operation.materialized()).outcome).toBe('accepted')
  const secret = await session.command('notes:set', { key: 'secret', value: 'not visible to the blind host' })
  expect((await secret.materialized()).outcome).toBe('accepted')
  const facts = await session.exportPublicControlFacts()
  const publicOps = await Promise.all(facts.publicOps.map(raw => verifySignedOperation(decodeSignedOperation(raw))))
  const evidence: readonly AdmissionEvidence[] = [{ kind: 'observation', data: null,
    payload: { logId: created.logId, certificate: observationId(packet.certificate) } }]
  return { created, session, issued, sent, publicOps, publicCasNodes: [...created.casNodes, ...facts.casNodes, ...packet.casNodes], evidence }
}

describe('Blind-host supplied runtime capabilities', () => {
  it('uses the same SQLite engine for private controls, evidence, admission, finalized replay and cold restore', async () => {
    const f = await privateControlFixture()
    const options = { genesis: f.created.genesis, publicCasNodes: f.publicCasNodes }
    const unavailable = await openBlindHostControl(options)
    closes.push(() => unavailable.dispose())
    await expect(unavailable.apply({ publicOps: f.publicOps })).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
    expect(unavailable.admission).toBeNull()
    expect(await unavailable.outcome(f.sent.operation.id)).toBeNull()
    await expect(unavailable.summary()).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
    await expect(unavailable.roster()).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
    await expect(unavailable.canAct({ actor: f.session.identity.publicKey, capability: 'writer', atMs: 1 })).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)
    await expect(replayBlindHostControl({ ...options, publicOps: f.publicOps })).rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)

    // Structurally wider options cannot replace the verified blind partition or internal CAS.
    const supplied = { ...options, sqliteDriver, blindHostMode: false, cas: null }
    const host = await openBlindHostControl(supplied)
    closes.push(() => host.dispose())
    expect((await host.summary()).pendingDependencies).toEqual([])
    const first = f.publicOps.find(op => bytesToHex(op.opId) === f.issued.operation.id)!
    expect((await host.apply({ publicOps: [first] })).outcomes.get(f.issued.operation.id)?.outcome).toBe('accepted')
    const applied = await host.apply({ publicOps: f.publicOps })
    expect(applied.outcomes.get(f.sent.operation.id)?.outcome).toBe('accepted')
    expect(applied.pendingDependencies).toEqual([])
    const complete = await host.summary()
    expect(complete.publicPartition).toEqual(f.session.partitionRoots().public)
    expect(complete.authority).toEqual((await f.session.query('$authority', { query: 'view', arguments: {} })).value)
    expect(Object.keys(complete.topics).every(topic => topic.startsWith('$'))).toBe(true)
    expect(f.session.partitionRoots().default).toBeDefined()
    expect(complete.topics.$outbox).toMatchObject({ dbRoot: expect.stringMatching(/^cas:sha256-[0-9a-f]{64}$/u) })

    const saved = await host.exportState()
    const restored = await openBlindHostControl({ ...supplied, restore: { state: saved, publicOps: f.publicOps } })
    closes.push(() => restored.dispose())
    expect((await restored.summary()).publicPartition).toEqual(complete.publicPartition)
    expect((await restored.summary()).authority).toEqual(complete.authority)
    await expect(openBlindHostControl({ ...options, restore: { state: saved, publicOps: f.publicOps } }))
      .rejects.toBeInstanceOf(UnsupportedReducerRuntimeError)

    // Observation refresh rebuilds the kept kernels and independently executes the disclosed cut.
    await host.apply({ publicOps: [], evidence: f.evidence })
    const observed = await host.summary()
    expect(observed.pendingDependencies).toEqual([])
    expect(observed.verifiedFactEvidence).toEqual(f.evidence)
    expect(observed.publicPartition).toEqual(complete.publicPartition)

    // Exercise the admitted kernel and its separate finalized replay with the same capability.
    const pinnedFrontier = { closedThroughMs: f.publicOps.reduce((n, op) => op.core.authorTimestampMs > n ? op.core.authorTimestampMs : n, 0n) + 1n,
      includedOpIds: [f.issued.operation.id], stateRoot: complete.stateRoot, historyDigest: complete.historyDigest }
    const narrowed = await host.apply({ publicOps: [], pinnedFrontier })
    expect(narrowed.admission.excludedOpIds.has(f.sent.operation.id)).toBe(true)
    const admitted = await host.summary()
    expect(admitted.pendingDependencies).toEqual([])
    expect(admitted.finalizedTopics).toEqual(admitted.topics)
    expect(admitted.topics.$outbox).toEqual({})
    const replayed = await replayBlindHostControl({ ...supplied, publicOps: f.publicOps, evidence: f.evidence, pinnedFrontier })
    expect(replayed.publicPartition).toEqual(admitted.publicPartition)
    expect(replayed.authority).toEqual(admitted.authority)
    const admittedState = await host.exportState()
    const resumed = await openBlindHostControl({ ...supplied,
      restore: { state: admittedState, publicOps: f.publicOps, evidence: f.evidence, pinnedFrontier } })
    closes.push(() => resumed.dispose())
    expect((await resumed.summary()).publicPartition).toEqual(admitted.publicPartition)
  }, 30_000)

  it('preserves missing input errors in optional roster and capability queries', async () => {
    const identity = await createSigningIdentity()
    const created = await createLogGenesis({ creator: { publicKey: identity.publicKey }, privateLog: false,
      topics: { $admission: { module: 'cas:sha256-' + '75'.repeat(32), initialState: {} } } })
    const host = await openBlindHostControl({ genesis: created.genesis, publicCasNodes: created.casNodes, sqliteDriver })
    closes.push(() => host.dispose())
    await expect(host.roster()).rejects.toBeInstanceOf(MissingDependencyError)
    await expect(host.canAct({ actor: identity.publicKey, capability: 'reader', atMs: 1 })).rejects.toBeInstanceOf(MissingDependencyError)
  })

  it('forwards the caller-owned driver into isolated reducer upgrade validation', async () => {
    const options = { specifier: 'fixture/sql', source: `import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) { const db = openDb(state?.root ?? null); db.exec('CREATE TABLE IF NOT EXISTS items (value TEXT)', [], {mode:'admin'});
    db.exec('INSERT INTO items VALUES (?)', [tx.payload], {mode:'admin'}); return {ok:true,state:{root:db.commit()}}; },
  query(state) { return openDb(state?.root ?? null).query('SELECT value FROM items').rows; }
};`, sampleInputs: [{ payload: 'one row' }], sampleQuery: null }
    expect(await dryRunReducerUpgrade(options)).toMatchObject({ ok: false, error: expect.stringContaining('UNSUPPORTED_REDUCER_RUNTIME') })
    expect(await dryRunReducerUpgrade({ ...options, sqliteDriver })).toMatchObject({ ok: true,
      sampleOutcomes: [{ ok: true }], sampleQueryResult: [['one row']] })
  })
})
