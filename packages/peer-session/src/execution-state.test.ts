import { afterEach, describe, expect, it } from 'vitest'
import { MessageChannel } from 'node:worker_threads'
import { decodeSignedOperation } from '@chronolog/protocol'
import { MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'
import { createApplicationOwner } from './session-owner.js'
import { connectApplicationOwner } from './worker-application.js'
import type { ApplicationWorkerEndpoint } from './worker-transport.js'
import { readSnapshotBundleHeader } from './snapshot-codec.js'

const REDUCER = `export default {
  reduce(state, tx, ctx) {
    const p = tx.payload;
    if (p.reject) return { ok: false, code: 'deliberate' };
    if (p.accepted && (ctx.opOutcome(p.accepted) !== 'accepted' || ctx.opOutcome(p.rejected) !== 'rejected' ||
        ctx.topicLastOpId('counter') !== p.accepted || ctx.authorLastOpId(tx.author) !== p.accepted)) {
      return { ok: false, code: 'guard_context_lost' };
    }
    return { ok: true, state: { count: (state?.count || 0) + 1, time: tx.authorTimestampMs } };
  },
  query(state) { return state; }
};`
const sessions: ApplicationSession[] = []
const owners: ReturnType<typeof createApplicationOwner>[] = []
afterEach(async () => {
  for (const owner of owners.splice(0).reverse()) await owner.close()
  for (const session of sessions.splice(0).reverse()) await session.close()
})

describe('independently replayed checkpoint execution', () => {
  it('preserves guards, rejected receipts, idempotency and causal authoring after fetching original operations', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false, imports: { app: REDUCER },
      topics: { counter: { module: 'app', initialState: { count: 0 } } },
    })
    const source = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    sessions.push(source)
    const future = BigInt(Date.now()) + 100_000n
    const accepted = await source.submit({ operationId: 'first', authorTimestampMs: future, updates: [{ topic: 'counter', input: {} }], awaitMaterialized: true })
    const rejected = await source.submit({ operationId: 'refused', authorTimestampMs: future + 1n, updates: [{ topic: 'counter', input: { reject: true } }], awaitMaterialized: true })
    expect((await rejected.materialized()).outcome).toBe('rejected')
    const checkpoint = await source.checkpoint()
    const executionNodes = await source.exportCasNodes(Object.values(checkpoint.snapshot.executionState).map(parseCasRef), false, { subgraph: true })
    const bundle = (await source.exportMaterializedSnapshot({ includeReachableCas: false, includeDerivation: true }))!
    const base = (await readSnapshotBundleHeader(bundle, source.logId))!.derivation!
    const provenanceNodes = await source.exportCasNodes([parseCasRef(base.drvRef), parseCasRef(base.outputRef)], false, { subgraph: true })
    const oldCoreBytes = (await source.exportFacts()).publicOps.map(bytes => decodeSignedOperation(bytes).coreBytes)
    // Retain the exact history index and recipe, while deliberately withholding the old signed
    // bodies. State transitions, new checkpoints and forks must not load those audit-only bytes.
    const withheld = new Set(provenanceNodes.filter(node => oldCoreBytes.some(body => Buffer.from(node.bytes).includes(Buffer.from(body)))).map(node => node.hash))
    expect(withheld.size).toBeGreaterThan(0)
    const fresh = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: device.identity, managedWrapKey: device.wrapKey,
    })
    const restored = await createApplicationSession({ device: fresh, genesis: created.genesisBytes,
      casNodes: [...created.casNodes, ...executionNodes, ...provenanceNodes.filter(node => !withheld.has(node.hash))],
    })
    sessions.push(restored)
    expect(await restored.importMaterializedSnapshot(bundle)).toBe(true)
    expect(restored.snapshotProvisional).toBe(true)
    await restored.mergeFacts(await source.exportFacts())
    await expect.poll(()=>restored.snapshotProvisional).toBe(false)
    expect((await restored.exportFacts()).publicOps).toHaveLength(2)
    expect(restored.revision().stateRoot).toBe(source.revision().stateRoot)
    // A complete-state checkpoint supports guards but cannot answer an earlier historical
    // view without its signed prefix; the local-fold fallback must not replay only held facts.
    expect((await restored.queryAsOf('counter', null, { opId: accepted.id })).value).toBeDefined()
    expect(await restored.inspectOperation('first')).toMatchObject({
      opId: accepted.id, operationId: 'first', materialized: { outcome: 'accepted' },
    })
    expect(await restored.inspectOperation('refused')).toMatchObject({
      opId: rejected.id, operationId: 'refused', materialized: { outcome: 'rejected', rejectionCode: 'deliberate' },
    })
    expect(await restored.operations.get('first')).toMatchObject({ id: accepted.id, stored: true })
    expect((await restored.exportFacts()).publicOps).toHaveLength(2)

    const owner = createApplicationOwner(restored)
    owners.push(owner)
    const channel = new MessageChannel()
    owner.attach(channel.port1 as unknown as ApplicationWorkerEndpoint)
    const remote = await connectApplicationOwner(channel.port2 as unknown as ApplicationWorkerEndpoint, { applicationId: restored.applicationId })
    try {
      expect(await remote.operations.get('first')).toMatchObject({ id: accepted.id, stored: true })
      expect(await remote.operations.retry('first')).toMatchObject({ id: accepted.id, stored: true })
      const repeat = await remote.submit({ operationId: 'first', updates: [{ topic: 'counter', input: {} }] })
      expect(repeat).toMatchObject({ id: accepted.id, stored: true })
      expect(await repeat.inspect()).toMatchObject({ stored: true, materialized: { outcome: 'accepted' } })
      expect((await restored.exportFacts()).publicOps).toHaveLength(2)
    } finally { await remote.detach() }

    await expect(restored.submit({ operationId: 'first', updates: [{ topic: 'counter', input: { changed: true } }], awaitMaterialized: true })).rejects.toThrow('operation_conflict')
    const repeat = await restored.submit({ operationId: 'first', updates: [{ topic: 'counter', input: {} }], awaitMaterialized: true })
    expect(repeat.id).toBe(accepted.id)
    expect((await repeat.materialized()).outcome).toBe('accepted')
    await expect(restored.submit({ operationId: 'refused', updates: [{ topic: 'counter', input: {} }], awaitMaterialized: true })).rejects.toThrow('operation_conflict')
    const repeatRefusal = await restored.submit({ operationId: 'refused', updates: [{ topic: 'counter', input: { reject: true } }], awaitMaterialized: true })
    expect(repeatRefusal.id).toBe(rejected.id)
    expect(await repeatRefusal.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'deliberate' })
    expect((await restored.exportFacts()).publicOps).toHaveLength(2)

    const next = await restored.submit({
      operationId: 'after-checkpoint', updates: [{ topic: 'counter', input: { accepted: accepted.id, rejected: rejected.id } }],
      assumptions: { checks: [
        { kind: 'op_accepted', opId: accepted.id }, { kind: 'op_rejected', opId: rejected.id },
        { kind: 'topic_revision', topic: 'counter', lastOpId: accepted.id },
        { kind: 'author_last_op', lastOpId: accepted.id },
      ] }, awaitMaterialized: true,
    })
    expect((await next.materialized()).outcome).toBe('accepted')
    expect(restored.topic('counter')).toEqual({ count: 2, time: Number(future + 2n) })
    const suffix = await restored.exportFacts()
    expect(suffix.publicOps).toHaveLength(3)
    await source.mergeFacts(suffix)
    expect(restored.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(restored.revision().historyDigest).toBe(source.revision().historyDigest)
    const continued = await restored.checkpoint()
    const full = await source.checkpoint()
    expect(continued.historyRef).toBe(full.historyRef)
    expect(continued.snapshot.stateRoot).toBe(full.snapshot.stateRoot)
    expect(continued.snapshot.historyDigest).toBe(full.snapshot.historyDigest)
    const fork = await restored.fork({ topics: ['counter'] })
    expect(fork.genesis.initialTopics.counter).toEqual(restored.topic('counter'))
    for (const hash of withheld) expect(await restored.cas.getRaw(hash)).not.toBeNull()
    expect((await restored.exportFacts()).publicOps).toHaveLength(3)
  })
})
