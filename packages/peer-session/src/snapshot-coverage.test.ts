/** Signed inclusion coverage is retained separately from computation: cold replicas need originals. */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore, parseCasRef, type BytesStore } from '@chronolog/records'
import { computeIncludedSetDigest, createSigningIdentity, encodeRecord, hasCheckpointCoverage } from '@chronolog/authority'
import { readCoverageIds } from '@chronolog/materializer'
import { hexToBytes } from '@chronolog/canonical'
import { encodeSignedOperation, genesisLogId, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, signOperationCore } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) }, 30_000)

describe('original-fact coverage and independently replayed snapshots', () => {
  it('signs paged coverage for a member checkpoint over more than 2,000 ops', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const identity = device.identity
    const created = await createLogGenesis({
      creator: { publicKey: identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      admissionSchedule: [{ effectiveAfterMs: 0, policy: { kind: 'signed-frontier', signer: identity.publicKey } }],
      imports: { counter: 'export default { reduce(state) { return { ok: true, state: state + 1 }; } };' },
      topics: { counter: { module: 'counter', initialState: 0 } },
    })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    closes.push(() => session.close())
    const logId = genesisLogId(created.genesisBytes)
    const count = 2100
    const author = hexToBytes(identity.publicKey)
    for (let offset = 0; offset < count; offset += 512) {
      const publicOps = await Promise.all(Array.from({ length: Math.min(512, count - offset) }, async (_, index) => {
        const at = offset + index + 1
        return encodeSignedOperation(await signOperationCore({
          version: 1, logId, author, operationId: `count-${at}`, authorTimestampMs: BigInt(at),
          nonce: new Uint8Array(16), visibility: 'public', updates: [{ topic: 'counter', input: null }],
        }, identity.privateKey))
      }))
      await session.mergeFacts({ publicOps, encryptedEnvelopes: [], casNodes: [], evidence: [], retentions: [] })
    }
    const { evidence, snapshot } = await session.admission.createCheckpoint({ throughMs: BigInt(count) })
    expect(hasCheckpointCoverage(evidence.payload)).toBe(true)
    if (!hasCheckpointCoverage(evidence.payload)) throw new Error('Expected coverage')
    const ids = await readCoverageIds(session.cas, evidence.payload.coverageRef, 'public')
    expect(ids).toHaveLength(count)
    expect(ids).toEqual([...session.admission.status().includedOpIds].sort())
    expect(evidence.payload.includedSetDigest).toBe(computeIncludedSetDigest(ids))
    expect(encodeRecord(ids.map(opId => ({ opId, author: identity.publicKey, authorTimestampMs: 1n }))).byteLength).toBeGreaterThan(256 * 1024)
    expect(encodeRecord(evidence).byteLength).toBeLessThan(2048 + 2 * (MLDSA65_PUBLIC_KEY_BYTES + MLDSA65_SIGNATURE_BYTES))
    expect((await session.cas.get(parseCasRef(evidence.payload.coverageRef), 'public'))?.links.length).toBeGreaterThan(1)
    expect(snapshot.topics.counter).toBe(count)
  }, 360_000)

  it('retains independently replayed originals across reopen; candidates alone never count as held', async () => {
    const identity = await createSigningIdentity()
    const pair = await createWrapKeyPair()
    const wrap = { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) }
    const created = await createLogGenesis({
      creator: { publicKey: identity.publicKey, wrapKey: wrap.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const open = async (store: BytesStore, create: boolean): Promise<ApplicationSession> => {
      const device = await openApplicationDevice({ store, ...(create ? { create: true as const } : {}), managedSigner: identity, managedWrapKey: wrap })
      const s = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
      closes.push(() => s.close())
      return s
    }
    const source = await open(new MemoryBytesStore(), true)
    for (let i = 0; i < 4; i++) await (await source.command('set', { key: `k${i}`, value: i })).materialized()
    const bundle = (await source.exportMaterializedSnapshot())!
    const history = source.factIds('public').ids('')

    const store = new MemoryBytesStore()
    const booted = await open(store, true)
    expect(await booted.importMaterializedSnapshot(bundle)).toBe(true)
    expect(booted.factIds('public').size).toBe(0)
    expect(booted.adoptedCoverageRef).toBeNull()
    for (const id of history) expect(booted.syncFactIds('public').has(id)).toBe(false)
    await booted.mergeFacts(await source.exportFacts())
    await expect.poll(() => booted.snapshotProvisional).toBe(false)
    expect(booted.revision().stateRoot).toBe(source.revision().stateRoot)
    await booted.close()
    const reopened = await open(store, false)
    for (const id of history) expect(reopened.factIds('public').has(id)).toBe(true)
    expect(reopened.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(await reopened.exportMaterializedSnapshot({includeDerivation:true})).not.toBeNull()

  })
})
