import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeEncryptedEnvelope, decodeOperationCore, decodeSignedOperation, encryptedEnvelopeDigest, operationIdDigest } from '@chronolog/protocol'
import { computePartitionRoots, computeStateRoot, readCoverageIds } from '@chronolog/materializer'
import type { ExecutionState } from '@chronolog/protocol'
import { bytesToHex } from '@chronolog/canonical'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { CoverageTracker, encodeSnapshotBundle, openSnapshotBundle, readSnapshotBundleHeader, snapshotCoverage, snapshotEvidence } from './snapshot-codec.js'
import { replayBlindHostControl } from './kernel.js'
import type { ApplicationSession } from './session.js'

const KV = `
export default {
  reduce(state, tx) {
    const next = Object.assign({}, state || {});
    next[tx.payload.key] = tx.payload.value;
    return { ok: true, state: next };
  },
  query(state, input) { return input && input.key ? (state || {})[input.key] ?? null : null; },
};
`

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

/** A log whose history is checkpointed under a signed-frontier policy, with one suffix op. */
async function checkpointedLog(privateLog = false) {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    privateLog,
    imports: { 'app/kv': KV },
    topics: { kv: { module: 'app/kv', initialState: {} } },
  })
  const epochKeys = new Map(created.epoch0Key === undefined ? [] : [[0, created.epoch0Key]])
  const open = async (m: typeof a): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
    })
    closes.push(() => session.close())
    return session
  }
  const sessA = await open(a)
  await (await sessA.command('set', { key: 'k1', value: 1 }, { authorTimestampMs: 10n })).materialized()
  await (await sessA.admission.schedulePolicy({ effectiveAfterMs: 20n, policy: { kind: 'signed-frontier', signer: a.identity.publicKey }, authorTimestampMs: 15n })).materialized()
  await (await sessA.command('set', { key: 'k2', value: 2 }, { authorTimestampMs: 25n })).materialized()
  const { evidence } = await sessA.admission.createCheckpoint({ throughMs: 30n })
  await (await sessA.command('set', { key: 'k3', value: 3 }, { authorTimestampMs: 40n })).materialized()
  return { a, b, created, open, sessA, evidence }
}

describe('self-verifying snapshot bundle (v6)', () => {
  it('embeds the checkpoint it claims: blind-readable coverage, verified adoption from the bundle alone', async () => {
    const { b, created, open, sessA, evidence } = await checkpointedLog()
    const bytes = (await sessA.exportMaterializedSnapshot())!
    expect(bytes).not.toBeNull()

    // A blind host reads the header without any key.
    const header = (await readSnapshotBundleHeader(bytes, sessA.logId))!
    expect(header.sealing).toBe('plain')
    expect(header.derivation).toEqual((evidence.payload as { derivation: unknown }).derivation)
    expect(header.sealer).toBe(sessA.identity.publicKey)
    const inclusions = [...await readCoverageIds(sessA.cas, (evidence.payload as { coverageRef: string }).coverageRef, 'public')]
    expect(header.ops.ids).toEqual(inclusions)
    expect(header.evidence.at(-1)).toEqual(evidence)
    // The covered envelopes are exactly the mailbox entries of the covered encrypted ops.
    const facts = await sessA.exportFacts()
    const coveredEnvelopes = facts.encryptedEnvelopes
      .filter(raw => inclusions.includes(bytesToHex(decodeEncryptedEnvelope(raw).opId)))
      .map(raw => bytesToHex(encryptedEnvelopeDigest(raw))).sort()
    expect(header.envelopes.ids).toEqual(coveredEnvelopes)
    expect(header.envelopes.count).toBe(0)
    // ... and verifies the embedded evidence against its own public control replay.
    const control = await sessA.exportPublicControlFacts()
    const blind = await replayBlindHostControl({
      genesis: created.genesis,
      publicOps: control.publicOps.filter(raw => inclusions.includes(bytesToHex(operationIdDigest(decodeSignedOperation(raw).coreBytes)))).map(raw => {
        const signed = decodeSignedOperation(raw)
        return { opId: operationIdDigest(signed.coreBytes), core: decodeOperationCore(signed.coreBytes), verified: true }
      }),
      publicCasNodes: control.casNodes,
      evidence: header.evidence,
    })
    expect(await snapshotEvidence(header, blind.admission.verifiedEvidence)).toEqual(evidence)
    expect(blind.publicPartition.stateRoot).toBe(header.partitions.public?.stateRoot)

    // A fresh member holding only public facts adopts it verified (no replay), then syncs the suffix.
    const sessB = await open(b)
    await sessB.mergeFacts({ publicOps: control.publicOps.filter(raw => decodeOperationCore(decodeSignedOperation(raw).coreBytes).authorTimestampMs <= 15n), encryptedEnvelopes: [], casNodes: facts.casNodes, retentions: [], evidence: [] })
    expect(await sessB.importMaterializedSnapshot(bytes)).toBe(true)
    expect(sessB.snapshotProvisional).toBe(false)
    expect((await sessB.query('kv', { key: 'k2' })).value).toBe(2)
    await sessB.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    expect(sessB.revision().digest).toBe(sessA.revision().digest)
    expect(sessB.rejectedSnapshots).toBe(0)
  })

  it('keeps a bundle provisional when its evidence does not attest its state', async () => {
    const { b, open, sessA } = await checkpointedLog(true)
    const bytes = (await sessA.exportMaterializedSnapshot())!
    const key = (epoch: number): Uint8Array | undefined => sessA.epochKey(epoch) ?? undefined
    const opened = (await openSnapshotBundle(bytes, sessA.logId, true, key))!
    const { header } = opened
    const forger = await createSigningIdentity()
    const reseal = (overrides: { readonly executionState?: ExecutionState; readonly evidence: typeof header.evidence }): Promise<Uint8Array> => {
      const executionState = overrides.executionState ?? opened.cache.executionState
      const roots = computePartitionRoots(opened.cache.topics, true, executionState)
      return encodeSnapshotBundle({
        logId: sessA.logId,
        cache: { ...opened.cache, executionState, stateRoot: computeStateRoot(opened.cache.topics, true, executionState) },
        casNodes: opened.casNodes,
        partitions: Object.fromEntries(Object.entries(header.partitions).map(([id, value]) => [id, { ...value, stateRoot: roots[id] ?? null }])),
        envelopes: header.envelopes,
        evidence: overrides.evidence,
        sealer: forger,
        encryption: { epoch: header.epoch, key: key(header.epoch)! },
      })
    }
    // The same state resealed by another member without evidence: provisional for everyone else.
    const unattested = await reseal({ evidence: [] })
    // Evidence copied onto a header whose execution state it does not attest.
    const misattested = await reseal({ executionState: { ...opened.cache.executionState, public: 'cas:sha256-' + '11'.repeat(32) }, evidence: header.evidence })
    expect(await snapshotEvidence((await readSnapshotBundleHeader(misattested, sessA.logId))!, header.evidence)).toBeNull()
    expect(await snapshotEvidence((await readSnapshotBundleHeader(unattested, sessA.logId))!, header.evidence)).toBeNull()

    const control = await sessA.exportPublicControlFacts()
    const sessB = await open(b)
    await sessB.mergeFacts({ publicOps: control.publicOps, encryptedEnvelopes: [], casNodes: control.casNodes, retentions: [], evidence: [] })
    expect(await sessB.importMaterializedSnapshot(unattested)).toBe(true)
    expect(sessB.snapshotProvisional).toBe(true)
    // Unverified state is never re-exported.
    expect(await sessB.exportMaterializedSnapshot()).toBeNull()
  })

  it('rejects a tampered header (seal over header and body hash)', async () => {
    const { sessA } = await checkpointedLog()
    const bytes = (await sessA.exportMaterializedSnapshot())!
    const tampered = bytes.slice()
    tampered[tampered.length - 1]! ^= 1
    expect(await readSnapshotBundleHeader(tampered, sessA.logId)).toBeNull()
    expect(await readSnapshotBundleHeader(bytes, '00'.repeat(32))).toBeNull()
  })
})

describe('CoverageTracker', () => {
  it('gives exactly snapshotCoverage for a growing set with occasional removals', () => {
    const tracker = new CoverageTracker()
    let a = 7
    const rand = (): number => { a = (a * 1103515245 + 12345) % 2147483648; return a / 2147483648 }
    const hex = (): string => Array.from({ length: 64 }, () => '0123456789abcdef'[Math.floor(rand() * 16)]).join('')
    let ids: string[] = []
    for (let step = 0; step < 60; step++) {
      if (rand() < 0.1 && ids.length > 0) ids = ids.filter(() => rand() < 0.9)
      else if (rand() < 0.2) { /* unchanged */ } else ids = [...ids, ...Array.from({ length: Math.floor(rand() * 20) }, hex)]
      const got = tracker.coverage([...ids].reverse())
      const want = snapshotCoverage(ids)
      expect({ count: got.count, digest: got.digest, ids: [...got.ids] }).toEqual({ count: want.count, digest: want.digest, ids: [...want.ids] })
    }
  })
})
