import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { computePartitionRoots, computeStateRoot } from '@chronolog/materializer'
import type { ExecutionState } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { CoverageTracker, encodeSnapshotBundle, openSnapshotBundle, readSnapshotBundleHeader, snapshotCoverage, snapshotEvidence } from './snapshot-codec.js'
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
  it('transports history-admission evidence without converting it into execution authority', async () => {
    const {b,open,sessA,evidence}=await checkpointedLog()
    const bytes=(await sessA.exportMaterializedSnapshot())!
    const header=(await readSnapshotBundleHeader(bytes,sessA.logId))!
    expect(header.evidence).toContainEqual(evidence)
    expect(header.derivation).toBeNull()
    const sessB=await open(b)
    expect(await sessB.importMaterializedSnapshot(bytes)).toBe(true)
    expect((await sessB.query('kv',{key:'k1'})).value).toBeNull()
    expect(sessB.coveredFactIds('public').size).toBe(0)
    await sessB.mergeFacts(await sessA.exportFacts())
    await expect.poll(()=>sessB.snapshotProvisional).toBe(false)
    expect(sessB.revision().stateRoot).toBe(sessA.revision().stateRoot)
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
    // The pending candidate does not stop export of this replica's independently replayed state.
    const own=(await sessB.exportMaterializedSnapshot())!
    expect((await readSnapshotBundleHeader(own,sessB.logId))!.stateRoot).toBe(sessB.revision().stateRoot)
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
