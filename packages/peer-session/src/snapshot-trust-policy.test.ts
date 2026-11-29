/**
 * `$admission.snapshotTrust`: whose snapshot bundles skip verification ('verify' | 'administrators' | 'none').
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage } from './snapshot-codec.js'
import { createLiveView } from './live-view.js'
import type { ApplicationSession } from './session.js'
import type { ApplicationReadView } from './session-types.js'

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
type Member = Awaited<ReturnType<typeof member>>

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const opIdOf = (raw: Uint8Array): string => Buffer.from(operationIdDigest(decodeSignedOperation(raw).coreBytes)).toString('hex')

/** Admin `a`, writer `b`, a history of 10 sets by `a`, and a forger that seals state of another history. */
async function fixture(snapshotTrust?: 'verify' | 'administrators' | 'none') {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    privateLog: false,
    imports: { 'app/kv': KV },
    topics: { kv: { module: 'app/kv', initialState: {} } },
    ...(snapshotTrust === undefined ? {} : { snapshotTrust }),
  })
  const open = async (m: Member): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes,
    })
    closes.push(() => session.close())
    return session
  }
  const source = await open(a)
  for (let i = 0; i < 10; i++) {
    await (await source.command('set', { key: `k${i % 3}`, value: i }, { authorTimestampMs: BigInt(1_000 + i) })).materialized()
  }
  const facts = await source.exportFacts()
  /** A bundle claiming to cover `source`'s ops, sealed by `sealer`; forged unless `honest`. */
  const bundle = async (sealer: Member, honest: boolean): Promise<Uint8Array> => {
    let from = source
    if (!honest) {
      from = await open(b)
      for (let i = 0; i < 10; i++) await (await from.command('set', { key: `k${i % 3}`, value: 999 }, { authorTimestampMs: BigInt(2_000 + i) })).materialized()
    }
    const opened = (await openSnapshotBundle((await from.exportMaterializedSnapshot())!, from.logId, false, () => undefined))!
    return encodeSnapshotBundle({
      logId: source.logId,
      cache: { ...opened.cache, frontierOpIds: facts.publicOps.map(opIdOf), frontierMaxTimestampMs: 1_009n },
      casNodes: opened.casNodes,
      partitions: opened.header.partitions,
      envelopes: snapshotCoverage([]),
      evidence: [],
      sealer: sealer.identity,
    })
  }
  return { a, b, open, source, facts, bundle }
}

describe('snapshotTrust: verify (default)', () => {
  it('detects a forged writer snapshot, re-derives, re-publishes live views, reports and never re-adopts it', async () => {
    const { b, open, source, facts, bundle } = await fixture()
    const forged = await bundle(b, false)
    const victim = await open(await member())
    const live = createLiveView(victim, async (view: ApplicationReadView) => await view.query('kv', { key: 'k1' }))
    closes.push(async () => live.close())
    expect(await victim.importMaterializedSnapshot(forged)).toBe(true)
    expect(victim.snapshotProvisional).toBe(true)
    await live.ready()
    await victim.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    expect(await victim.settleProvisionalSnapshot()).toBe(false)
    expect(victim.revision().stateRoot).toBe(source.revision().stateRoot)
    const rejection = victim.status.snapshotRejections?.[0]
    expect(rejection).toMatchObject({ kind: 'snapshot_rejected', sealer: b.identity.publicKey, reason: 'replay_mismatch', trusted: false })
    expect(rejection?.frontier.opCount).toBe(facts.publicOps.length)
    // The live view re-published the re-derived state.
    const want = await source.query('kv', { key: 'k1' })
    await expect.poll(() => live.snapshot?.value).toEqual(want.value)
    // Never adopted again.
    const fresh = await open(await member())
    expect(await fresh.importMaterializedSnapshot(forged)).toBe(true) // another replica judges it anew
    expect(await victim.importMaterializedSnapshot(forged)).toBe(false)
  })
})

describe('snapshotTrust: administrators', () => {
  it('uses an administrator-sealed snapshot without replay; an audit catches a forgery', async () => {
    const { a, open, source, facts, bundle } = await fixture('administrators')
    const honest = await bundle(a, true)
    const victim = await open(await member())
    expect(await victim.importMaterializedSnapshot(honest)).toBe(true)
    expect(victim.snapshotProvisional).toBe(false)
    expect(victim.snapshotTrusted).toBe(true)
    expect(victim.status.snapshot).toBe('trusted')
    // Administrator trust permits reads. Even once exact signed inputs arrive, exporting a fresh
    // own seal must wait for an audit so it does not discard the original trust dependency.
    expect(await victim.exportMaterializedSnapshot()).toBeNull()
    await victim.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    expect(await victim.exportMaterializedSnapshot()).toBeNull()
    expect(victim.snapshotTrusted).toBe(true) // no settlement replay ran
    expect(await victim.auditSnapshot()).toBe('confirmed')
    expect(victim.snapshotTrusted).toBe(false)
    expect(victim.status.snapshot).toBeUndefined()
    expect(await victim.exportMaterializedSnapshot()).not.toBeNull()

    // An administrator can forge state (including other authors' content) — the trade-off; the audit detects it.
    const forged = await bundle(a, false)
    const second = await open(await member())
    expect(await second.importMaterializedSnapshot(forged)).toBe(true)
    expect(second.snapshotTrusted).toBe(true)
    await second.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    expect(await second.auditSnapshot()).toBe('rejected')
    expect(second.revision().stateRoot).toBe(source.revision().stateRoot)
    expect(second.snapshotRejections[0]).toMatchObject({ sealer: a.identity.publicKey, trusted: true })
  })

  it('does not trust a non-administrator: its forged snapshot is verified and rejected', async () => {
    const { b, open, source, facts, bundle } = await fixture('administrators')
    const victim = await open(await member())
    expect(await victim.importMaterializedSnapshot(await bundle(b, false))).toBe(true)
    expect(victim.snapshotTrusted).toBe(false)
    expect(victim.snapshotProvisional).toBe(true)
    await victim.mergeFacts({ ...facts, casNodes: [], retentions: [] })
    await victim.settleProvisionalSnapshot()
    expect(victim.rejectedSnapshots).toBe(1)
    expect(victim.revision().stateRoot).toBe(source.revision().stateRoot)
  })
})

describe('snapshotTrust: none and setSnapshotTrust', () => {
  it('never adopts another device\'s snapshot under none; an administrator changes the policy item by item', async () => {
    const { a, open, source, facts, bundle } = await fixture('none')
    const honest = await bundle(a, true)
    const victim = await open(await member())
    expect(await victim.importMaterializedSnapshot(honest)).toBe(false)

    // Switch to 'verify' on the log; a replica holding that op adopts provisionally again.
    const op = await source.submit({ visibility: 'public', updates: [{ topic: '$admission', input: { action: 'setSnapshotTrust', mode: 'verify' } }], authorTimestampMs: 5_000n })
    expect((await op.materialized()).outcome).toBe('accepted')
    const view = await source.readView()
    try { expect(await view.query('$admission', { kind: 'snapshotTrust' })).toBe('verify') } finally { view.release() }
    const invalid = await source.submit({ visibility: 'public', updates: [{ topic: '$admission', input: { action: 'setSnapshotTrust', mode: 'everyone' } }], authorTimestampMs: 5_001n })
    expect((await invalid.materialized()).rejectionCode).toBe('invalid_snapshot_trust')
    const later = await open(await member())
    const control = await source.exportPublicControlFacts()
    // Only the policy op: the bundle's covered ops are still ahead of what `later` holds.
    const policyOps = control.publicOps.filter(raw => !facts.publicOps.some(f => Buffer.compare(Buffer.from(f), Buffer.from(raw)) === 0))
    await later.mergeFacts({ publicOps: policyOps, encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [] })
    expect(await later.importMaterializedSnapshot(honest)).toBe(true)
    expect(later.snapshotProvisional).toBe(true)
  })
})
