/**
 * The admission evidence a snapshot bundle carries is history a replica booted from it would
 * otherwise lack: adopting a bundle verified by its evidence stores the whole chain and pins the
 * checkpoint's frontier. And a frontier adopted unaudited (administrator-trusted) becomes verified
 * once checkpoint evidence the replica verifies attests exactly its state: it then exports.
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createSigningIdentity } from '@chronolog/authority'
import { readCoverageIds } from '@chronolog/materializer'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from './wrap-keys.js'
import type { ApplicationSession } from './session.js'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

/** A public log under a genesis signed-frontier policy (signer `a`); `a` is an administrator. */
async function fixture(snapshotTrust?: 'administrators') {
  const [a, b] = await Promise.all([member(), member()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrap.publicKey, reader: true, writer: true, administrator: true },
    members: [{ publicKey: b.identity.publicKey, wrapKey: b.wrap.publicKey, reader: true, writer: true }],
    topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    privateLog: false,
    admissionSchedule: [{ effectiveAfterMs: 0, policy: { kind: 'signed-frontier', signer: a.identity.publicKey } }],
    ...(snapshotTrust === undefined ? {} : { snapshotTrust }),
  })
  const open = async (m: typeof a): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: m.identity, managedWrapKey: m.wrap }),
      genesis: created.genesisBytes, casNodes: created.casNodes,
    })
    closes.push(() => session.close())
    return session
  }
  const sa = await open(a)
  for (let i = 0; i < 3; i++) await (await sa.command('set', { key: `k${i}`, value: i }, { authorTimestampMs: BigInt(10 + i * 10) })).materialized()
  return { a, b, sa, open }
}

describe('snapshot evidence on adoption', () => {
  it('stores the evidence chain a verified bundle carries and pins its frontier', async () => {
    const { b, sa, open } = await fixture()
    const { evidence } = await sa.admission.createCheckpoint({ throughMs: 40n })
    const bundle = (await sa.exportMaterializedSnapshot())!
    expect(bundle).not.toBeNull()
    const sb = await open(b)
    expect(await sb.importMaterializedSnapshot(bundle)).toBe(true)
    expect(sb.snapshotProvisional).toBe(false)
    expect(sb.snapshotTrusted).toBe(false)
    const status = sb.admission.status()
    expect(status.pinnedFrontier?.closedThroughMs).toBe(40n)
    expect(status.pinnedFrontier?.stateRoot).toBe((evidence.payload as { stateRoot: string }).stateRoot)
    expect((await sb.exportFacts()).evidence.length).toBeGreaterThan(0)
    expect((await sb.exportFacts()).publicOps).toEqual([])
    // A verified boot exports its own bundle at once.
    expect(await sb.exportMaterializedSnapshot()).not.toBeNull()
  })

  it('promotes an administrator-trusted frontier to verified when checkpoint evidence attests it', async () => {
    const { b, sa, open } = await fixture('administrators')
    const bundle = (await sa.exportMaterializedSnapshot())!
    const sb = await open(b)
    expect(await sb.importMaterializedSnapshot(bundle)).toBe(true)
    expect(sb.snapshotTrusted).toBe(true)
    expect(await sb.exportMaterializedSnapshot()).toBeNull()
    // The signer checkpoints exactly the state the bundle carries; the evidence alone arrives.
    const { evidence } = await sa.admission.createCheckpoint({ throughMs: 40n })
    await sb.admission.submitEvidence([evidence])
    await expect.poll(() => sb.snapshotTrusted).toBe(false)
    expect(sb.snapshotProvisional).toBe(false)
    expect((await sb.exportFacts()).publicOps).toEqual([])
    expect(await sb.exportMaterializedSnapshot()).not.toBeNull()
  })

  it('a newer checkpoint excluding an adopted op replaces the frontier with a bundle without it', async () => {
    const { a, b, sa, open } = await fixture('administrators')
    // One more op the signer's second device never sees, before the checkpoint it will sign.
    const excluded = await sa.command('set', { key: 'gone', value: 'x' }, { authorTimestampMs: 35n })
    await excluded.materialized()
    const trustedBundle = (await sa.exportMaterializedSnapshot())!
    const sb = await open(b)
    expect(await sb.importMaterializedSnapshot(trustedBundle)).toBe(true)
    expect(sb.snapshotTrusted).toBe(true)
    expect(((await sb.query('notes', { key: 'gone' })) as { value?: unknown } | null)?.value).toBe('x')

    // The signer's other device holds every op but `excluded` and checkpoints through it.
    const sa2 = await open(a)
    const facts = await sa.exportFacts()
    const kept = await sa.exportFactsById('public', sa.factIds('public').ids('').filter(id => id !== excluded.id))
    await sa2.mergeFacts({ ...kept, casNodes: facts.casNodes, retentions: [], evidence: [] })
    const { evidence } = await sa2.admission.createCheckpoint({ throughMs: 40n })
    expect(await readCoverageIds(sa2.cas, (evidence.payload as { coverageRef: string }).coverageRef, 'public')).not.toContain(excluded.id)

    // Evidence whose coverage CAS has not arrived stays unverified and is reported missing.
    await sb.admission.submitEvidence([evidence])
    const coverageHash = parseCasRef((evidence.payload as { coverageRef: string }).coverageRef)
    await expect.poll(() => sb.missingCasDependencies()).toContain(coverageHash)
    expect(sb.admission.status().closedThroughMs).toBeNull()
    // The evidence with its coverage: the adopted state still has the excluded op, and says so.
    const { casNodes } = await sa2.exportPublicControlFacts()
    await sb.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes, evidence: [], retentions: [] })
    await expect.poll(() => sb.status.pendingDependencies ?? []).toContain(`excluded/${excluded.id}`)
    // The checkpoint's own bundle (fewer ops than the adopted frontier) replaces it.
    const attested = (await sa2.exportMaterializedSnapshot())!
    expect(await sb.importMaterializedSnapshot(attested)).toBe(true)
    await expect.poll(() => sb.status.pendingDependencies ?? []).toEqual([])
    expect(((await sb.query('notes', { key: 'gone' })) as { value?: unknown } | null)?.value ?? null).toBeNull()
    expect(sb.revision().stateRoot).toBe(sa2.revision().stateRoot)
  })
})
