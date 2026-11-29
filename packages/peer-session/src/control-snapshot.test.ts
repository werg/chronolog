/**
 * Control snapshots (control-snapshot.ts): a never-opened device of a private log adopts a sealed
 * bundle of the public control partition instead of replaying the control log, under the log's
 * `snapshotTrust` as the device verified it itself (genesis on a fresh device).
 */
import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { decodeOperationCore, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { replayBlindHostControl } from './blind-host.js'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { encodeSnapshotBundle, openSnapshotBundle, readSnapshotBundleHeader, snapshotCoverage } from './snapshot-codec.js'
import type { ApplicationSession } from './session.js'
import type { SessionFacts } from './session-model.js'
import { computePartitionRoots, computeStateRoot } from '@chronolog/materializer'
import type { JsonValue } from '@chronolog/protocol'

const closes: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of closes.splice(0).reverse()) await close().catch(() => undefined) })

const opIdOf = (raw: Uint8Array): string => Buffer.from(operationIdDigest(decodeSignedOperation(raw).coreBytes)).toString('hex')
const device = (): Promise<ApplicationDevice> => openApplicationDevice({ store: new MemoryBytesStore(), create: true })
const publicFacts = (publicOps: readonly Uint8Array[], casNodes: SessionFacts['casNodes'] = []): SessionFacts =>
  ({ publicOps, encryptedEnvelopes: [], casNodes, retentions: [], evidence: [] })

/**
 * Administrator `a` and writer `b` on a private log; `a` admits `members` more devices (one public
 * op each, with lockboxes) and writes a few notes, so the control log has members + 1 ops.
 */
async function fixture(options: { readonly snapshotTrust?: 'verify' | 'administrators' | 'none'; readonly members?: number } = {}) {
  const [a, b] = await Promise.all([device(), device()])
  const created = await createLogGenesis({
    creator: { publicKey: a.identity.publicKey, wrapKey: a.wrapKey.publicKey, pqWrapKey: a.pqWrapKey!.publicKey, reader: true, writer: true, administrator: true },
    privateLog: true,
    topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    ...(options.snapshotTrust === undefined ? {} : { snapshotTrust: options.snapshotTrust }),
  })
  const open = async (dev: ApplicationDevice, withKey = false): Promise<ApplicationSession> => {
    const session = await createApplicationSession({
      device: dev, genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(withKey ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}),
    })
    closes.push(() => session.close())
    return session
  }
  const source = await open(a, true)
  let ts = 1_000n
  const tick = (): bigint => (ts += 10n)
  await (await source.admitMember({ publicKey: b.identity.publicKey, wrapKey: b.wrapKey.publicKey, pqWrapKey: b.pqWrapKey!.publicKey, reader: true, writer: true, authorTimestampMs: tick() })).materialized()
  for (let i = 0; i < (options.members ?? 4); i++) {
    const m = await device()
    await (await source.admitMember({ publicKey: m.identity.publicKey, wrapKey: m.wrapKey.publicKey, pqWrapKey: m.pqWrapKey!.publicKey, reader: true, writer: false, authorTimestampMs: tick() })).materialized()
    await m.close()
  }
  for (let i = 0; i < 3; i++) await (await source.command('set', { key: `n${i}`, value: i }, { authorTimestampMs: tick() })).materialized()
  return { a, b, created, open, source, tick }
}

/** A fresh replica that replays every fact `from` holds (the reference for determinism). */
async function replayed(open: (dev: ApplicationDevice, withKey?: boolean) => Promise<ApplicationSession>, from: ApplicationSession, withKey = false): Promise<ApplicationSession> {
  const full = await open(await device(), withKey)
  await full.mergeFacts(withKey ? await from.exportFacts() : publicFacts((await from.exportPublicControlFacts()).publicOps))
  return full
}

/** Same control partition, same combined state, history and revision digest. */
function expectSameState(actual: ApplicationSession, expected: ApplicationSession): void {
  expect(actual.partitionRoots().public).toEqual(expected.partitionRoots().public)
  const a = actual.revision(), e = expected.revision()
  expect({ stateRoot: a.stateRoot, historyDigest: a.historyDigest, digest: a.digest }).toEqual({ stateRoot: e.stateRoot, historyDigest: e.historyDigest, digest: e.digest })
}

/** The honest bundle of `source` with forged control state (same coverage and history), sealed by `sealer`. */
async function forgedBundle(source: ApplicationSession, sealer: ApplicationDevice): Promise<Uint8Array> {
  const opened = (await openSnapshotBundle((await source.exportControlSnapshot())!, source.logId, true, () => undefined))!
  const topics = { ...opened.cache.topics, $admission: { ...(opened.cache.topics.$admission as Record<string, JsonValue>), forged: true } }
  const roots = computePartitionRoots(topics, true, opened.cache.executionState)
  return encodeSnapshotBundle({
    logId: source.logId,
    scope: 'control',
    cache: { ...opened.cache, topics, stateRoot: computeStateRoot(topics, true, opened.cache.executionState) },
    casNodes: opened.casNodes,
    partitions: { public: { stateRoot: roots.public!, historyDigest: opened.header.partitions.public!.historyDigest } },
    envelopes: snapshotCoverage([]),
    evidence: [],
    sealer: sealer.identity,
  })
}

describe('control snapshot bundles', () => {
  it('are public, plaintext and cover exactly the public ops of the control replay', async () => {
    const { source } = await fixture()
    const bytes = (await source.exportControlSnapshot())!
    const header = (await readSnapshotBundleHeader(bytes, source.logId))!
    expect(header.scope).toBe('control')
    expect(header.sealing).toBe('plain')
    expect(Object.keys(header.partitions)).toEqual(['public'])
    expect(header.envelopes.count).toBe(0)
    const control = await source.exportPublicControlFacts()
    expect(header.ops.ids).toEqual(control.publicOps.map(opIdOf).sort())
    expect(header.partitions.public).toEqual(source.partitionRoots().public)
    // Its roots are the blind host's own replay of the same public ops (what a host checks on upload).
    const blind = await replayBlindHostControl({
      genesis: source.genesis,
      publicOps: control.publicOps.map(raw => {
        const signed = decodeSignedOperation(raw)
        return { opId: operationIdDigest(signed.coreBytes), core: decodeOperationCore(signed.coreBytes), verified: true }
      }),
      publicCasNodes: control.casNodes.map(n => ({ hash: n.hash, bytes: n.bytes })),
    })
    expect({ stateRoot: header.stateRoot, historyDigest: header.historyDigest }).toEqual({ stateRoot: blind.stateRoot, historyDigest: blind.historyDigest })
    expect(header.partitions.public).toEqual(blind.publicPartition)
    // A state bundle importer never takes a control bundle, and vice versa.
    const fresh = await (await fixture()).open(await device())
    expect(await fresh.importMaterializedSnapshot(bytes)).toBe(false)
  })
})

describe('snapshotTrust: administrators', () => {
  it('trusts an administrator-sealed control bundle without replay; newer ops fold on top; roots match a full replay', async () => {
    const { a, open, source, tick } = await fixture({ snapshotTrust: 'administrators' })
    const bundle = (await source.exportControlSnapshot())!
    const covered = new Set((await readSnapshotBundleHeader(bundle, source.logId))!.ops.ids)
    // A device admitted after the bundle's frontier.
    const late = await device()
    await (await source.admitMember({ publicKey: late.identity.publicKey, wrapKey: late.wrapKey.publicKey, pqWrapKey: late.pqWrapKey!.publicKey, reader: true, writer: true, authorTimestampMs: tick() })).materialized()
    const all = (await source.exportPublicControlFacts()).publicOps
    const newer = all.filter(raw => !covered.has(opIdOf(raw)))
    expect(newer).toHaveLength(1)

    const fresh = await open(late)
    expect(fresh.wantsControlSnapshot()).toBe(true)
    expect(await fresh.importControlSnapshot(bundle)).toBe(true)
    expect(fresh.controlSnapshot).toBe('trusted')
    expect(fresh.status.controlSnapshot).toBe('trusted')
    // Access decisions come from the trusted control state at once: the bundle's members are readers.
    expect(fresh.isAdministrator(a.identity.publicKey)).toBe(true)
    expect(fresh.isReader(late.identity.publicKey)).toBe(false)
    await fresh.mergeFacts(publicFacts(newer))
    expect(fresh.isReader(late.identity.publicKey)).toBe(true)
    // Its lockbox opens from the trusted state: it can read and author right away.
    expect(fresh.status.keyState).toBe('ready')
    expect(fresh.status.canAuthorData).toBe(true)
    expectSameState(fresh, await replayed(open, source))

    // The covered ops arrive later (host sync): nothing is replayed, an audit confirms the bundle.
    await fresh.mergeFacts(publicFacts(all))
    expect(fresh.controlSnapshot).toBe('trusted')
    expect(await fresh.auditSnapshot()).toBe('confirmed')
    expect(fresh.controlSnapshot).toBeNull()
    expectSameState(fresh, await replayed(open, source))
  })

  it('treats a non-administrator\'s bundle as provisional; an audit catches an administrator\'s forgery', async () => {
    const { a, b, open, source } = await fixture({ snapshotTrust: 'administrators' })
    const all = (await source.exportPublicControlFacts()).publicOps
    const byWriter = await forgedBundle(source, b)
    const victim = await open(await device())
    expect(await victim.importControlSnapshot(byWriter)).toBe(true)
    expect(victim.controlSnapshot).toBe('provisional')

    const byAdmin = await forgedBundle(source, a)
    const second = await open(await device())
    expect(await second.importControlSnapshot(byAdmin)).toBe(true)
    expect(second.controlSnapshot).toBe('trusted')
    await second.mergeFacts(publicFacts(all))
    expect(await second.auditSnapshot()).toBe('rejected')
    expect(second.controlSnapshot).toBeNull()
    expect(second.snapshotRejections[0]).toMatchObject({ kind: 'snapshot_rejected', scope: 'control', sealer: a.identity.publicKey, trusted: true })
    expectSameState(second, await replayed(open, source))
  })
})

describe('snapshotTrust: verify (default)', () => {
  it('never uses provisional control state as an owner checkpoint or branch origin', async () => {
    const { a, b, open, source } = await fixture({ members: 1 })
    const returningOwner = await openApplicationDevice({
      store: new MemoryBytesStore(), create: true,
      managedSigner: a.identity, managedWrapKey: a.wrapKey,
      ...(a.pqWrapKey === undefined ? {} : { managedPqWrapKey: a.pqWrapKey }),
    })
    const victim = await open(returningOwner, true)
    expect(victim.isReader(a.identity.publicKey)).toBe(true)
    expect(await victim.importControlSnapshot(await forgedBundle(source, b))).toBe(true)
    expect(victim.controlSnapshot).toBe('provisional')
    expect(victim.snapshotProvisional).toBe(false)
    await expect(victim.checkpoint()).rejects.toThrow('CHECKPOINT_SOURCE_INCOMPLETE')
    await expect(victim.fork()).rejects.toThrow('BRANCH_SOURCE_INCOMPLETE')
  })

  it('serves reads from a provisional bundle while access comes from the own replay, then settles in the background', async () => {
    const { open, source, tick } = await fixture()
    const bundle = (await source.exportControlSnapshot())!
    const admissionAtBundle = source.topic('$admission')
    const covered = new Set((await readSnapshotBundleHeader(bundle, source.logId))!.ops.ids)
    const late = await device()
    await (await source.admitMember({ publicKey: late.identity.publicKey, wrapKey: late.wrapKey.publicKey, pqWrapKey: late.pqWrapKey!.publicKey, reader: true, writer: true, authorTimestampMs: tick() })).materialized()
    const all = (await source.exportPublicControlFacts()).publicOps
    const newer = all.filter(raw => !covered.has(opIdOf(raw)))

    const fresh = await open(late)
    expect(await fresh.importControlSnapshot(bundle)).toBe(true)
    expect(fresh.controlSnapshot).toBe('provisional')
    expect(fresh.snapshotProvisional).toBe(false)
    // Reads: the bundle's control state.
    expect(fresh.topic('$admission')).toEqual(admissionAtBundle)
    expect(await fresh.exportMaterializedSnapshot()).toBeNull()
    expect(await fresh.exportControlSnapshot()).toBeNull()
    await fresh.mergeFacts(publicFacts(newer))
    // The device's own admission is on the log now, but it never presents itself as admitted (or
    // opens a key) from provisional state.
    expect(fresh.isReader(late.identity.publicKey)).toBe(false)
    expect(fresh.status.keyState).not.toBe('ready')
    expect(fresh.admission.roster().readers).not.toContain(late.identity.publicKey)

    // Covered ops arrive: the background replay confirms the bundle.
    await fresh.mergeFacts(publicFacts(all))
    await expect.poll(() => fresh.controlSnapshot, { timeout: 10_000 }).toBeNull()
    await fresh.mergeFacts(publicFacts([]))
    await expect.poll(() => fresh.isReader(late.identity.publicKey), { timeout: 10_000 }).toBe(true)
    expect(fresh.status.keyState).toBe('ready')
    expect(fresh.snapshotRejections).toHaveLength(0)
    expectSameState(fresh, await replayed(open, source))
  })

  it('reports settlement as a new readable revision (onChange) carrying the changed membership', async () => {
    const { open, source, tick } = await fixture()
    const bundle = (await source.exportControlSnapshot())!
    const covered = new Set((await readSnapshotBundleHeader(bundle, source.logId))!.ops.ids)
    const late = await device()
    await (await source.admitMember({ publicKey: late.identity.publicKey, wrapKey: late.wrapKey.publicKey, pqWrapKey: late.pqWrapKey!.publicKey, reader: true, writer: true, authorTimestampMs: tick() })).materialized()
    const all = (await source.exportPublicControlFacts()).publicOps
    const fresh = await open(late)
    expect(await fresh.importControlSnapshot(bundle)).toBe(true)
    await fresh.mergeFacts(publicFacts(all.filter(raw => !covered.has(opIdOf(raw)))))
    expect(fresh.revision().basis).toEqual({ state: 'replayed', control: 'provisional' })
    expect(fresh.isReader(late.identity.publicKey)).toBe(false)

    // A subscriber that re-judges membership on onChange only (no onStatus) sees the device admitted.
    const seen: { readonly control: string; readonly reader: boolean }[] = []
    fresh.onChange(change => { seen.push({ control: change.revision.basis.control, reader: fresh.isReader(late.identity.publicKey) }) })
    await fresh.mergeFacts(publicFacts(all))
    await expect.poll(() => seen.at(-1), { timeout: 10_000 }).toEqual({ control: 'replayed', reader: true })
    expect(fresh.controlSnapshot).toBeNull()
    expect(fresh.revision().basis).toEqual({ state: 'replayed', control: 'replayed' })
  })

  it('detects a forged control bundle, discards it, reports snapshot_rejected and never re-adopts it', async () => {
    const { b, open, source } = await fixture()
    const all = (await source.exportPublicControlFacts()).publicOps
    const forged = await forgedBundle(source, b)
    const victim = await open(await device())
    expect(await victim.importControlSnapshot(forged)).toBe(true)
    expect(victim.controlSnapshot).toBe('provisional')
    await victim.mergeFacts(publicFacts(all))
    await expect.poll(() => victim.snapshotRejections.length, { timeout: 10_000 }).toBe(1)
    expect(victim.status.snapshotRejections?.[0]).toMatchObject({ kind: 'snapshot_rejected', scope: 'control', sealer: b.identity.publicKey, reason: 'replay_mismatch', trusted: false })
    expect(victim.controlSnapshot).toBeNull()
    await victim.mergeFacts(publicFacts([]))
    expectSameState(victim, await replayed(open, source))
    // The same replica never adopts it again (it holds history now, too).
    expect(await victim.importControlSnapshot(forged)).toBe(false)
  })
})

describe('snapshotTrust: none', () => {
  it('never adopts a control bundle; the device replays the control log', async () => {
    const { open, source } = await fixture({ snapshotTrust: 'none' })
    const bundle = (await source.exportControlSnapshot())!
    const fresh = await open(await device())
    expect(await fresh.importControlSnapshot(bundle)).toBe(false)
    expect(fresh.controlSnapshot).toBeNull()
    await fresh.mergeFacts(publicFacts((await source.exportPublicControlFacts()).publicOps))
    expectSameState(fresh, await replayed(open, source))
  })

  it('obeys a bundle that turned trust stricter than genesis', async () => {
    const { open, source, tick } = await fixture({ snapshotTrust: 'administrators' })
    await (await source.submit({ visibility: 'public', updates: [{ topic: '$admission', input: { action: 'setSnapshotTrust', mode: 'none' } }], authorTimestampMs: tick() })).materialized()
    const fresh = await open(await device())
    expect(await fresh.importControlSnapshot((await source.exportControlSnapshot())!)).toBe(false)
    expect(fresh.wantsControlSnapshot()).toBe(true)
  })
})

describe('frontier, removal and fallback', () => {
  it('a member removed after the frontier learns it, and so does every fresh device', async () => {
    const { a, b, open, source, tick } = await fixture({ snapshotTrust: 'administrators' })
    const bundle = (await source.exportControlSnapshot())!
    const covered = new Set((await readSnapshotBundleHeader(bundle, source.logId))!.ops.ids)
    await (await source.removeMember(b.identity.publicKey, { authorTimestampMs: tick() })).materialized()
    const newer = (await source.exportPublicControlFacts()).publicOps.filter(raw => !covered.has(opIdOf(raw)))
    expect(newer.length).toBeGreaterThan(0)

    // A fresh device sees `b` admitted by the bundle and removed by the newer op.
    const bFresh = await open(await device())
    expect(await bFresh.importControlSnapshot(bundle)).toBe(true)
    expect(bFresh.isReader(b.identity.publicKey)).toBe(true)
    await bFresh.mergeFacts(publicFacts(newer))
    expect(bFresh.isReader(b.identity.publicKey)).toBe(false)
    expect(bFresh.isMember(b.identity.publicKey)).toBe(false)
    expect(bFresh.admission.roster()).toEqual(source.admission.roster())
    expect(bFresh.isAdministrator(a.identity.publicKey)).toBe(true)
    expectSameState(bFresh, await replayed(open, source))
  })

  it('an uncovered op that sorts before the frontier drops it and replays every held op', async () => {
    const { open, source } = await fixture({ snapshotTrust: 'administrators' })
    const all = (await source.exportPublicControlFacts()).publicOps
    const fresh = await open(await device())
    expect(await fresh.importControlSnapshot((await source.exportControlSnapshot())!)).toBe(true)
    // An op authored offline earlier than the frontier, delivered late.
    const offline = await source.submit({ visibility: 'public', updates: [{ topic: '$admission', input: { action: 'setSnapshotTrust', mode: 'verify' } }], authorTimestampMs: 1_001n })
    await offline.materialized()
    const control = (await source.exportPublicControlFacts()).publicOps
    expect(control.length).toBe(all.length + 1)
    await fresh.mergeFacts(publicFacts(control))
    expect(fresh.controlSnapshot).toBeNull()
    expectSameState(fresh, await replayed(open, source))
  })

  it('without a bundle (old pages, garbage, a state bundle) the device replays everything', async () => {
    const { open, source } = await fixture()
    const fresh = await open(await device())
    expect(await fresh.importControlSnapshot(new Uint8Array([1, 2, 3]))).toBe(false)
    const facts = await source.exportFacts()
    const keyed = await open(await device(), true)
    await keyed.mergeFacts(facts)
    expect(await fresh.importControlSnapshot((await keyed.exportMaterializedSnapshot())!)).toBe(false)
    expect(fresh.wantsControlSnapshot()).toBe(true)
    await fresh.mergeFacts(publicFacts((await source.exportPublicControlFacts()).publicOps))
    expect(fresh.wantsControlSnapshot()).toBe(false)
    expectSameState(fresh, await replayed(open, source))
  })

  it('a member device with keys adopts the bundle and still converges on its encrypted history', async () => {
    const { open, source } = await fixture({ snapshotTrust: 'administrators' })
    const bundle = (await source.exportControlSnapshot())!
    const fresh = await open(await device(), true)
    expect(await fresh.importControlSnapshot(bundle)).toBe(true)
    // Encrypted ops sort before the frontier: the main kernel replays them with every held op.
    await fresh.mergeFacts(await source.exportFacts())
    expectSameState(fresh, await replayed(open, source, true))
    expect((await fresh.query('notes', { key: 'n2' })).value).toEqual((await source.query('notes', { key: 'n2' })).value)
  })
})
