import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { computeCasHash, MemoryBytesStore } from '@chronolog/records'
import { assertValidReducersConfig, decodeSignedOperation, verifySignedOperation, type JsonValue } from '@chronolog/protocol'
import { createLogGenesis, type CreatedLogGenesis } from './genesis.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { inspectBranch, type CreatedLogBranch } from './branches.js'
import type { ApplicationSession } from './session.js'

const COUNTER = `export default {
  reduce(state, tx) {
    const count = ((state || {}).count || 0) + tx.payload.delta;
    if (state && typeof state.limit === 'number' && count > state.limit) return { ok: false, code: 'too_large' };
    return { ok: true, state: { ...(state || {}), count, ...(tx.payload.attachment ? { attachment: tx.payload.attachment } : {}) } };
  },
  query(state) { return state; }
};`
const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })

async function open(created: CreatedLogGenesis, device: ApplicationDevice): Promise<ApplicationSession> {
  const keys = (created as Partial<CreatedLogBranch>).groupEpochKeys
  const session = await createApplicationSession({
    device: await openApplicationDevice({
      store: new MemoryBytesStore(), create: true, managedSigner: device.identity, managedWrapKey: device.wrapKey,
      ...(device.pqWrapKey === undefined ? {} : { managedPqWrapKey: device.pqWrapKey }),
    }), genesis: created.genesisBytes, casNodes: created.casNodes,
    ...(keys === undefined ? created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) } : { groupEpochKeys: keys }),
  })
  sessions.push(session)
  return session
}

async function fixture(privateLog = false, initialState: JsonValue = { count: 0 }) {
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const created = await createLogGenesis({
    creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    privateLog, enableBranches: true, imports: { 'app/counter': COUNTER },
    topics: { counter: { module: 'app/counter', initialState } },
  })
  return { device, created, parent: await open(created, device) }
}
async function increment(session: ApplicationSession, delta: number, time: bigint, operationId = `increment:${time}`) {
  const op = await session.submit({ operationId, authorTimestampMs: time, updates: [{ topic: 'counter', input: { delta } }], awaitMaterialized: true })
  expect((await op.materialized()).outcome).toBe('accepted')
  return op
}

describe('forking and following signed histories', () => {
  it('pins a closed fork to exact replay provenance and isolates later parent operations', async () => {
    const { device, parent } = await fixture()
    await increment(parent, 1, 10n)
    const branch = await parent.fork({ authorTimestampMs: 20n, label: 'Experiment' })
    const info = inspectBranch(branch.genesisBytes)
    expect(info).toMatchObject({ parentLogId: parent.logId, depth: 1, mode: 'closed', label: 'Experiment' })
    expect(info.sourceCheckpoint).toMatchObject({ historyRef: expect.stringMatching(/^cas:sha256-/u), derivation: { runtime: 'chronolog/replay/v1' } })
    const child = await open(branch, device)
    expect(child.topic('counter')).toEqual({ count: 1 })
    await increment(parent, 2, 30n)
    await child.followOperations(await parent.exportBranchOperations())
    expect(child.topic('counter')).toEqual({ count: 1 })
    await increment(child, 4, 40n)
    expect(child.topic('counter')).toEqual({ count: 5 })
    expect(parent.topic('counter')).toEqual({ count: 3 })
  })

  it('starts a following origin from state and applies late parent facts under destination rules', async () => {
    const { device, parent } = await fixture()
    await increment(parent, 1, 10n)
    const branch = await parent.fork({ mode: 'open', authorTimestampMs: 20n })
    expect(inspectBranch(branch.genesisBytes).sourceCheckpoint?.derivation.runtime).toBe('chronolog/replay/v1')
    expect(branch.genesis.initialTopics.counter).toEqual({ count: 1 })
    const child = await open(branch, device)
    await increment(child, 100, 30n, 'increment:10')
    await increment(parent, 10, 15n)
    await increment(parent, 2, 40n)
    await child.followOperations(await parent.exportBranchOperations())
    expect(child.topic('counter')).toEqual({ count: 113 })
    const second = await open(branch, device)
    await second.mergeFacts(await child.exportFacts())
    expect(second.revision().digest).toBe(child.revision().digest)
  })

  it('lets an origin replace application state before admitting later source operations', async () => {
    const { device, parent } = await fixture()
    await increment(parent, 1, 10n)
    const branch = await parent.fork({ mode: 'open', authorTimestampMs: 20n, rewrite: { counter: { count: 1000 } } })
    const child = await open(branch, device)
    expect(child.topic('counter')).toEqual({ count: 1000 })
    await increment(parent, 2, 30n)
    await child.followOperations(await parent.exportBranchOperations())
    expect(child.topic('counter')).toEqual({ count: 1002 })
  })

  it('copies selected state into a different ordinary origin without copying source authority, reducers or private history', async () => {
    const sourceDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const destinationDevice = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const secret = utf8('Omitted source data and obsolete drafts')
    const secretHash = computeCasHash(secret)
    const source = await createLogGenesis({
      creator: { publicKey: sourceDevice.identity.publicKey, wrapKey: sourceDevice.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true, enableBranches: true,
      privateImports: { 'source/counter': COUNTER, 'source/omitted': `${COUNTER}\n// private omitted reducer` },
      topics: {
        counter: { module: 'source/counter', initialState: { count: 3 } },
        omitted: { module: 'source/omitted', initialState: { secret: 'Omitted topic', ref: `cas:sha256-${secretHash}` } },
      },
    })
    const parent = await open({ ...source, casNodes: [...source.casNodes, { hash: secretHash, bytes: secret, partition: 'private' }] }, sourceDevice)
    await increment(parent, 2, 10n)
    const destination = await createLogGenesis({
      creator: { publicKey: destinationDevice.identity.publicKey, wrapKey: destinationDevice.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: sourceDevice.identity.publicKey, writer: true, reader: false, administrator: false }],
      privateLog: true, enableBranches: true,
      privateImports: { 'destination/counter': COUNTER.replace('tx.payload.delta;', '(tx.payload.delta * 10);') },
      topics: { counter: { module: 'destination/counter', initialState: { count: 999 } } },
      limits: { maxFuel: 3_000_000 },
    })
    const branch = await parent.fork({ origin: destination.genesisBytes, topics: ['counter'], mode: 'open', casNodes: destination.casNodes, authorTimestampMs: 20n })
    const child = await open(branch, destinationDevice)
    await child.initializeBranchKeys(branch.groupEpochKeys, { authorTimestampMs: 21n })
    expect(child.topic('counter')).toEqual({ count: 5 })
    expect(child.topic('omitted')).toBeNull()
    expect(child.isAdministrator(destinationDevice.identity.publicKey)).toBe(true)
    expect(child.isAdministrator(sourceDevice.identity.publicKey)).toBe(false)
    expect(child.isReader(sourceDevice.identity.publicKey)).toBe(false)
    expect(child.isWriter(sourceDevice.identity.publicKey)).toBe(true)
    expect(child.genesis.limits.maxFuel).toBe(destination.genesis.limits.maxFuel)
    const bindings = assertValidReducersConfig(child.topic('$reducers'))
    expect(bindings.topics.counter?.module).toBe('destination/counter')
    expect(bindings.topics.omitted).toBeUndefined()
    expect(bindings.imports['source/omitted']).toBeUndefined()
    expect(bindings.imports['source/counter']).toBeUndefined()
    const transferred = new Set(branch.casNodes.map(node => node.hash))
    const provenance = inspectBranch(branch.genesisBytes).sourceCheckpoint!
    for (const hash of [secretHash, computeCasHash(utf8(`${COUNTER}\n// private omitted reducer`)), provenance.historyRef.slice(11), provenance.derivation.drvRef.slice(11), provenance.derivation.outputRef.slice(11)]) {
      expect(transferred.has(hash)).toBe(false)
    }
    // Even an operation timestamped before the fork is evaluated under the new reducer.
    await increment(parent, 3, 15n)
    await child.followOperations(await parent.exportBranchOperations())
    expect(child.topic('counter')).toEqual({ count: 35 })
    expect(parent.topic('counter')).toEqual({ count: 8 })
  })

  it('preserves explicitly rewritten custom admission when no standard mode preset is requested', async () => {
    const { device, parent } = await fixture()
    await increment(parent, 1, 10n)
    const config = assertValidReducersConfig(parent.topic('$reducers'))
    const admission = parent.topic('$admission') as Readonly<Record<string, JsonValue>>
    const branch = await parent.fork({
      authorTimestampMs: 20n,
      rewrite: {
        $reducers: {
          ...config, imports: { ...config.imports, 'custom/admission': config.imports['chronolog/admission']! },
          topics: { ...config.topics, $admission: { ...config.topics.$admission!, module: 'custom/admission' } },
        } as unknown as JsonValue,
        $admission: { ...admission, logTargets: { sources: [{ logId: parent.logId, topics: ['counter'] }] } },
      },
    })
    const child = await open(branch, device)
    await increment(parent, 2, 30n)
    await child.followOperations(await parent.exportBranchOperations())
    expect(child.topic('counter')).toEqual({ count: 3 })
  })

  it('provisions an explicitly selected audience when the destination moves copied state to a new key group', async () => {
    const { device, parent } = await fixture(true)
    await increment(parent, 1, 10n)
    const group = 'a1'.repeat(32)
    const destination = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true, enableBranches: true,
      imports: { 'app/counter': COUNTER },
      topics: { counter: { module: 'app/counter', group } },
    })
    const branch = await parent.fork({
      origin: destination.genesisBytes, topics: ['counter'], casNodes: destination.casNodes,
      groupRecipients: { [group]: [device.identity.publicKey] }, authorTimestampMs: 20n,
    })
    const child = await open(branch, device)
    await child.initializeBranchKeys(branch.groupEpochKeys, { authorTimestampMs: 21n })
    expect(child.currentEpoch(group)).toBe(0)
    expect(child.topic('counter')).toEqual({ count: 1 })
    await increment(child, 2, 30n)
    expect(child.topic('counter')).toEqual({ count: 3 })
  })

  it('selects an original branch operation in the parent and preserves its signed provenance', async () => {
    const { device, parent } = await fixture()
    await increment(parent, 1, 10n)
    const branch = await parent.fork({ authorTimestampMs: 20n })
    const child = await open(branch, device)
    const edit = await increment(child, 4, 30n)
    const originals = await child.exportBranchOperations({ opIds: [edit.id] })
    expect(bytesToHex((await verifySignedOperation(decodeSignedOperation(originals[0]!))).core.logId)).toBe(child.logId)
    await (await parent.registerBranch({ genesisBytes: branch.genesisBytes }, { authorTimestampMs: 40n })).materialized()
    await (await parent.setBranchStatus({ logId: child.logId, action: 'select', opIds: [edit.id] }, { authorTimestampMs: 50n })).materialized()
    const picked = await parent.cherryPick(originals[0]!, { authorTimestampMs: 60n })
    expect((await picked.materialized()).outcome).toBe('accepted')
    expect(parent.topic('counter')).toEqual({ count: 5 })
    const again = await parent.cherryPick(originals[0]!, { operationId: 'retry-selection', authorTimestampMs: 70n })
    await again.materialized()
    expect(parent.topic('counter')).toEqual({ count: 5 })
    const facts = await parent.exportFacts()
    const authored = facts.publicOps.map(decodeSignedOperation)
    const selected = await Promise.all(authored.map(verifySignedOperation))
    expect(selected.find(op => bytesToHex(op.opId) === picked.id)?.core.importedFrom).toEqual(decodeSignedOperation(originals[0]!))
  })

  it('commits Merkle ancestry while following only the parent granted by destination admission', async () => {
    const { device, parent } = await fixture()
    await increment(parent, 1, 10n)
    const first = await parent.fork({ mode: 'open', authorTimestampMs: 20n })
    const child = await open(first, device)
    await increment(child, 100, 30n)
    const second = await child.fork({ mode: 'open', authorTimestampMs: 40n })
    const grandchild = await open(second, device)
    expect(grandchild.topic('counter')).toEqual({ count: 101 })
    await increment(parent, 5, 50n)
    await grandchild.followOperations(await parent.exportBranchOperations())
    expect(grandchild.topic('counter')).toEqual({ count: 101 })
    await increment(child, 5, 60n)
    await grandchild.followOperations(await child.exportBranchOperations())
    expect(grandchild.topic('counter')).toEqual({ count: 106 })
    expect(inspectBranch(second.genesisBytes).depth).toBe(2)
  })

  it('previews and merges a selection atomically, rolling back every effect if any reducer rejects', async () => {
    const { device, parent } = await fixture(false, { count: 0, limit: 5 })
    const branch = await parent.fork({ authorTimestampMs: 20n, rewrite: { counter: { count: 0, limit: 100 } } })
    const child = await open(branch, device)
    const one = await increment(child, 3, 30n)
    await increment(child, 4, 40n)
    await (await parent.registerBranch({ genesisBytes: branch.genesisBytes }, { authorTimestampMs: 50n })).materialized()
    await (await parent.setBranchStatus({ logId: child.logId, action: 'include' }, { authorTimestampMs: 60n })).materialized()
    const operations = await child.exportBranchOperations()
    const beforeCount = (await parent.exportFacts()).publicOps.length
    const preview = await parent.previewBranchMerge({ operations }, { authorTimestampMs: 70n })
    expect(preview.simulation.outcome).toBe('rejected')
    expect((await parent.exportFacts()).publicOps.length).toBe(beforeCount)
    const result = await parent.mergeBranch({ operations }, { operationId: 'atomic-merge', authorTimestampMs: 70n })
    expect(result).toHaveLength(2)
    expect(new Set(result.map(item => item.opId)).size).toBe(1)
    expect(result.every(item => item.outcome === 'rejected')).toBe(true)
    expect(parent.topic('counter')).toEqual({ count: 0, limit: 5 })
    const selected = await child.exportBranchHistory({ opIds: [one.id] })
    await parent.mergeFacts({ casNodes: selected.casNodes, publicOps: [], encryptedEnvelopes: [], evidence: [], retentions: [] })
    const accepted = await parent.includeHistory({ historyRef: selected.historyRef }, { authorTimestampMs: 80n })
    expect((await accepted.materialized()).outcome).toBe('accepted')
    expect(parent.topic('counter')).toEqual({ count: 3, limit: 5 })
    const frozen = await parent.fork({ authorTimestampMs: 90n })
    const copy = await open(frozen, device)
    await (await copy.setLogTargets({ sources: [{ logId: child.logId, topics: ['counter'] }] }, { authorTimestampMs: 100n })).materialized()
    const duplicate = await copy.cherryPick((await child.exportBranchOperations({ opIds: [one.id] }))[0]!, { authorTimestampMs: 110n })
    expect((await duplicate.materialized()).outcome).toBe('rejected')
    expect(copy.topic('counter')).toEqual({ count: 3, limit: 5 })
  })

  it('keeps copied private attachments readable only to their original recipients', async () => {
    const { device, parent } = await fixture(true)
    const bytes = utf8('A private attachment')
    const attachment = await parent.content.put(bytes)
    await (await parent.submit({ authorTimestampMs: 10n, awaitMaterialized: true, updates: [{ topic: 'counter', input: { delta: 0, attachment: { ...attachment } } }] })).materialized()
    const branch = await parent.fork({ authorTimestampMs: 20n })
    const child = await open(branch, device)
    await child.initializeBranchKeys(branch.groupEpochKeys, { authorTimestampMs: 21n })
    expect(await child.content.get(attachment)).toEqual(bytes)
    const outsider = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    await (await child.admitMember({ publicKey: outsider.identity.publicKey, wrapKey: outsider.wrapKey.publicKey, reader: true, writer: false, authorTimestampMs: 30n })).materialized()
    const reader = await open({ logId: branch.logId, genesis: branch.genesis, genesisBytes: branch.genesisBytes, casNodes: branch.casNodes }, outsider)
    await reader.mergeFacts(await child.exportFacts())
    expect(reader.isReader(outsider.identity.publicKey)).toBe(true)
    expect(reader.topic('counter')).toMatchObject({ attachment: { id: attachment.id } })
    await expect(reader.content.get(attachment)).rejects.toThrow('CONTENT_KEY_MISSING')
    // The inherited scope never becomes an envelope key for the child.
    expect(reader.epochKey(0)).toEqual(branch.epoch0Key)
    expect(reader.epochKey(0)).not.toEqual(parent.epochKey(0))
  })

  it('encrypts private origin state with fresh keys and copies it into a following child', async () => {
    const { device, created, parent } = await fixture(true)
    await increment(parent, 1, 10n)
    const closed = await parent.fork({ authorTimestampMs: 20n })
    expect(closed.epoch0Key).not.toEqual(created.epoch0Key)
    expect(closed.genesis.initialTopics.counter).toBeUndefined()
    const child = await open(closed, device)
    await child.initializeBranchKeys(closed.groupEpochKeys, { authorTimestampMs: 21n })
    expect(child.topic('counter')).toEqual({ count: 1 })
    await increment(child, 2, 30n)
    const grandchild = await child.fork({ mode: 'open', authorTimestampMs: 40n })
    const following = await open(grandchild, device)
    await following.initializeBranchKeys(grandchild.groupEpochKeys, { authorTimestampMs: 41n })
    expect(following.topic('counter')).toEqual({ count: 3 })
    await increment(child, 4, 50n)
    await following.followOperations(await child.exportBranchOperations())
    expect(following.topic('counter')).toEqual({ count: 7 })
    const checkpoint = await following.checkpoint()
    expect(checkpoint.snapshot.stateRoot).toBe(following.revision().stateRoot)
  })
})
