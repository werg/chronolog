import { afterEach, describe, expect, it, vi } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { casRef, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { inspectBranch } from './branches.js'
import { deferred } from './content-test-fixture.js'
import { openApplicationDevice, type ApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createFramedPeerConnectionPair } from './network-wire.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { vi.restoreAllMocks(); for (const session of sessions.splice(0).reverse()) await session.close() })

const APP = `import { get } from 'chronolog:cas';
export default {
  reduce(state, tx) { return { ok: true, state: tx.payload.probe ? JSON.parse(get(tx.payload.probe)) : tx.payload }; },
  query(state, input) { return input && input.ref ? JSON.parse(get(input.ref)) : state; }
};`

async function device(data: MemoryBytesStore, metadata: MemoryBytesStore): Promise<ApplicationDevice> {
  return openApplicationDevice({ store: metadata, create: true,
    openStorage: async () => ({ store: data, close: async () => undefined }), close: async () => undefined })
}

async function sharedBranch(aliasSource = false) {
  const data = new MemoryBytesStore(), metadata = new MemoryBytesStore()
  const owner = await device(data, metadata)
  const source = await createLogGenesis({
    creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey }, privateLog: true, enableBranches: true,
    privateImports: { 'app/state': APP }, topics: {
      kept: { module: 'app/state', initialState: null }, omitted: { module: 'app/state', initialState: null },
    },
  })
  const parent = await createApplicationSession({ device: owner, genesis: source.genesisBytes, casNodes: source.casNodes,
    epochKeys: new Map([[0, source.epoch0Key!]]) })
  sessions.push(parent)
  const selected = await parent.cas.put(utf8('selected private data'), [], 'private')
  const secret = await parent.cas.put(utf8('omitted private parent data'), [], 'private')
  await parent.submit({ authorTimestampMs: 10n, awaitMaterialized: true, updates: [
    { topic: 'kept', input: { ref: casRef(selected) } }, { topic: 'omitted', input: { ref: casRef(secret) } },
  ] })
  const peerData = new MemoryBytesStore(), peerMetadata = new MemoryBytesStore(), peerDevice = await device(peerData, peerMetadata)
  const destination = await createLogGenesis({
    creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey },
    members: [{ publicKey: peerDevice.identity.publicKey, wrapKey: peerDevice.wrapKey.publicKey, reader: true, writer: true }],
    privateLog: true, enableBranches: true, privateImports: { 'app/state': APP },
    topics: { kept: { module: 'app/state' }, probe: { module: 'app/state', initialState: null } },
  })
  const branch = await parent.fork({ origin: destination.genesisBytes, topics: ['kept'], casNodes: destination.casNodes, authorTimestampMs: 20n })
  const child = await createApplicationSession({ device: await device(data, metadata), genesis: branch.genesisBytes,
    casNodes: branch.casNodes, groupEpochKeys: branch.groupEpochKeys, ...(aliasSource ? { applicationId: parent.applicationId } : {}) })
  sessions.push(child)
  await child.initializeBranchKeys(branch.groupEpochKeys, { authorTimestampMs: 21n })
  const provenance = inspectBranch(branch.genesisBytes).sourceCheckpoint!
  const forbidden = [secret, parseCasRef(provenance.historyRef), parseCasRef(provenance.derivation.drvRef), parseCasRef(provenance.derivation.outputRef)]
  return { data, metadata, source, parent, child, branch, peerDevice, selected, secret, forbidden }
}

describe('private CAS grants belong to a log', () => {
  it('keeps omitted parent state and provenance unavailable to a private child sharing the same device store', async () => {
    const f = await sharedBranch(true)
    expect(f.child.applicationId).toBe(f.parent.applicationId)
    expect(f.child.logId).not.toBe(f.parent.logId)
    expect(f.child.topic('omitted')).toBeNull()
    expect((await f.child.query('probe', { ref: casRef(f.selected) })).value).toMatchObject({ bytesHex: bytesToHex(utf8('selected private data')) })
    for (const hash of f.forbidden) {
      expect(await f.parent.cas.get(hash, 'private')).not.toBeNull()
      expect(await f.child.cas.get(hash, 'any')).toBeNull()
      expect(f.child.cas.hasSync(hash, 'private')).toBe(false)
      await expect(f.child.query('probe', { ref: casRef(hash) })).rejects.toMatchObject({ name: 'MissingDependencyError', hash, kind: 'cas' })
    }
    const exported = await f.child.exportFacts({ includePrivateCas: true })
    expect(exported.casNodes.some(node => f.forbidden.includes(node.hash))).toBe(false)
    expect(await f.child.exportCasNodes(f.forbidden, true, { subgraph: true })).toEqual([])

    // A new local node may name a foreign hash; the link itself grants no access to that node.
    const wrapper = await f.child.cas.put(utf8('local wrapper'), [f.secret], 'private')
    expect((await f.child.cas.get(wrapper, 'private'))?.links).toEqual([f.secret])
    expect(await f.child.cas.get(f.secret, 'any')).toBeNull()
    const wire = await f.parent.cas.getRaw(f.secret, 'private')
    await f.child.mergeFacts({ publicOps: [], encryptedEnvelopes: [], retentions: [], evidence: [],
      casNodes: [{ hash: f.secret, bytes: wire!, partition: 'private' }] })
    expect((await f.child.query('probe', { ref: casRef(f.secret) })).value).toMatchObject({ bytesHex: bytesToHex(utf8('omitted private parent data')) })
    const childId = f.child.logId
    await f.child.close()
    const reopened = await createApplicationSession({ device: await device(f.data, f.metadata), logId: childId, applicationId: f.parent.applicationId })
    sessions.push(reopened)
    expect((await reopened.cas.get(f.secret, 'private'))?.bytes).toEqual(utf8('omitted private parent data'))
    expect(await reopened.cas.get(f.forbidden[1]!, 'private')).toBeNull()
  })

  it('does not serve omitted private history to an authenticated child peer requesting its provenance hash', async () => {
    const f = await sharedBranch()
    const remote = await createApplicationSession({ device: f.peerDevice, genesis: f.branch.genesisBytes,
      casNodes: f.branch.casNodes, groupEpochKeys: f.branch.groupEpochKeys })
    sessions.push(remote)
    const historyHash = f.forbidden[1]!
    const requested = deferred<void>(), originalExport = f.child.exportCasNodes.bind(f.child)
    const serving = vi.spyOn(f.child, 'exportCasNodes').mockImplementation(async (hashes, includePrivate, options) => {
      const nodes = await originalExport(hashes, includePrivate, options)
      if (hashes.includes(historyHash)) {
        expect(includePrivate).toBe(true)
        expect(nodes.some(node => f.forbidden.includes(node.hash))).toBe(false)
        requested.resolve()
      }
      return nodes
    })
    const [a, b] = createFramedPeerConnectionPair()
    const links = await Promise.all([f.child.connectPeer({ connection: a }), remote.connectPeer({ connection: b })])
    try {
      await Promise.all(links.map(link => link.synchronize()))
      // A live signed update makes the authenticated peer request the deliberately omitted history.
      const operation = await f.child.submit({ authorTimestampMs: 30n, awaitMaterialized: true, updates: [{ topic: 'probe', input: { probe: casRef(historyHash) } }] })
      expect((await operation.inspect()).pending).toBe('dependency')
      await requested.promise
      expect(serving).toHaveBeenCalled()
      expect(await remote.cas.get(historyHash, 'any')).toBeNull()
      expect(remote.missingCasDependencies()).toContain(historyHash)
      expect((await remote.exportFacts({ includePrivateCas: true })).casNodes.some(node => f.forbidden.includes(node.hash))).toBe(false)
    } finally { await Promise.all(links.map(link => link.close())) }
  })

  it('rejects a stored genesis identity mismatch before granting supplied private bytes', async () => {
    const data = new MemoryBytesStore(), metadata = new MemoryBytesStore(), owner = await device(data, metadata)
    const origin = await createLogGenesis({ creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey }, privateLog: true,
      privateImports: { 'app/state': APP }, topics: { value: { module: 'app/state', initialState: null } } })
    const wrongLogId = 'b'.repeat(64), key = `v2/${wrongLogId}/genesis`
    await data.put(key, origin.genesisBytes)
    await expect(createApplicationSession({ device: owner, logId: wrongLogId, casNodes: origin.casNodes })).rejects.toThrow('SESSION_CHAIN_ID_MISMATCH')
    expect((await data.keys()).filter(storedKey => storedKey.startsWith('cas/'))).toEqual([])
  })

  it('binds an implicit stored-genesis reopen before loading private CAS', async () => {
    const data = new MemoryBytesStore(), metadata = new MemoryBytesStore(), owner = await device(data, metadata)
    const origin = await createLogGenesis({ creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey }, privateLog: true,
      privateImports: { 'app/state': APP }, topics: { value: { module: 'app/state', initialState: null } } })
    const first = await createApplicationSession({ device: owner, genesis: origin.genesisBytes, casNodes: origin.casNodes,
      epochKeys: new Map([[0, origin.epoch0Key!]]) })
    sessions.push(first)
    const hash = await first.cas.put(utf8('scoped durable resource'), [], 'private')
    await first.submit({ awaitMaterialized: true, updates: [{ topic: 'value', input: { ref: casRef(hash) } }] })
    await first.close()
    const reopened = await createApplicationSession({ device: await device(data, metadata) })
    sessions.push(reopened)
    expect(reopened.logId).toBe(first.logId)
    expect((await reopened.query('value', { ref: casRef(hash) })).value).toMatchObject({ bytesHex: bytesToHex(utf8('scoped durable resource')) })
  })
})
