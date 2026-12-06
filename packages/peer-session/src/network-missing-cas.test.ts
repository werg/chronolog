import { afterEach, describe, expect, it, vi } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore, casRef, encodeCasNode, hashCasNode } from '@chronolog/records'
import { deferred } from './content-test-fixture.js'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { ApplicationMessageWire, createFramedPeerConnectionPair } from './network-wire.js'
import { createApplicationSession } from './runtime.js'

const closes: (() => Promise<unknown> | void)[] = []
afterEach(async () => {
  for (const close of closes.splice(0).reverse()) await close()
  vi.restoreAllMocks()
})

async function fixture(privateLog: boolean, availability: 'available' | 'unavailable' | 'denied', options: {
  readonly surplus?: 1 | 2
  readonly owner?: 'receiver' | 'source'
  readonly holdFactRead?: boolean
  readonly holdCasMerge?: boolean
} = {}) {
  const devices = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
  devices.sort((a, b) => a.identity.publicKey.localeCompare(b.identity.publicKey))
  if (options.owner === 'source') devices.reverse()
  const [receiverDevice, sourceDevice] = devices as [typeof devices[number], typeof devices[number]]
  const created = await createLogGenesis({
    creator: { publicKey: sourceDevice.identity.publicKey, wrapKey: sourceDevice.wrapKey.publicKey }, privateLog,
    members: [{ publicKey: receiverDevice.identity.publicKey, wrapKey: receiverDevice.wrapKey.publicKey, reader: true, writer: true }],
    imports: { reader: `import { get } from 'chronolog:cas'; export default {
      reduce(state, tx) { return {ok:true,state:tx.payload.ref ? JSON.parse(get(tx.payload.ref)).bytesHex : state}; }
    };` }, topics: { value: { module: 'reader', initialState: null } },
  })
  const open = async (device: typeof sourceDevice) => {
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes,
      ...(created.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, created.epoch0Key]]) }) })
    closes.push(() => session.close())
    return session
  }
  const receiver = await open(receiverDevice), source = await open(sourceDevice)
  const visibility = privateLog ? 'encrypted' : 'public'
  // One surplus takes the fingerprint push shortcut; two exercise a want/response exchange
  // when the receiver owns the round. Both must include fact reads and CAS in completion.
  await source.submit({ visibility, awaitMaterialized: true, authorTimestampMs: 10n, updates: [{ topic: 'value', input: {} }] })
  await receiver.mergeFacts(await source.exportFacts())
  if (options.surplus !== 1) await source.submit({ visibility, awaitMaterialized: true, authorTimestampMs: 20n, updates: [{ topic: 'value', input: {} }] })
  const payload = utf8('CAS reply must be processed before reconciliation ends')
  const raw = encodeCasNode(payload), hash = hashCasNode(raw)
  if (availability !== 'unavailable') await source.cas.putRaw(hash, raw, privateLog ? 'private' : 'public')
  const operation = await source.submit({ visibility, awaitMaterialized: true, authorTimestampMs: 30n,
    updates: [{ topic: 'value', input: { ref: casRef(hash) } }] })
  const requested = deferred<void>(), release = deferred<void>()
  closes.push(() => release.resolve())
  const exportNodes = source.exportCasNodes.bind(source)
  vi.spyOn(source, 'exportCasNodes').mockImplementation(async (hashes, includePrivate, options) => {
    if (hashes.includes(hash)) {
      requested.resolve()
      await release.promise
      if (availability === 'denied') return []
    }
    return exportNodes(hashes, includePrivate, options)
  })
  const factRead = deferred<void>(), releaseFacts = deferred<void>()
  if (options.holdFactRead === true) {
    const scope = privateLog ? 'private' : 'public'
    const surplus = new Set(source.factIds(scope).ids().filter(id => !receiver.factIds(scope).has(id)))
    const exportFacts = source.exportFactsById.bind(source)
    vi.spyOn(source, 'exportFactsById').mockImplementation(async (kind, ids) => {
      if (kind === scope && ids.some(id => surplus.has(id))) {
        factRead.resolve()
        await releaseFacts.promise
      }
      return exportFacts(kind, ids)
    })
  }
  const casMerge = deferred<void>(), releaseMerge = deferred<void>()
  if (options.holdCasMerge === true) {
    const merge = receiver.ingestFacts.bind(receiver)
    vi.spyOn(receiver, 'ingestFacts').mockImplementation(async (facts, mergeOptions) => {
      if (facts.casNodes.some(node => node.hash === hash)) {
        casMerge.resolve()
        await releaseMerge.promise
      }
      return merge(facts, mergeOptions)
    })
  }
  const sends = vi.spyOn(ApplicationMessageWire.prototype, 'send')
  const [a, b] = createFramedPeerConnectionPair()
  const links = await Promise.all([receiver.connectPeer({ connection: a }), source.connectPeer({ connection: b })])
  closes.push(async () => { release.resolve(); releaseFacts.resolve(); releaseMerge.resolve(); await Promise.all(links.map(link => link.close())) })
  const messages = () => sends.mock.calls.map(([value]) => value as { kind: string; partition?: string; requestId?: string; round?: string })
  return { receiver, source, operation, payload, hash, links, requested, release, messages, factRead, releaseFacts, casMerge, releaseMerge }
}

describe('initial reconciliation with missing CAS', () => {
  it.each([
    [false, 'available'], [false, 'unavailable'], [true, 'available'], [true, 'denied'],
  ] as const)('settles after the CAS response, including an empty one (private=%s, %s)', async (privateLog, availability) => {
    const f = await fixture(privateLog, availability)
    let completed = false
    const syncing = f.links[0].synchronize().then(() => { completed = true })
    void syncing.catch(() => undefined)
    await f.requested.promise
    const scope = privateLog ? 'private' : 'public'
    expect(f.messages().filter(message => message.kind === 'recon-end' && message.partition === scope)).toEqual([])
    expect(completed).toBe(false)
    f.release.resolve()
    await vi.waitFor(() => expect(completed).toBe(true), { timeout: 3000 })
    await syncing
    const messages = f.messages()
    expect(messages.findIndex(message => message.kind === 'recon-end' && message.partition === scope))
      .toBeGreaterThan(messages.findIndex(message => message.kind === 'cas'))
    if (availability === 'available') {
      expect(f.receiver.topic('value')).toBe(bytesToHex(f.payload))
      expect(await f.receiver.opOutcome(f.operation.id)).toBe('accepted')
      expect(f.receiver.missingCasDependencies()).toEqual([])
      expect(f.receiver.revision().stateRoot).toBe(f.source.revision().stateRoot)
    } else {
      expect(f.receiver.topic('value')).toBeNull()
      expect(f.receiver.missingCasDependencies()).toContain(f.hash)
      expect((await f.receiver.inspectOperation(f.operation.id)).pending).toBe('dependency')
    }
  })

  it('rejects synchronization on close while a CAS reply is pending and never ends that round', async () => {
    const f = await fixture(false, 'available')
    const syncing = f.links[0].synchronize()
    const rejected = expect(syncing).rejects.toBeInstanceOf(Error)
    await f.requested.promise
    await f.links[0].close()
    await rejected
    f.release.resolve()
    await Promise.all(f.links.map(link => link.completion))
    expect(f.messages().filter(message => message.kind === 'recon-end' && message.partition === 'public')).toEqual([])
  })

  it.each([false, true])('waits for a sole-surplus fact read and its CAS reply (private=%s)', async privateLog => {
    const f = await fixture(privateLog, 'available', { surplus: 1, holdFactRead: true })
    let completed = false
    const syncing = f.links[0].synchronize().then(() => { completed = true })
    void syncing.catch(() => undefined)
    const scope = privateLog ? 'private' : 'public'
    await f.factRead.promise
    // Let the in-memory transport drain everything except the deliberately held local read.
    await new Promise(resolve => setImmediate(resolve))
    expect(completed).toBe(false)
    expect(f.messages().filter(message => message.kind === 'recon-end' && message.partition === scope)).toEqual([])
    expect(f.receiver.topic('value')).toBeNull()
    f.releaseFacts.resolve()
    await f.requested.promise
    expect(completed).toBe(false)
    expect(f.messages().filter(message => message.kind === 'recon-end' && message.partition === scope)).toEqual([])
    f.release.resolve()
    await vi.waitFor(() => expect(completed).toBe(true), { timeout: 3000 })
    await syncing
    expect(f.receiver.topic('value')).toBe(bytesToHex(f.payload))
    expect(await f.receiver.opOutcome(f.operation.id)).toBe('accepted')
    expect(f.receiver.revision().stateRoot).toBe(f.source.revision().stateRoot)
  })

  it.each([false, true])('the responder acknowledges only after its CAS merge finishes (private=%s)', async privateLog => {
    const f = await fixture(privateLog, 'available', { surplus: 1, owner: 'source', holdCasMerge: true })
    let completed = false
    const syncing = f.links[1].synchronize().then(() => { completed = true })
    void syncing.catch(() => undefined)
    await f.requested.promise
    f.release.resolve()
    await f.casMerge.promise
    const scope = privateLog ? 'private' : 'public'
    const end = f.messages().find(message => message.kind === 'recon-end' && message.partition === scope)
    expect(end).toBeDefined()
    expect(f.messages().filter(message => message.kind === 'ack' && message.requestId === end?.round)).toEqual([])
    expect(completed).toBe(false)
    f.releaseMerge.resolve()
    await vi.waitFor(() => expect(completed).toBe(true), { timeout: 3000 })
    await syncing
    expect(f.receiver.topic('value')).toBe(bytesToHex(f.payload))
    expect(f.receiver.missingCasDependencies()).toEqual([])
    expect(f.receiver.revision().stateRoot).toBe(f.source.revision().stateRoot)
  })
})
