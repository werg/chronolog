import { afterEach, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { connectLogApplication, serveLogApplication, type LogOwnerPort } from './log-owner.js'
import type { WireRights } from './log-owner-protocol.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const KV_MODULE = `
export default {
  reduce(state, tx) {
    if (tx.payload === null) return { ok: false, code: 'refused' }
    const cur = state && typeof state === 'object' ? state : {}
    return { ok: true, state: { ...cur, [tx.payload.key]: tx.payload.value } }
  },
  query(state) {
    return state ?? {}
  },
}
`

interface RecordedPost {
  readonly message: unknown
  readonly transfer: readonly Transferable[]
}

function spyPort(port: MessagePort): { readonly port: LogOwnerPort; readonly posts: RecordedPost[] } {
  const posts: RecordedPost[] = []
  const wrapped: LogOwnerPort = {
    postMessage(message, transfer) {
      posts.push({ message, transfer: transfer ? [...transfer] : [] })
      if (transfer !== undefined && transfer.length > 0) port.postMessage(message, transfer)
      else port.postMessage(message)
    },
    addEventListener: (type, listener) => port.addEventListener(type, listener),
    removeEventListener: (type, listener) => port.removeEventListener(type, listener),
    start: () => port.start(),
  }
  return { port: wrapped, posts }
}

const cleanups: Array<() => unknown> = []
afterEach(async () => {
  for (const fn of cleanups.splice(0).reverse()) await fn()
})

async function openMultiTopicSession() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
    creatorAccountId: 'alice',
  })
  const setupStore = new MemoryBytesStore()
  const setupCas = new ContentAddressedStore({ store: setupStore })
  const sandbox = createInProcessSandbox()
  cleanups.push(() => sandbox.dispose())
  const modHash = await setupCas.put(utf8(KV_MODULE), [], 'public')
  const modRef = `cas:sha256-${modHash}`
  const setup = new LogSession({
    logId: genesis.logId,
    identity: owner,
    host,
    genesis,
    modules: { cas: setupCas, sandbox },
  })
  await setup.bootFromHost()
  for (const topic of ['alpha', 'beta', 'gamma']) {
    expect((await setup.bindTopic({ topic, module: modRef, initialState: { seed: topic } })).ok).toBe(true)
  }
  const appStore = new MemoryBytesStore()
  const app = await LogApplicationSession.open({
    genesis,
    identity: owner,
    host,
    store: appStore,
    syncIntervalMs: 0,
  })
  cleanups.push(() => app.close())
  await app.sync()

  const channel = new MessageChannel()
  const serverSpy = spyPort(channel.port1)
  const clientSpy = spyPort(channel.port2)
  const stop = serveLogApplication(app, serverSpy.port)
  const remote = await connectLogApplication(clientSpy.port)
  cleanups.push(() => {
    remote.close()
    stop()
    channel.port1.close()
    channel.port2.close()
  })
  return { host, owner, app, appStore, remote, serverSpy, clientSpy }
}

describe('log-owner MessagePort IPC optimizations', () => {
  it('sends only changedTopics on event:change, leaves out unchanged rights, and sends them when the authority changes', async () => {
    const { app, remote, serverSpy } = await openMultiTopicSession()

    expect(remote.topic('alpha')).toEqual({ seed: 'alpha' })
    expect(remote.topic('beta')).toEqual({ seed: 'beta' })
    expect(remote.topic('gamma')).toEqual({ seed: 'gamma' })

    serverSpy.posts.length = 0
    const alphaChanged = new Promise<readonly string[]>(resolve => {
      const off = remote.onChange(c => {
        if (c.changedTopics.includes('alpha')) { off(); resolve(c.changedTopics) }
      })
    })
    const op = await remote.write('alpha', 'set', { key: 'k1', value: 'v1' })
    expect((await op.materialized()).outcome).toBe('accepted')
    await alphaChanged

    const changeFrames = serverSpy.posts
      .map(p => p.message as { event?: string; topics?: Record<string, unknown>; lastOps?: Record<string, unknown>; rights?: WireRights })
      .filter(m => m.event === 'change')
    expect(changeFrames.length).toBeGreaterThan(0)
    for (const frame of changeFrames) {
      expect(Object.keys(frame.topics ?? {})).not.toContain('beta')
      expect(Object.keys(frame.topics ?? {})).not.toContain('gamma')
      expect(Object.keys(frame.lastOps ?? {})).not.toContain('beta')
      expect(Object.keys(frame.lastOps ?? {})).not.toContain('gamma')
      // A write to a topic changes nobody's rights, so they are left out
      expect(frame.rights).toBeUndefined()
    }
    // Client merged only the changed topic while keeping untouched topics intact
    expect(remote.topic('alpha')).toEqual({ seed: 'alpha', k1: 'v1' })
    expect(remote.topic('beta')).toEqual({ seed: 'beta' })
    expect(remote.topic('gamma')).toEqual({ seed: 'gamma' })

    // When the authority changes the rights come, and the client answers by them
    const bob = createLogIdentity()
    expect(remote.can('read', { who: bob.id })).toBe(false)
    serverSpy.posts.length = 0
    await app.admit({ key: bob.id, gives: [{ may: ['role:reader'] }] })
    await app.sync()
    await new Promise(resolve => setTimeout(resolve, 20))
    const framesWithRights = serverSpy.posts
      .map(p => p.message as { event?: string; rights?: WireRights })
      .filter(m => (m.event === 'change' || m.event === 'status') && m.rights !== undefined)
    expect(framesWithRights.length).toBeGreaterThan(0)
    expect(remote.can('read', { who: bob.id })).toBe(true)
  })

  it('a client that closes leaves nothing held at the owner, which goes on', async () => {
    const { app, remote } = await openMultiTopicSession()
    await remote.signals.join('alpha')
    expect(app.signals.joined()).toContain('alpha')
    remote.close()
    await expect.poll(() => app.signals.joined()).not.toContain('alpha')
    expect(await app.query('beta', null)).toEqual({ seed: 'beta' })
  })

  it('a client hears of each refused write, and when somebody has seen it', async () => {
    const { app, remote } = await openMultiTopicSession(), told: unknown[] = []
    const off = remote.onRefusal(({ operationId, code, withdrawn }) => told.push([operationId, code, withdrawn ?? false]))
    const refused = await remote.submit({ operationId: 'no.such', updates: [{ topic: 'alpha', command: 'none', input: null }] })
    expect(await refused.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'refused' })
    await app.recheckOwnWrites()
    await expect.poll(() => told).toEqual([['no.such', 'refused', false]])
    await remote.acknowledgeRefusal('no.such')
    await expect.poll(() => told.at(-1)).toEqual(['no.such', 'refused', true])
    off()
    await (await remote.submit({ updates: [{ topic: 'alpha', command: 'none', input: null }] })).materialized()
    await app.recheckOwnWrites()
    expect(told).toHaveLength(2)
  })

  it('a client that may only read asks what is final and what was left out, and changes nothing', async () => {
    const { app } = await openMultiTopicSession(), channel = new MessageChannel()
    const stop = serveLogApplication(app, channel.port1, { access: 'read' }), reader = await connectLogApplication(channel.port2)
    cleanups.push(() => { reader.close(); stop(); channel.port1.close(); channel.port2.close() })
    const { id } = await app.write('alpha', 'set', { key: 'k', value: 1 })
    expect(await reader.queryFinal('alpha')).toEqual(await app.queryFinal('alpha'))
    expect(await reader.leftOut(id, 'alpha')).toEqual(app.leftOut(id, 'alpha'))
    for (const change of [reader.setDisplayName('x'), reader.createInvite({ gives: [{ may: ['role:writer'], at: '/' }] })]) await expect(change).rejects.toMatchObject({ code: 'LOG_OWNER_METHOD_REFUSED' })
    expect(app.invites()).toEqual([])
  })

  it('transfers standalone ArrayBuffers across MessagePort without detaching cached CAS/store/caller buffers', async () => {
    const { app, remote, serverSpy, clientSpy } = await openMultiTopicSession()

    // 1. content.put: caller passes a subarray view into a larger backing buffer.
    //    Client transfers a compact standalone copy; caller's buffer stays non-detached!
    const backing = new Uint8Array(64 * 1024)
    for (let i = 0; i < backing.length; i++) backing[i] = (i * 31) & 0xff
    const slicePayload = backing.subarray(1024, 1024 + 4096)
    const expectedCopy = slicePayload.slice()

    clientSpy.posts.length = 0
    const blobRef = await remote.content.put(slicePayload, { visibility: 'public', mediaType: 'application/octet-stream' })
    // Caller's backing buffer and subarray MUST remain non-detached and intact
    expect(backing.byteLength).toBe(64 * 1024)
    expect(slicePayload.byteLength).toBe(4096)
    expect(slicePayload).toEqual(expectedCopy)
    const putPost = clientSpy.posts.find(p => (p.message as { method?: string }).method === 'content.put')
    expect(putPost).toBeDefined()
    expect(putPost!.transfer).toHaveLength(1)
    expect(putPost!.transfer[0]).toBeInstanceOf(ArrayBuffer)
    // After real MessagePort transfer, the transferred temporary copy is detached (not caller's buffer)
    // and its original bytes matched the 4 KiB slice, not the 64 KiB backing buffer.
    expect(await app.content.get(blobRef)).toEqual(expectedCopy)

    // 2. content.get: server transfers standalone reply ArrayBuffer while CAS RAM cache stays non-detached!
    const blobHash = blobRef.profile === 'chronolog-blob-v2' ? blobRef.hash : blobRef.id
    // Warm CAS RAM cache by reading once
    expect(await app.cas.get(blobHash, 'public')).not.toBeNull()
    const cachedViewBefore = app.cas.getSyncView(blobHash, 'public')
    expect(cachedViewBefore).not.toBeNull()
    expect(cachedViewBefore!.bytes.byteLength).toBeGreaterThan(0)

    serverSpy.posts.length = 0
    const got1 = await remote.content.get(blobRef)
    expect(got1).toEqual(expectedCopy)
    const getReply = serverSpy.posts.find(p => (p.message as { ok?: boolean; value?: unknown }).ok === true && (p.message as { value?: unknown }).value instanceof Uint8Array)
    expect(getReply).toBeDefined()
    expect(getReply!.transfer).toHaveLength(1)
    expect(getReply!.transfer[0]).toBeInstanceOf(ArrayBuffer)
    // Cached CAS buffer in the sender MUST remain non-detached (byteLength > 0)!
    expect(cachedViewBefore!.bytes.byteLength).toBeGreaterThan(0)
    expect(app.cas.getSyncView(blobHash, 'public')!.bytes.byteLength).toBeGreaterThan(0)
    // Repeated reads on both remote and local owner still return exact bytes
    expect(await remote.content.get(blobRef)).toEqual(expectedCopy)
    expect(await app.content.get(blobRef)).toEqual(expectedCopy)

    // 3. content.get with byte range (offset/length) transfers exact slice cleanly
    const rangeGot = await remote.content.get(blobRef, { offset: 100, length: 256 })
    expect(rangeGot).toEqual(expectedCopy.subarray(100, 356))

    // 4. previews.read: transfers reply buffer without detaching cached CAS leaf
    const previewBytes = new Uint8Array(2048).fill(0xab)
    const writeWithPreview = await app.submit({
      updates: [{ topic: 'alpha', command: 'set', input: { key: 'img', value: 'yes' } }],
      preview: { topic: 'alpha', bytes: previewBytes, mediaType: 'image/webp' },
    })
    expect((await writeWithPreview.materialized()).outcome).toBe('accepted')
    const latestPreview = await remote.previews.latest('alpha')
    expect(latestPreview).not.toBeNull()
    const previewHash = latestPreview!.ref.slice('cas:sha256-'.length)
    expect(await app.cas.get(previewHash, 'public')).not.toBeNull()
    const previewCachedView = app.cas.getSyncView(previewHash, 'public')!
    expect(previewCachedView.bytes.byteLength).toBe(2048)

    serverSpy.posts.length = 0
    const previewRead = await remote.previews.read(latestPreview!)
    expect(previewRead).toEqual(previewBytes)
    const previewReply = serverSpy.posts.find(p => (p.message as { ok?: boolean; value?: unknown }).ok === true && (p.message as { value?: unknown }).value instanceof Uint8Array)
    expect(previewReply?.transfer).toHaveLength(1)
    // Cached CAS preview buffer in sender MUST stay non-detached!
    expect(previewCachedView.bytes.byteLength).toBe(2048)
    expect(await remote.previews.read(latestPreview!)).toEqual(previewBytes)

    // 5. branch.exportCas: transfers exported CAS node buffers without detaching sender's CAS cache
    const branch = await remote.branch({ scratchpad: true, follow: false })
    cleanups.push(() => branch.close())
    serverSpy.posts.length = 0
    const exportedNodes = await branch.exportCas([`cas:sha256-${previewHash}`])
    expect(exportedNodes.length).toBeGreaterThan(0)
    const exportCasReply = serverSpy.posts.find(p => (p.message as { ok?: boolean; value?: unknown }).ok === true && Array.isArray((p.message as { value?: unknown }).value))
    expect(exportCasReply).toBeDefined()
    expect(exportCasReply!.transfer.length).toBeGreaterThan(0)
    // Sender CAS cache MUST still be non-detached!
    expect(previewCachedView.bytes.byteLength).toBe(2048)
    expect(await branch.exportCas([`cas:sha256-${previewHash}`])).toEqual(exportedNodes)

    // 6. exportHistory: transfers fresh run/vote buffers while keeping session.entries in-memory buffers non-detached!
    serverSpy.posts.length = 0
    const history1 = await remote.exportHistory({ factIds: [writeWithPreview.id] })
    expect(history1.facts).toHaveLength(1)
    expect(history1.facts[0]!.entry.byteLength).toBeGreaterThan(0)
    expect(history1.runs.length).toBeGreaterThan(0)
    const historyReply = serverSpy.posts.find(p => (p.message as { ok?: boolean; value?: { format?: string } }).ok === true && typeof (p.message as { value?: { format?: string } }).value?.format === 'string')
    expect(historyReply).toBeDefined()
    expect(historyReply!.transfer.length).toBeGreaterThan(0)
    // Calling exportHistory a second time proves sender's session.entries buffers were NOT detached!
    const history2 = await remote.exportHistory({ factIds: [writeWithPreview.id] })
    expect(history2.facts[0]!.entry).toEqual(history1.facts[0]!.entry)
    expect(history2.runs).toEqual(history1.runs)
  })
})
