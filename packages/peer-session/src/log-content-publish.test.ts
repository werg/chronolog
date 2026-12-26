import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { putWasiImage, putWasiProcV3Descriptor, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT } from '@chronolog/materializer/named-content'
import { casRef, ContentAddressedStore, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import { LogApplicationSession, type LogOperationInspection } from './log-application.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, type LogServiceApi, type RelayedSignal } from './log-session.js'
import { signHostRequest } from './datalog-authority.js'

describe('content that waited for the service', () => {
  it('goes in one request on the next sync, not one per root', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    let offline = false
    let puts = 0
    let rootsSent = 0
    const host = new Proxy(service, {
      get(target, key) {
        if (key === 'putContent') {
          return async (request: Parameters<LogService['putContent']>[0]) => {
            if (offline) throw new Error('LOG_SERVICE_UNREACHABLE: offline')
            puts += 1
            rootsSent += (request.body as { roots: readonly string[] }).roots.length
            return service.putContent(request)
          }
        }
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity()
    const genesis = await createLog(service, { finality: 'none', creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await app.sync()
      offline = true
      for (let i = 0; i < 5; i++) await app.content.put(new TextEncoder().encode(`note ${i} written offline`), { visibility: 'public' })
      expect(app.content.unpublished).toBe(5)
      expect(app.status.contentPublishError).toBe('LOG_SERVICE_UNREACHABLE: offline')
      offline = false
      const before = puts
      await app.sync()
      expect(app.content.unpublished).toBe(0)
      expect(app.status.contentPublishError).toBeUndefined()
      expect(puts - before).toBe(1)
      expect(rootsSent).toBe(5)
    } finally { await app.close() }
  })

  it('publish: background returns immediately, deduplicates concurrent publishContent, and finishes upload', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    let puts = 0
    let releasePut!: () => void
    const putGate = new Promise<void>(resolve => { releasePut = resolve })
    const host = new Proxy(service, {
      get(target, key) {
        if (key === 'putContent') {
          return async (request: Parameters<LogService['putContent']>[0]) => {
            puts += 1
            await putGate
            return service.putContent(request)
          }
        }
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity()
    const genesis = await createLog(service, { finality: 'none', creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await app.sync()
      const ref = await app.content.put(new TextEncoder().encode('fast-local-blob'), { visibility: 'public', publish: 'background' })
      expect(ref.profile).toBe('chronolog-blob-v2')
      if (ref.profile !== 'chronolog-blob-v2') throw new Error('expected public blob')
      // Local CAS already holds the bytes even while putContent is blocked on the network.
      expect(await app.content.get(ref, { localOnly: true })).toEqual(new TextEncoder().encode('fast-local-blob'))
      // A concurrent publishContent for the same root coalesces onto the already-in-flight upload.
      const concurrent = app.session.publishContent([ref.hash])
      releasePut()
      await concurrent
      await app.sync()
      expect(app.content.unpublished).toBe(0)
      expect(puts).toBe(1)
    } finally {
      releasePut()
      await app.close()
    }
  })
})

it('publishes the roots a write declares in one request and still sends available siblings of an incomplete tree', async () => {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(service, { finality: 'none', creator: identity,
    domains: [{ domain: 'notes', privacy: { content: 'public' }, isDefaultDomain: true, topics: ['notes'] }] })
  const app = await LogApplicationSession.open({ genesis, identity, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.sync()
    const put = (text: string, links: string[] = []) => app.cas.put(new TextEncoder().encode(text), links, 'public')
    const module = 'cas:sha256-' + await put('export default { reduce(state, tx) { return { ok: true, state: tx.payload } }, query(state) { return state } }')
    expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module })).ok).toBe(true)
    const batches: string[][] = []
    const inlineBatches: string[][] = []
    const send = service.putContent.bind(service)
    service.putContent = async request => {
      const result = await send(request)
      batches.push([...request.body.roots])
      return result
    }
    const submit = service.submitEntries.bind(service)
    service.submitEntries = async (logId, params) => {
      if (params.content !== undefined) inlineBatches.push([...params.content.body.roots])
      return submit(logId, params)
    }
    const roots = await Promise.all(Array.from({ length: 9 }, (_, i) => put('package ' + i)))
    const write = await app.submit({ operationId: 'install.all', updates: [{ topic: 'notes', input: 'all' }], content: roots })
    await app.sync()
    expect(await write.materialized()).toMatchObject({ outcome: 'accepted' })
    // Small fresh content diffs piggyback inline on submitEntries (1 RTT, 0 separate putContent calls).
    expect(batches).toEqual([])
    expect(inlineBatches).toEqual([[...roots].sort()])
    const good = await put('available'), bad = await put('incomplete', ['e'.repeat(64)])
    const refused = await app.submit({ operationId: 'install.partial', updates: [{ topic: 'notes', input: 'partial' }], content: [good, bad] })
    await app.sync()
    const reason = expect.stringContaining('e'.repeat(64)) as string
    expect(await refused.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'CONTENT_UNAVAILABLE', rejectionReason: reason })
    // Both went along with the entry, whose refusal names the node that is nowhere. Nothing is sent twice
    expect(batches).toEqual([])
    expect(await app.query('notes', null)).toBe('all')
  } finally { await app.close() }
}, 60_000)

it('the service refuses a root missing a node, and after a wrong hint gets only what it lacks', async () => {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(service, { finality: 'none', creator: identity,
    domains: [{ domain: 'notes', privacy: { content: 'public' }, isDefaultDomain: true, topics: ['notes'] }] })
  const app = await LogApplicationSession.open({ genesis, identity, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.sync()
    const put = (text: string, links: string[] = []) => app.cas.put(new TextEncoder().encode(text), links, 'public')
    const under = await put('under mid')
    const mid = await put('mid', [under])
    const root = await put('root', [mid])
    // Named as a root without `mid`, which the service never got: refused, and not held as a whole
    const body = (await app.cas.getTransferBody(root))!.body
    await expect(service.putContent(signHostRequest({ to: service.address, action: 'put_content', logId: genesis.logId, signer: identity, issuedAtMs: Date.now(),
      body: { nodes: [{ hash: root, encoded: body, partition: 'public' }], roots: [root] } }))).rejects.toThrow(`CONTENT_UNAVAILABLE:${mid}`)
    expect((await service.holdsContent(genesis.logId, [root])).held).toEqual([])
    // A hint the service does not bear out skips `mid`: refused, the hints go, and what lies there follows
    let puts = 0
    const send = service.putContent.bind(service)
    service.putContent = async request => { puts++; return send(request) }
    app.session.noteHostHolds([mid])
    await expect(app.session.publishContent([root])).resolves.toBe(3)
    expect(puts).toBe(2)
    expect((await service.holdsContent(genesis.logId, [root, mid, under])).held).toEqual([root, mid, under])
  } finally { await app.close() }
}, 60_000)

it('piggybacks deep CoW Merkle diffs inline on submitEntries and delivers them in $log publicBatch.results with 0 getContent calls', async () => {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const aliceId = createLogIdentity()
  const bobId = createLogIdentity()
  const genesis = await createLog(service, {
    finality: 'none',
    creator: aliceId,
    domains: [{ domain: 'notes', privacy: { content: 'public' }, isDefaultDomain: true, topics: ['notes'] }],
  })
  await admitPrincipal(service, genesis.logId, { admitter: aliceId, principalHex: bobId.id, role: 'writer' })
  let bobGetContentCalls = 0
  const bobHost = new Proxy(service, {
    get(target, key) {
      if (key === 'getContent') {
        return (...args: Parameters<LogService['getContent']>) => {
          bobGetContentCalls += 1
          return target.getContent(...args)
        }
      }
      const value = Reflect.get(target, key, target) as unknown
      return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
    },
  }) as unknown as LogServiceApi
  const alice = await LogApplicationSession.open({ genesis, identity: aliceId, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const bob = await LogApplicationSession.open({ genesis, identity: bobId, host: bobHost, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await alice.sync()
    const put = (text: string, links: string[] = []) => alice.cas.put(new TextEncoder().encode(text), links, 'public')
    const module = 'cas:sha256-' + await put('export default { reduce(state, tx) { return { ok: true, state: tx.payload } }, query(state) { return state } }')
    expect((await alice.session.bindTopic({ domain: 'notes', topic: 'notes', module })).ok).toBe(true)
    await alice.sync()
    await bob.sync()
    bob.presence.start()
    // Ensure Bob's live signal watch is active before Alice submits a depth-3 CAS tree.
    await new Promise(resolve => setTimeout(resolve, 50))
    bobGetContentCalls = 0
    const deepLeaf = await put('deep-cow-leaf-payload')
    const midNode = await put('mid-tree-node', [deepLeaf])
    const rootNode = await put('root-tree-node', [midNode])
    const seenSignals: RelayedSignal[] = []
    service.signalListener = (_id, s) => { seenSignals.push(s) }
    const write = await alice.submit({ operationId: 'deep.cow.1', updates: [{ topic: 'notes', input: rootNode }], content: [rootNode] })
    await alice.sync()
    expect(await write.materialized()).toMatchObject({ outcome: 'accepted' })
    // Bob receives the fact AND all 3 depth levels of the CoW tree directly in $log publicBatch.results!
    await expect.poll(async () => await bob.query('notes', null), { timeout: 5_000 }).toBe(rootNode)
    expect(seenSignals.map(s => ({ topic: s.topic, facts: s.publicBatch?.entries.length, results: s.publicBatch?.results?.length }))).toEqual([{ topic: '$log', facts: 1, results: 3 }])
    expect(bob.cas.getSyncView(rootNode, 'public')).not.toBeNull()
    expect(bob.cas.getSyncView(midNode, 'public')).not.toBeNull()
    expect(new TextDecoder().decode(bob.cas.getSyncView(deepLeaf, 'public')!.bytes)).toBe('deep-cow-leaf-payload')
    expect(bobGetContentCalls).toBe(0)
  } finally {
    await alice.close()
    await bob.close()
  }
}, 60_000)

it('a write that was accepted here and that the service refuses after the sync says so, with the reason, to whoever asks or listens', async () => {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), identity = createLogIdentity(), store = new MemoryBytesStore()
  const genesis = await createLog(service, { finality: 'none', creator: identity, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis, identity, host: service, store, syncIntervalMs: 0 })
    onTestFinished(() => app.close())
    return app
  }
  const app = await open()
  await app.sync()
  const put = (text: string, links: string[] = []) => app.cas.put(new TextEncoder().encode(text), links, 'public')
  const module = 'cas:sha256-' + await put('export default { reduce(state, tx) { return { ok: true, state: tx.payload } }, query(state) { return state } }')
  expect((await app.session.bindTopic({ domain: 'notes', topic: 'notes', module })).ok).toBe(true)
  app.setOnline(false)
  const missing = 'e'.repeat(64), root = await put('incomplete', [missing])
  const op = await app.submit({ operationId: 'save', updates: [{ topic: 'notes', input: 'saved' }], content: [root] })
  expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  const heard: LogOperationInspection[] = [], listening = (async () => { for await (const value of app.operations.subscribe({ operationId: 'save' })) heard.push(value) })()
  await vi.waitFor(() => { expect(heard.map(v => [v.status, v.materialized?.outcome])).toEqual([['provisional', 'accepted']]) })
  app.setOnline(true)
  await app.sync()
  const refusal = { outcome: 'rejected', rejectionCode: 'CONTENT_UNAVAILABLE', rejectionReason: expect.stringMatching(new RegExp(`${op.id}.*${root}.*${missing}`, 'u')) as string }
  // The stream ends with it
  await listening
  expect(heard.at(-1)).toMatchObject({ status: 'refused', finalized: true, pending: null, materialized: refusal })
  expect(await op.materialized()).toMatchObject(refusal)
  expect(await op.finalized()).toMatchObject(refusal)
  expect(await app.query('notes', null)).not.toBe('saved')
  // Whoever comes later is told the same, also once the device was started anew
  await app.close()
  const again = await open(), later: LogOperationInspection[] = []
  for await (const value of again.operations.subscribe({ operationId: 'save' })) later.push(value)
  expect(later).toHaveLength(1)
  expect(later[0]).toMatchObject({ status: 'refused', materialized: refusal })
  await again.sync()
  expect((await (await again.operations.get('save'))!.inspect()).materialized).toMatchObject(refusal)
}, 60_000)

describe('the content store, which loads with its first use', () => {
  const bytesOf = (text: string): Uint8Array => new TextEncoder().encode(text)
  const page = async (visibility: 'public' | 'private') => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), group = 'a1'.repeat(32), key = generateEpochKey()
    const genesis = await createLog(service, {
      finality: 'none', creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'], ...(visibility === 'private' ? { privacy: { content: { group } } } : {}) }],
      ...(visibility === 'private' ? { initialGroups: [groupEpoch(group, key)] } : {}),
    })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    if (visibility === 'private') app.session.setGroupKey(group, key)
    await app.sync()
    return app
  }

  it('stores the bytes as they were when `put` was called, at the first call and at a later one', async () => {
    const app = await page('private')
    try {
      for (const text of ['the first bytes', 'the later bytes']) {
        const buffer = bytesOf(text)
        const put = app.content.put(buffer, { visibility: 'private', deduplicate: true })
        buffer.fill(0)
        expect(new TextDecoder().decode((await app.content.get(await put))!)).toBe(text)
      }
    } finally { await app.close() }
  })

  it('is one store for calls made side by side, and refuses content once the session is closed', async () => {
    const app = await page('public')
    const [ref, store, same] = await Promise.all([app.content.put(bytesOf('kept'), { visibility: 'public' }), app.content.store(), app.content.store()])
    expect(same).toBe(store)
    expect(await store.has(ref)).toBe(true)
    await app.close()
    await expect(app.content.put(bytesOf('too late'), { visibility: 'public' })).rejects.toThrow('CONTENT_CLOSED')

    const unused = await page('public')
    await unused.close()
    await expect(unused.content.put(bytesOf('too late'), { visibility: 'public' })).rejects.toThrow('CONTENT_CLOSED')
  })
})

describe('a program whose image the service lacks', () => {
  const setUp = async () => {
    let asked = 0, now = Date.now(), reachable = true
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const host = new Proxy(service, {
      get(target, key) {
        if (key === 'holdsContent') {
          return async (...args: Parameters<LogService['holdsContent']>) => {
            asked++
            if (!reachable) throw new Error('LOG_SERVICE_UNREACHABLE: offline')
            return service.holdsContent(...args)
          }
        }
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity(), store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    const genesis = await createLog(service, { finality: 'none', creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, now: () => now })
    onTestFinished(() => app.close())
    await app.sync()
    const image = await putWasiImage(cas, { data: (await putTreeDag(cas, { 'info.txt': utf8('from the image') }, 'public')).ref })
    const program = (name: string) => cas.put(utf8(name), [], 'public').then(hash => putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(hash), image, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000 }))
    return { app, image: image.slice('cas:sha256-'.length), program: async (name: string) => (await program(name)).slice('cas:sha256-'.length), asked: () => asked, later: (ms: number) => { now += ms }, reach: (yes: boolean) => { reachable = yes } }
  }

  it('is taken, and the device that put it there is told, until the image comes', async () => {
    const t = await setUp()
    await t.app.session.publishContent([await t.program('one')])
    await expect.poll(() => t.app.status.hostLacks).toEqual([t.image])
    // Known: another program with the same image isn't worth a question, and a sync asks once a minute
    const before = t.asked()
    await t.app.session.publishContent([await t.program('two')])
    await t.app.sync()
    expect(t.asked()).toBe(before)
    await t.app.session.publishContent([t.image])
    t.later(60_000)
    await t.app.sync()
    expect(t.app.status.hostLacks).toEqual([])
    const after = t.asked()
    t.later(60_000)
    await t.app.sync()
    expect(t.asked()).toBe(after)
  })

  it('nothing is said where the service has the image, nor while it cannot be asked', async () => {
    const t = await setUp()
    t.reach(false)
    await t.app.session.publishContent([await t.program('one')])
    await expect.poll(t.asked).toBe(1)
    expect(t.app.status.hostLacks).toEqual([])
    await t.app.session.publishContent([t.image])
    t.reach(true)
    await t.app.sync()
    expect(t.asked()).toBe(2)
    expect(t.app.status.hostLacks).toEqual([])
  })
})
