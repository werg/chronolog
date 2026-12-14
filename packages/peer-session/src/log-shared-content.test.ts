import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { CONTENT_PROBE_MIN_NODES, contentToPublish } from './log-content-probe.js'
import {
  LogService,
  LogSession,
  createLog,
  createLogIdentity,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type LogServiceApi,
} from './log-session.js'

const PROGRAM = `export default {
  reduce(state, tx) { return { ok: true, state: (state ?? 0) + 1 }; },
  query(state) { return state ?? 0; },
};`

/** An image: a root linking two packages, each a node over its own chunks (one shared by both). */
async function image(cas: ContentAddressedStore) {
  const common = await cas.put(utf8('libc'), [], 'public')
  const chunks = (name: string) => Promise.all(Array.from({ length: CONTENT_PROBE_MIN_NODES }, (_, i) => cas.put(utf8(`${name}:${i}`), [], 'public')))
  const nanoChunks = await chunks('nano'), bcChunks = await chunks('bc')
  const nano = await cas.put(utf8('pkg nano'), [...nanoChunks, common], 'public')
  const bc = await cas.put(utf8('pkg bc'), [...bcChunks, common], 'public')
  const root = await cas.put(utf8('image v1'), [nano, bc], 'public')
  const nodes = new Set([root, nano, bc, common, ...nanoChunks, ...bcChunks])
  return { root, nano, bc, nanoNodes: new Set([nano, common, ...nanoChunks]), nodes }
}

/** One host's store of admitted images, shared by every page it hosts. */
async function sharedImage() {
  const store = new MemoryBytesStore()
  const img = await image(new ContentAddressedStore({ store }))
  const asked: string[] = []
  return {
    img,
    store,
    asked,
    source: { store, holdsWhole: async (hash: string) => { asked.push(hash); return img.nodes.has(hash) } },
  }
}

interface Traffic { putNodes: string[]; probes: string[][]; gets: string[] }

/** The host as one device sees it, recording what it puts, probes and gets. */
function watched(host: LogServiceApi, traffic: Traffic, options: { readonly noProbe?: boolean } = {}): LogServiceApi {
  return new Proxy(host, {
    get(target, prop) {
      if (prop === 'putContent') return async (request: Parameters<LogServiceApi['putContent']>[0]) => {
        for (const node of request.body.nodes) traffic.putNodes.push(node.hash)
        return target.putContent(request)
      }
      if (prop === 'holdsContent') return async (logId: string, hashes: readonly string[]) => {
        if (options.noProbe === true) throw new Error('LOG_METHOD_UNKNOWN: holdsContent')
        traffic.probes.push([...hashes])
        return target.holdsContent(logId, hashes)
      }
      if (prop === 'getContent') return async (...args: Parameters<LogServiceApi['getContent']>) => {
        const got = await target.getContent(...args)
        for (const node of got.nodes) traffic.gets.push(node.hash)
        return got
      }
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

const traffic = (): Traffic => ({ putNodes: [], probes: [], gets: [] })

async function page(host: LogService, creator: LogPrincipalIdentity) {
  return createLog(host, { creator, domains: [{ domain: 'os', isDefaultDomain: true, topics: ['os'] }] })
}

async function device(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, seen: Traffic, cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), options: { readonly noProbe?: boolean } = {}) {
  const session = await LogSession.open({ logId: genesis.logId, identity: who, host: watched(host, seen, options), domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await session.bootFromHost()
  await session.syncWithHost()
  return { session, cas }
}

/** Bind the page's OS: its descriptor is one node pinning the image root, named in the binding's config. */
async function bindOs(session: LogSession, cas: ContentAddressedStore, imageRoot: string) {
  const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
  const descriptor = await cas.put(utf8(JSON.stringify({ os: 'chronolog-os', image: imageRoot })), [imageRoot], 'public')
  const bound = await session.bindTopic({ domain: 'os', topic: 'os', module, config: { descriptor: `cas:sha256-${descriptor}` }, initialState: 0 })
  await session.syncWithHost()
  return { bound, descriptor, module: module.slice('cas:sha256-'.length) }
}

describe('an image every page of a host shares', () => {
  it('a page binding a shared image stores only its own nodes, a second page uploads none of the image, and a reader fetches one package', async () => {
    const shared = await sharedImage()
    const { img } = shared
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: shared.source })
    const owner = createLogIdentity()

    // The first page: its creator holds the whole image (a checkout), and uploads none of it
    const first = await page(host, owner)
    const checkout = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect((await image(checkout)).root).toBe(img.root)
    const seenA = traffic()
    const a = await device(host, first, owner, seenA, checkout)
    const boundA = await bindOs(a.session, a.cas, img.root)
    expect(boundA.bound.ok).toBe(true)
    expect(seenA.putNodes.filter(hash => img.nodes.has(hash))).toEqual([])
    expect(new Set(seenA.putNodes)).toEqual(new Set([boundA.descriptor, boundA.module]))
    // One probe, about the top of the new graph only
    expect(seenA.probes.length).toBe(1)
    expect(seenA.probes[0]).toContain(img.root)
    // Settled: the service took the image the bind declares as held (shared), and refused nothing
    expect('factId' in boundA.bound ? a.session.refusalOf(boundA.bound.factId) : 'no fact').toBeUndefined()

    // The second page: an installed kit, which holds no image node at all
    const second = await page(host, owner)
    const seenB = traffic()
    const b = await device(host, second, owner, seenB)
    const boundB = await bindOs(b.session, b.cas, img.root)
    expect(boundB.bound.ok).toBe(true)
    expect(seenB.putNodes.filter(hash => img.nodes.has(hash))).toEqual([])
    expect(seenB.probes.length).toBe(1)
    expect(seenB.probes[0]).toContain(img.root)

    // The host stored no image node for either page: they stay in the shared store alone
    for (const hash of img.nodes) expect(await host.hasCasNode(hash)).toBe(false)

    // A reader of the second page runs nano: it fetches nano's nodes, never bc's
    const seenR = traffic()
    const reader = await device(host, second, owner, seenR)
    await reader.session.fetchContent([img.nano])
    expect(new Set(seenR.gets.filter(hash => img.nodes.has(hash)))).toEqual(img.nanoNodes)
    const sharedCas = new ContentAddressedStore({ store: shared.store })
    for (const hash of img.nanoNodes) expect(await reader.cas.getRaw(hash, 'public')).toEqual(await sharedCas.getRaw(hash, 'public'))
    expect(await reader.cas.getRaw(img.bc, 'public')).toBeNull()
  }, 120_000)

  it('sends everything new when the image is not shared, the host cannot answer, or a publication is small', async () => {
    const owner = createLogIdentity()
    // No shared store: the creator's image goes on the page as before
    const plain = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const checkout = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const img = await image(checkout)
    const seen = traffic()
    const a = await device(plain, await page(plain, owner), owner, seen, checkout)
    expect((await bindOs(a.session, a.cas, img.root)).bound.ok).toBe(true)
    expect(new Set(seen.putNodes.filter(hash => img.nodes.has(hash)))).toEqual(img.nodes)

    // Without the image anywhere, a device that lacks it cannot publish a page pinning it
    const seenK = traffic()
    const kit = await device(plain, await page(plain, owner), owner, seenK)
    await expect(bindOs(kit.session, kit.cas, img.root)).rejects.toThrow(`CONTENT_NOT_PUBLIC:${img.root}`)

    // A host that has no probe: the walk is not shortened, and the image is sent
    const shared = await sharedImage()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: shared.source })
    const seenN = traffic()
    const checkout2 = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await image(checkout2)
    const n = await device(host, await page(host, owner), owner, seenN, checkout2, { noProbe: true })
    expect((await bindOs(n.session, n.cas, shared.img.root)).bound.ok).toBe(true)
    expect(new Set(seenN.putNodes.filter(hash => shared.img.nodes.has(hash)))).toEqual(shared.img.nodes)

    // A small publication adds no round trip
    const seenS = traffic()
    const s = await device(host, await page(host, owner), owner, seenS)
    const small = await s.cas.put(utf8('note'), [await s.cas.put(utf8('leaf'), [], 'public')], 'public')
    expect(await s.session.publishContent([small])).toBe(2)
    expect(seenS.probes).toEqual([])
  }, 120_000)

  it('a page that holds a large graph whole is not sent it again from a new session', async () => {
    const owner = createLogIdentity()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const genesis = await page(host, owner)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const img = await image(cas)
    const seen = traffic()
    const a = await device(host, genesis, owner, seen, cas)
    expect((await bindOs(a.session, cas, img.root)).bound.ok).toBe(true)
    expect(new Set(seen.putNodes.filter(hash => img.nodes.has(hash)))).toEqual(img.nodes)
    // The bind's declared content was checked whole: a reopened device sends nothing under it
    const again = traffic()
    const b = await device(host, genesis, owner, again, cas)
    expect((await bindOs(b.session, cas, img.root)).bound.ok).toBe(true)
    expect(again.putNodes.filter(hash => img.nodes.has(hash))).toEqual([])
  }, 120_000)

  it('the service answers only from records: a shared root, a checked root, never a node it was not told is whole', async () => {
    const shared = await sharedImage()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: shared.source })
    const genesis = await page(host, createLogIdentity())
    const other = 'ab'.repeat(32)
    expect(await host.holdsContent(genesis.logId, [shared.img.root, other, shared.img.root])).toEqual({ held: [shared.img.root] })
    await expect(host.holdsContent(genesis.logId, ['not-a-hash'])).rejects.toThrow('CONTENT_INVALID')
    await expect(host.holdsContent(genesis.logId, Array.from({ length: 257 }, () => other))).rejects.toThrow('CONTENT_INVALID')
    // Read through: any page's getContent serves the shared node; a missing one is absent
    expect((await host.getContent(genesis.logId, [shared.img.nano, other])).absent).toEqual([other])
  })

  it('a publication takes only what it asked about, and asks again about nodes it lacks below the top', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const img = await image(cas)
    const page = await cas.put(utf8('page'), [img.root], 'public')
    // A host that claims more than it was asked: only the asked hashes count
    const probes: string[][] = []
    const stranger = 'cd'.repeat(32)
    const held = new Set<string>()
    const sent = await contentToPublish(cas, [page], held, async asked => { probes.push([...asked]); return [img.nano, stranger] })
    // What the host holds is closed under links: the chunk bc shares with nano is not sent either
    expect(held).toEqual(img.nanoNodes)
    expect(new Set(sent)).toEqual(new Set([page, ...[...img.nodes].filter(h => !img.nanoNodes.has(h))]))
    // Asked once, about the nodes read that link others: never the leaves, never past the first read
    expect(probes.map(p => new Set(p))).toEqual([new Set([page, img.root, img.nano, img.bc])])

    // A node this device lacks, found past the top: asked about on its own
    const leaves = await Promise.all(Array.from({ length: CONTENT_PROBE_MIN_NODES + 6 }, (_, i) => cas.put(utf8(`leaf ${i}`), [], 'public')))
    const deep = await cas.put(utf8('deep'), [img.nano], 'public')
    const mid = await cas.put(utf8('mid'), [deep], 'public')
    const wide = await cas.put(utf8('wide'), [...leaves, mid], 'public')
    const partial = new ContentAddressedStore({ store: new MemoryBytesStore() })
    for (const hash of [wide, mid, deep, ...leaves]) await partial.putManyVerified([{ hash, bytes: (await cas.getRaw(hash, 'public'))!, partition: 'public' }])
    const asked: string[][] = []
    const held2 = new Set<string>()
    const sent2 = await contentToPublish(partial, [wide], held2, async hashes => { asked.push([...hashes]); return hashes.filter(h => h === img.nano) })
    expect(asked.length).toBe(2)
    expect(asked[0]).toContain(wide)
    expect(asked[0]).not.toContain(img.nano)
    expect(asked[1]).toEqual([img.nano])
    expect(held2).toEqual(new Set([img.nano]))
    expect(sent2.length).toBe(leaves.length + 3)
    expect(new Set(sent2)).toEqual(new Set([wide, mid, deep, ...leaves]))
  })
})
