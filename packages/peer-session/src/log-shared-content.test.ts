import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { clearPureWasiProcV3Memo, putWasiImage, putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { CONTENT_PROBE_MIN_NODES, contentToPublish } from './log-content-probe.js'
import { LOG_SERVICE_HOLDS_CONTENT_HASHES } from './log-session-wire-limits.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { admitAs } from './datalog-authority.js'
import { encodeLogValue } from './log-wire.js'
import {
  LogService,
  LogSession,
  createLog,
  createLogIdentity,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type ContentFallback,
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
  return {
    img,
    store,
    source: { store, holdsWhole: async (hash: string) => img.nodes.has(hash) },
  }
}

interface Traffic { putNodes: string[]; probes: string[][]; gets: string[] }

/** The host as one device sees it, recording what it puts, probes and gets. */
function watched(host: LogServiceApi, traffic: Traffic): LogServiceApi {
  return new Proxy(host, {
    get(target, prop) {
      if (prop === 'putContent') return async (request: Parameters<LogServiceApi['putContent']>[0]) => {
        for (const node of request.body.nodes) traffic.putNodes.push(node.hash)
        return target.putContent(request)
      }
      if (prop === 'holdsContent') return async (logId: string, hashes: readonly string[]) => {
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

async function device(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, seen: Traffic, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) {
  const session = await LogSession.open({ logId: genesis.logId, identity: who, host: watched(host, seen), domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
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

  it('a publication takes only what it asked about, whatever more the host claims', async () => {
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

  })

  it('asks about everything it lacks, however much that is, in requests the host takes', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    // A state that was opened: this device holds the top and one part it changed, and none of the others
    const elsewhere = Array.from({ length: 2 * LOG_SERVICE_HOLDS_CONTENT_HASHES + 10 }, (_, i) => i.toString(16).padStart(64, '0'))
    const changed = await cas.put(utf8('changed'), [], 'public'), top = await cas.put(utf8('top'), [...elsewhere, changed], 'public')
    const asked: string[][] = []
    const sent = await contentToPublish(cas, [top], new Set(), async hashes => { asked.push([...hashes]); return hashes.filter(hash => elsewhere.includes(hash)) })
    expect(new Set(sent)).toEqual(new Set([top, changed]))
    expect(Math.max(...asked.map(hashes => hashes.length))).toBeLessThanOrEqual(LOG_SERVICE_HOLDS_CONTENT_HASHES)
    expect(new Set(asked.flat()).size).toBe(asked.flat().length)
  })
})

// --- A WASI program that prints one file: `cat <path>` with the path built in ---

const uleb = (n: number): number[] => { const out: number[] = []; let v = n >>> 0; do { let b = v & 0x7f; v >>>= 7; if (v !== 0) b |= 0x80; out.push(b) } while (v !== 0); return out }
const str = (s: string): number[] => { const b = utf8(s); return [...uleb(b.byteLength), ...b] }
const section = (id: number, body: number[]): number[] => [id, ...uleb(body.length), ...body]
const i32 = (n: number): number[] => {
  const out: number[] = [0x41]
  let v = n | 0, more = true
  while (more) { let b = v & 0x7f; v >>= 7; if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) more = false; else b |= 0x80; out.push(b) }
  return out
}
function catWasm(path: string): Uint8Array {
  const at = 64, name = utf8(path)
  const data = new Uint8Array(at + name.byteLength)
  data.set(name, at)
  const IOV = 0, NREAD = 8, FD = 12, BUF = 512
  const body = [0,
    // path_open(3, 0, path, len, 0, 0, 0, 0, &fd)
    ...i32(3), ...i32(0), ...i32(at), ...i32(name.byteLength), ...i32(0), 0x42, 0, 0x42, 0, ...i32(0), ...i32(FD), 0x10, 2, 0x1a,
    // fd_read(fd, iov{BUF, 256}, 1, &n)
    ...i32(IOV), ...i32(BUF), 0x36, 2, 0, ...i32(IOV + 4), ...i32(256), 0x36, 2, 0,
    ...i32(FD), 0x28, 2, 0, ...i32(IOV), ...i32(1), ...i32(NREAD), 0x10, 1, 0x1a,
    // fd_write(1, iov{BUF, n}, 1, &n)
    ...i32(IOV + 4), ...i32(NREAD), 0x28, 2, 0, 0x36, 2, 0,
    ...i32(1), ...i32(IOV), ...i32(1), ...i32(NREAD), 0x10, 0, 0x1a,
    0x0b]
  return new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, [3, 0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0, 0x60, 9, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7e, 0x7e, 0x7f, 0x7f, 1, 0x7f]),
    ...section(2, [3, ...str('wasi_snapshot_preview1'), ...str('fd_write'), 0, 0, ...str('wasi_snapshot_preview1'), ...str('fd_read'), 0, 0,
      ...str('wasi_snapshot_preview1'), ...str('path_open'), 0, 2]),
    ...section(3, [1, 1]),
    ...section(5, [1, 0x01, 1, 2]),
    ...section(7, [2, ...str('memory'), 0x02, 0, ...str('_start'), 0x00, 3]),
    ...section(10, [1, ...uleb(body.length), ...body]),
    ...section(11, [1, 0x00, ...i32(0), 0x0b, ...uleb(data.byteLength), ...data]),
  ])
}

const RUNNER = `import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args: ['cat'], timeMs: tx.authorTimestampMs, intentId: tx.opId }, context: {} });
    return { ok: true, state: out.rejected ?? out.stdout };
  },
  query(state) { return state ?? null; },
};`

describe('a run of a descriptor that names an image', () => {
  it('a device that votes opens the page with the requests and the bytes of one that does not', async () => {
    const { img, source } = await sharedImage()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: source }), owner = createLogIdentity(), reader = createLogIdentity(), voter = createLogIdentity(), seen = traffic()
    const finality = { signers: { roles: ['owner'] }, slackMs: 600_000, intervalMs: 0 } as const
    const genesis = await createLog(host, { creator: owner, finality, domains: [{ domain: 'os', isDefaultDomain: true, topics: ['os'], finality }] })
    const { session, cas } = await device(host, genesis, owner, seen)
    await bindOs(session, cas, img.root)
    for (const [who, role] of [[reader, 'writer'], [voter, 'owner']] as const) expect((await session.submitAuthority(admitAs(who.publicKeyHex, role))).ok).toBe(true)
    await session.syncWithHost()
    const open = async (who: LogPrincipalIdentity) => {
      const calls: { readonly name: string; readonly bytes: number }[] = []
      const counted = new Proxy(host, { get(target, name) {
        const value = Reflect.get(target, name, target) as unknown
        if (typeof value !== 'function') return value
        return async (...args: unknown[]) => {
          const answer = await (value as (...a: unknown[]) => unknown).apply(target, args)
          // Its votes are what a voter gives beside
          if (name !== 'submitEntries') calls.push({ name: String(name), bytes: answer === undefined ? 0 : encodeLogValue(answer).length })
          return answer
        }
      } })
      const opened = await LogSession.open({ logId: genesis.logId, identity: who, host: counted, domains: genesis.domains, modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox: new QuickJsSandbox() } })
      await opened.bootFromHost()
      await opened.syncWithHost()
      await opened.publishVotes()
      expect(await opened.query('os', 'os', null)).toBe(0)
      // Whatever it began meanwhile
      await new Promise(resolve => setTimeout(resolve, 300))
      const votes = opened.votesOn('authority').filter(v => v.by === who.id).length
      await opened.close()
      return { votes, names: calls.map(c => c.name).sort(), bytes: calls.reduce((n, c) => n + c.bytes, 0) }
    }
    const without = await open(reader), votes = await open(voter)
    expect([votes.votes > 0, without.votes]).toEqual([true, 0])
    expect(votes.names).toEqual(without.names)
    expect(Math.abs(votes.bytes - without.bytes)).toBeLessThan(without.bytes / 20)
  }, 60_000)

  it('fetches the descriptor, its program, the image node and the one package it reads: of another package its root alone', async () => {
    clearPureWasiProcV3Memo()
    // The host shares an image of two packages: `data`, which the run reads, and `unused`
    const store = new MemoryBytesStore()
    const sharedCas = new ContentAddressedStore({ store })
    const data = (await putTreeDag(sharedCas, { 'info.txt': utf8('from the image') }, 'public')).ref
    const unused = (await putTreeDag(sharedCas, Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`f${i}`, new Uint8Array(70_000).fill(i)])), 'public')).ref
    const imageRef = await putWasiImage(sharedCas, { data, unused })
    const imageNodes = await sharedCas.reachable([imageRef.slice('cas:sha256-'.length)])
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: { store, holdsWhole: async h => imageNodes.has(h) } })
    const owner = createLogIdentity()
    const genesis = await page(host, owner)

    // The page's owner binds a runner whose descriptor names the image; the binding declares it
    const seenA = traffic()
    const a = await device(host, genesis, owner, seenA)
    const program = casRef(await a.cas.put(catWasm('/pkg/data/info.txt'), [], 'public'))
    const descriptor = await putWasiProcV3Descriptor(a.cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE,
      program, image: imageRef, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000 })
    const module = casRef(await a.cas.put(utf8(RUNNER), [], 'public'))
    // (A device without the image binds it only because the host holds it: a failure here is an assertion)
    await expect(a.session.bindTopic({ domain: 'os', topic: 'os', module, config: { derive: { descriptors: [descriptor] }, image: imageRef } }))
      .resolves.toMatchObject({ ok: true })
    await a.session.syncWithHost()
    expect(seenA.putNodes.filter(h => imageNodes.has(h))).toEqual([])

    // A device that holds nothing runs it: it fetches the image node alone and the package it reads,
    // and of the other package its root alone (asked for with the first: a run may stat it), none of its files
    const seen = traffic()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const session = await LogSession.open({ logId: genesis.logId, identity: owner, host: watched(host, seen), domains: genesis.domains,
      modules: { cas, sandbox: new QuickJsSandbox(), derive: { policy: { mode: 'execute' } } } })
    await session.bootFromHost()
    await session.syncWithHost()
    await session.authorCommand({ domain: 'os', topic: 'os', command: 'run', input: {} })
    expect(await session.query('os', 'os', null)).toBe('from the image')
    const dataNodes = await sharedCas.reachable([data.slice('cas:sha256-'.length)])
    const fetchedOfImage = new Set(seen.gets.filter(h => imageNodes.has(h)))
    expect(fetchedOfImage).toEqual(new Set([imageRef.slice('cas:sha256-'.length), ...dataNodes, unused.slice('cas:sha256-'.length)]))
  }, 120_000)
})


/** A host whose content answers go wrong: a node's bytes changed in transit, or every read failing. */
function faulty(host: LogServiceApi, fault: { tamper?: string; down?: boolean }): LogServiceApi {
  return new Proxy(host, {
    get(target, prop) {
      if (prop === 'getContent') return async (...args: Parameters<LogServiceApi['getContent']>) => {
        if (fault.down === true) throw new Error('HOST_DOWN')
        const got = await target.getContent(...args)
        return { ...got, nodes: got.nodes.map(n => n.hash !== fault.tamper ? n : { ...n, encoded: Uint8Array.from(n.encoded, (b, i) => i === n.encoded.length - 1 ? b ^ 1 : b) }) }
      }
      const value = Reflect.get(target, prop, target) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

async function reader(host: LogServiceApi, genesis: DomainLogGenesis, who: LogPrincipalIdentity, contentSources?: readonly ContentFallback[]) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = await LogSession.open({ logId: genesis.logId, identity: who, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, ...(contentSources ? { contentSources } : {}) })
  return { session, cas }
}

/** Link two sessions' peer lanes, as two linked members of the page are. */
function link(a: LogSession, b: LogSession, budget?: number) {
  const [left, right] = memoryFrameLanePair()
  const stop = new AbortController()
  const violations: string[] = []
  const serving = new PeerFactLink({ session: a, lane: left, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => violations.push(e.message), ...(budget !== undefined ? { bodyBudgetBytes: budget } : {}) })
  const asking = new PeerFactLink({ session: b, lane: right, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal, onViolation: e => violations.push(e.message) })
  serving.start()
  asking.start()
  return { serving, asking, violations, stop: () => stop.abort() }
}

/** Another host's shared store of the image, as a fallback source (its public node route). */
function otherHost(store: MemoryBytesStore, asked: string[][], tamper: string | null = null): ContentFallback {
  const cas = new ContentAddressedStore({ store })
  return {
    async getNodes(hashes) {
      asked.push([...hashes])
      const out = []
      for (const hash of hashes) {
        const raw = await cas.getRaw(hash, 'public')
        if (raw !== null) out.push({ hash, encoded: hash === tamper ? Uint8Array.from(raw, (b, i) => i === 0 ? b ^ 1 : b) : raw })
      }
      return out
    },
  }
}

describe('a content read the host fails', () => {
  it('a node the host sends tampered is refused and taken from a linked peer that holds it; without one the read fails', async () => {
    const shared = await sharedImage()
    const { img } = shared
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: shared.source })
    const owner = createLogIdentity()
    const genesis = await page(service, owner)
    const bad = [...img.nanoNodes].find(h => h !== img.nano)!
    const host = faulty(service, { tamper: bad })

    // Alone: the read refuses the node and has nowhere else to ask
    const alone = await reader(host, genesis, owner)
    await expect(alone.session.fetchContent([img.nano])).rejects.toThrow(`CAS_NODE_HASH_MISMATCH:${bad}`)
    expect(await alone.cas.getRaw(bad, 'public')).toBeNull()

    // With a linked peer that ran nano before: the peer gives the one node, checked against its name
    const peer = await reader(service, genesis, owner)
    // The peer holds the package, fetched through the host's shared content
    await expect(peer.session.fetchContent([img.nano])).resolves.toBe(img.nanoNodes.size)
    const r = await reader(host, genesis, owner)
    const linked = link(peer.session, r.session)
    try {
      await expect(r.session.fetchContent([img.nano])).resolves.toBe(img.nanoNodes.size)
      const sharedCas = new ContentAddressedStore({ store: shared.store })
      for (const hash of img.nanoNodes) expect(await r.cas.getRaw(hash, 'public'), 'every node the read took hashes to its name').toEqual(await sharedCas.getRaw(hash, 'public'))
      expect(linked.serving.stats.bodyBytesSent, 'the peer served only the refused node').toBe((await sharedCas.getRaw(bad, 'public'))!.byteLength)
      expect(linked.violations).toEqual([])
      // The peer serves only what it holds: bc, which it never ran, comes from nowhere but the host
      expect(await peer.session.peerContentNode(img.bc)).toBeNull()
    } finally { linked.stop() }
  }, 120_000)

  it('with the host down, the read takes the nodes from another host, skipping a source whose bytes do not hash', async () => {
    const shared = await sharedImage()
    const { img } = shared
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: shared.source })
    const owner = createLogIdentity()
    const genesis = await page(service, owner)
    const fault = { down: true }
    const host = faulty(service, fault)

    await expect((await reader(host, genesis, owner)).session.fetchContent([img.nano])).rejects.toThrow('HOST_DOWN')

    const askedBad: string[][] = [], askedGood: string[][] = []
    const r = await reader(host, genesis, owner, [otherHost(shared.store, askedBad, img.nano), otherHost(shared.store, askedGood)])
    await expect(r.session.fetchContent([img.nano])).resolves.toBe(img.nanoNodes.size)
    const sharedCas = new ContentAddressedStore({ store: shared.store })
    for (const hash of img.nanoNodes) expect(await r.cas.getRaw(hash, 'public'), 'every node the read took hashes to its name').toEqual(await sharedCas.getRaw(hash, 'public'))
    // The first source's wrong root was refused, and only it was asked of the second
    expect(askedBad[0]).toEqual([img.nano])
    expect(askedGood[0], 'a refused node is asked of the next source').toEqual([img.nano])
    // Only the nodes nano reads, never bc's
    expect(new Set([...askedBad, ...askedGood].flat().filter(h => !img.nanoNodes.has(h)))).toEqual(new Set())
    // Nothing anywhere: the host's error stands
    const none = await reader(host, genesis, owner, [{ getNodes: async () => [] }])
    await expect(none.session.fetchContent([img.bc])).rejects.toThrow('HOST_DOWN')
  }, 120_000)

  it('a peer answering a node with other bytes, or one it was not asked for, breaks the link', async () => {
    const shared = await sharedImage()
    const { img } = shared
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: shared.source })
    const owner = createLogIdentity()
    const genesis = await page(service, owner)
    const peer = await reader(service, genesis, owner)
    // The peer holds the package, fetched through the host's shared content
    await expect(peer.session.fetchContent([img.nano])).resolves.toBe(img.nanoNodes.size)
    const r = await reader(faulty(service, { down: true }), genesis, owner)
    // The peer's store answers a node with another node's bytes
    const real = peer.session.peerContentNode.bind(peer.session)
    peer.session.peerContentNode = async hash => real(hash === img.nano ? [...img.nanoNodes].find(h => h !== img.nano)! : hash)
    const linked = link(peer.session, r.session)
    try {
      await expect(r.session.fetchContent([img.nano])).rejects.toThrow('HOST_DOWN')
      expect(linked.violations, 'a node not hashing to its name breaks the link').toContain('PEER_FACT_NODE_MISMATCH')
      expect(await r.cas.getRaw(img.nano, 'public')).toBeNull()
    } finally { linked.stop() }
  }, 120_000)

  it('a peer serves only nodes it holds, within its link\'s byte budget, and names the rest at once', async () => {
    const shared = await sharedImage()
    const { img } = shared
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), sharedContent: shared.source })
    const owner = createLogIdentity()
    const genesis = await page(service, owner)
    const peer = await reader(service, genesis, owner)
    // The peer holds the package, fetched through the host's shared content
    await expect(peer.session.fetchContent([img.nano])).resolves.toBe(img.nanoNodes.size)
    const r = await reader(service, genesis, owner)
    const chunks = [...img.nanoNodes].filter(h => h !== img.nano).sort()
    const one = (await peer.session.peerContentNode(chunks[0]!))!.byteLength
    const linked = link(peer.session, r.session, one)
    try {
      const started = Date.now()
      const got = await linked.asking.fetchNodes([chunks[0]!, chunks[1]!, img.bc])
      expect(got.map(n => n.hash), 'the budget covers one node; bc the peer does not hold').toEqual([chunks[0]])
      expect(Date.now() - started, 'refusals come at once, not by timeout').toBeLessThan(2_000)
      expect(linked.serving.stats.bodyBytesSent).toBe(one)
      expect(linked.violations).toEqual([])
    } finally { linked.stop() }
  }, 120_000)
})


it('stages immutable batches concurrently and claims roots only after every upload succeeds', async () => {
  const owner = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const genesis = await page(host, owner)
  const { session, cas } = await device(host, genesis, owner, traffic())
  const leaves = []
  for (let i = 0; i < 80; i++) {
    const bytes = new Uint8Array(65_536)
    globalThis.crypto.getRandomValues(bytes)
    leaves.push(await cas.put(bytes, [], 'public'))
  }
  const root = await cas.put(utf8('bundle'), leaves, 'public')
  const put = host.putContent.bind(host)
  let active = 0, peak = 0, claims = 0, fail = true
  let release!: () => void
  const second = new Promise<void>(resolve => { release = resolve })
  vi.spyOn(host, 'putContent').mockImplementation(async req => {
    if (req.body.roots.length) { claims++; expect(active).toBe(0) }
    peak = Math.max(peak, ++active)
    try {
      if (fail) {
        fail = false
        await second
        throw Error('disconnected')
      }
      release()
      return await put(req)
    } finally { active-- }
  })
  await expect(session.publishContent([root])).rejects.toThrow('disconnected')
  expect(active).toBe(0)
  expect(claims).toBe(0)
  expect(peak).toBeGreaterThan(1)
  await session.publishContent([root])
  expect(claims).toBe(1)
  const fresh = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const copy = await device(host, genesis, owner, traffic(), fresh)
  expect(await copy.session.fetchContent([root])).toBe(leaves.length + 1)
}, 30000)


it('composeSharedContentSources + parentLogSharedContentSource exposes a public parent log CAS read-through to a forked child log', async () => {
  const { composeSharedContentSources, parentLogSharedContentSource } = await import('./log-service.js')
  const shared = await sharedImage()
  const parentStore = new MemoryBytesStore()
  const parentHost = new LogService({ identity: createLogIdentity(), store: parentStore })
  const owner = createLogIdentity()
  const parentGenesis = await page(parentHost, owner)
  const writer = await device(parentHost, parentGenesis, owner, traffic())
  const leaf = await writer.cas.put(utf8('warm-cpython-page'), [], 'public')
  const ckpt = await writer.cas.put(utf8('warm-cpython-ckpt'), [leaf], 'public')
  await writer.session.publishContent([ckpt])

  const childSource = composeSharedContentSources([
    shared.source,
    parentLogSharedContentSource({ logId: parentGenesis.logId, store: parentStore }),
  ])
  const childHost = new LogService({
    identity: createLogIdentity(),
    store: new MemoryBytesStore(),
    sharedContent: childSource,
  })
  const childGenesis = await page(childHost, owner)
  // Child reports both admitted shared image AND parent-published checkpoint as held whole!
  const missing = '11'.repeat(32)
  expect((await childHost.holdsContent(childGenesis.logId, [shared.img.root, ckpt, missing])).held).toEqual([shared.img.root, ckpt])
  // Child serves parent's checkpoint closure directly without copying bytes into childCas!
  const got = await childHost.getContent(childGenesis.logId, [ckpt], { closure: true })
  expect(got.absent).toEqual([])
  expect(got.nodes.map(n => n.hash).sort()).toEqual([ckpt, leaf].sort())
  // Non-public keys are never exposed through parentLogSharedContentSource
  expect(await childSource.store.get(`log/${parentGenesis.logId}/meta`)).toBeNull()
})

it('a progress listener does not force another walk of a complete public tree', async () => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const { session, cas } = await device(host, await page(host, owner), owner, traffic())
  const events: unknown[] = []
  const off = session.onContentProgress(event => events.push(event))
  try {
    const leaf = await cas.put(utf8('cached'), [], 'public')
    const root = await cas.put(utf8('root'), [leaf], 'public')
    await session.fetchContent([root])
    const reads = vi.spyOn(cas, 'getMany')
    expect(await session.fetchContent([root])).toBe(0)
    expect(reads).not.toHaveBeenCalled()
    expect(events).toEqual([])
    expect(await cas.deleteNodes([leaf], 'public')).toBe(1)
    await expect(session.fetchContent([root])).rejects.toThrow('CONTENT_MISSING')
  } finally { off(); await session.close() }
})
