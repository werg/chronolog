/** Public content that belongs to no log: whoever asks for it doesn't say for which log, and what one host lacks or loses another has. */
import { utf8 } from '@chronolog/canonical'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT } from '@chronolog/materializer/named-content'
import { canonicalJson } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { contentAt, contentFrom, contentInStore, contentWhile, type ContentHost } from './content-host.js'
import { signHostRequest } from './datalog-authority.js'
import { pageWithHosts, type TestHost } from './hosts.fixture.js'
import { connectLogService, createLogServiceHandler, decodeCompactContentQuery, openLogServiceHost } from './log-service.js'
import { createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { publicNames } from './public-name.js'
import { knownPublic } from '../../../tools/lib/vitest-asked-names.js'

/** An image of 12 packages with 20 files each, and a host for it. */
async function images() {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), packages: string[] = [], nodes = new Set<string>()
  for (let p = 0; p < 12; p++) {
    const files = await Promise.all(Array.from({ length: 20 }, (_, f) => cas.put(utf8(`file ${p}/${f}`), [], 'public')))
    packages.push(await cas.put(utf8(`package ${p}`), files, 'public'))
    for (const hash of [...files, packages[p]!]) nodes.add(hash)
  }
  const image = await cas.put(utf8('image'), packages, 'public')
  nodes.add(image)
  return { image, packages, nodes, host: contentInStore({ store, whole: async hashes => hashes.map(hash => nodes.has(hash)), size: async hashes => hashes.map(hash => (hash === image ? 552_000_000 : null)) }) }
}

/** `service` over HTTP, and the addresses it was asked at. */
function overHttp(service: ReturnType<typeof openLogServiceHost>) {
  const serve = createLogServiceHandler(service), asked: URL[] = [], state = { out: null as 'refuses' | 'hangs' | null }
  const api = connectLogService('https://images.test/log', { signals: false, timeoutMs: 20_000, fetch: async (input, init) => {
    asked.push(new URL(input))
    if (state.out === 'refuses') throw new TypeError('fetch failed')
    if (state.out === 'hangs') return new Promise<Response>((_, no) => init.signal?.addEventListener('abort', () => { no(new Error('aborted')) }))
    return (await serve(new Request(input, init)))!
  } })
  return { api, asked, state }
}

it('a host gives content that belongs to no log to whoever asks, and nothing of its logs', async () => {
  const { image, packages, host } = await images(), p = await pageWithHosts(['one']), [one] = p.hosts as [TestHost], { logId } = p.genesis
  expect(await one.service.boot({ logId })).not.toHaveProperty('givesContent')
  one.content = [host]
  one.restart()
  const { api, asked } = overHttp(one.service), device = await p.open(p.owner), theirs = await device.cas.put(utf8('content of the log'), [], 'public')
  await device.caughtUp()
  await device.session.publishContent([theirs])
  expect((await one.service.getContent(logId, publicNames([theirs]))).absent).toEqual([])
  const got = await api.getContent(null, publicNames([image, packages[3]!, theirs]), { encodings: ['deflate-raw'] })
  expect([got.nodes.map(n => n.hash), got.absent]).toEqual([[image, packages[3]], [theirs]])
  expect((await api.holdsContent(null, publicNames([image, theirs]))).held).toEqual([image])
  expect(await contentAt(api).size!([image, theirs])).toEqual([552_000_000, null])
  for (const url of asked) expect(url.href).not.toContain(logId)
  expect((await one.service.boot({ logId })).givesContent).toBe(true)
})

it('a service takes content from another host, and does its own work while that one is out', async () => {
  const { image, packages, nodes, host } = await images(), far = overHttp(openLogServiceHost({ origins: ['https://images.test'], identity: createLogIdentity(), store: new MemoryBytesStore(), content: [host] }))
  const p = await pageWithHosts(['one']), [one] = p.hosts as [TestHost], { logId } = p.genesis
  one.content = [contentAt(far.api, { patienceMs: 100, restMs: 400 })]
  one.restart()
  const { service } = one
  expect((await service.holdsContent(logId, publicNames([image, 'ab'.repeat(32)]))).held).toEqual([image])
  const all = [...nodes].sort(), got = await service.getContent(logId, publicNames(all))
  expect([got.nodes.length, got.absent]).toEqual([all.length, []])
  far.state.out = 'hangs'
  // What it said is whole stays so without asking
  expect((await service.holdsContent(logId, publicNames([image]))).held).toEqual([image])
  const ada = await p.open(p.owner), mine = await ada.cas.put(utf8('mine'), [], 'public')
  await ada.caughtUp()
  await ada.session.publishContent([mine])
  expect((await service.getContent(logId, publicNames([mine]))).absent).toEqual([])
  await expect(service.getContent(logId, publicNames([packages[0]!]))).rejects.toThrow('CONTENT_HOST_FAILED')
  const { length } = far.asked
  await expect(service.getContent(logId, publicNames([packages[1]!]))).rejects.toThrow('CONTENT_HOST_FAILED')
  expect(far.asked.length, 'it is left alone for a while').toBe(length)
  far.state.out = null
  await expect.poll(async () => (await service.getContent(logId, publicNames([packages[1]!])).catch(() => null))?.absent, { timeout: 5_000 }).toEqual([])
})

it('several hosts are one: the next is asked for what the one before lacks, and a failure shows only where nobody has the node', async () => {
  const a = await images(), store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), more = await cas.put(utf8('only here'), [], 'public')
  const second = contentInStore({ store, whole: async hashes => hashes.map(hash => hash === more) })
  const both = contentFrom([a.host, second]), has = (got: Awaited<ReturnType<ContentHost['read']>>) => got.map(node => (node.ok ? node.value !== null : 'failed'))
  expect(has(await both.read([a.image, more, 'cd'.repeat(32)], 'none'))).toEqual([true, true, false])
  expect(await both.whole([more, a.image, 'cd'.repeat(32)])).toEqual([true, true, false])
  const broken: ContentHost = { read: async hashes => hashes.map(() => ({ ok: false, error: new Error('out') })), whole: () => Promise.reject(new Error('out')) }
  const left = contentFrom([broken, second])
  expect(has(await left.read([a.image, more], 'none'))).toEqual(['failed', true])
  expect(await left.whole([a.image, more])).toEqual([false, true])
  let may = true
  const lent = contentWhile(a.host, async () => may)
  expect([has(await lent.read([a.image], 'none')), await lent.whole([a.image])]).toEqual([[true], [true]])
  // Somebody who names no log gets what is given for good: caches keep it for all
  const service = (content: readonly ContentHost[]) => new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), content })
  const got = async (one: LogService) => [(await one.getContent(null, [a.image])).nodes.length, (await one.holdsContent(null, [a.image])).held.length]
  expect(await got(service([a.host]))).toEqual([1, 1])
  expect(await got(service([lent]))).toEqual([0, 0])
  may = false
  expect([has(await lent.read([a.image], 'none')), await lent.whole([a.image])]).toEqual([[false], [false]])
})

it('a device asks for an image without saying for which page: at the host in use where that gives it, or at a host of content that the page lists', async () => {
  const { image, packages, nodes, host } = await images(), p = await pageWithHosts(['one', 'pictures'])
  knownPublic(nodes)
  const [one, pictures] = p.hosts as [TestHost, TestHost]
  pictures.content = [host]
  pictures.restart()
  const ada = await p.open(p.owner)
  await ada.caughtUp()
  await ada.addHost(pictures.listed.address, { keeps: 'content' })
  expect(ada.hosts).toEqual([one.listed, { address: pictures.listed.address, keeps: 'content' }])
  const contentAsked = (host: TestHost) => host.asked.splice(0).filter(url => url.pathname.endsWith('/getContent')).map(decodeCompactContentQuery)
  contentAsked(one); contentAsked(pictures)
  await ada.session.imageNamed(image)
  await ada.session.fetchContent([image], undefined, { links: false, isPublic: true })
  await ada.session.fetchContent([packages[2]!], undefined, { isPublic: true })
  expect(contentAsked(one)).toEqual([])
  const there = contentAsked(pictures)
  expect(there.length).toBeGreaterThan(0)
  for (const [logId, hashes] of there as [string | null, string[]][]) { expect(logId).toBeNull(); for (const hash of hashes) expect(nodes.has(hash)).toBe(true) }
  // Not of the image: by the log, and only then from whoever else may have it
  const mine = await ada.cas.put(utf8('mine'), [], 'public')
  await ada.session.publishContent([mine])
  const ben = await p.open(p.owner)
  await ben.caughtUp()
  await ben.session.fetchContent([mine], undefined, { isPublic: true })
  expect(contentAsked(one).map(asked => asked![0])).toContain(p.genesis.logId)
  // Nobody has told this device that it is an image: the host in use lacks it, and the other has it
  await ben.session.fetchContent([packages[5]!], undefined, { isPublic: true })
  // It leaves the list again, and nothing is deleted there
  await ada.removeHost(pictures.listed.address)
  expect(ada.hosts).toBeNull()
}, 60_000)

it('says what a second copy would take: the bytes of the page, and apart from them the images its programs name', async () => {
  const { image, host } = await images(), p = await pageWithHosts(['one']), [one] = p.hosts as [TestHost], ref = (hash: string) => `cas:sha256-${hash}`
  one.content = [host]
  one.restart()
  const ada = await p.open(p.owner), before = await ada.copySize()
  expect(before.named).toEqual([])
  const program = await ada.cas.put(new Uint8Array(30_000).map((_, i) => i * i % 251), [], 'public')
  const descriptor = await ada.cas.put(utf8(canonicalJson({ format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: 'wasi-proc-v3', program: ref(program), image: ref(image), maxMemoryBytes: 1 << 20, maxFuel: 1_000 })), [program], 'public')
  await ada.session.publishContent([descriptor])
  const after = await ada.copySize()
  expect(after.named).toEqual([{ hash: image, bytes: 552_000_000 }])
  expect(after.bytes - before.bytes).toBeGreaterThan(5_000)
  const stranger = createLogIdentity()
  await expect(one.service.copySize(signHostRequest({ to: one.service.address, action: 'copy_size', logId: p.genesis.logId, body: {}, issuedAtMs: p.now(), signer: stranger }))).rejects.toThrow()
})
