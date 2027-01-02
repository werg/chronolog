/** Two hosts of a page keep the same copy: the second fetches it, both hear of what comes to the other, and either is enough. */
import { canonicalJson } from '@chronolog/protocol'
import { utf8, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT } from '@chronolog/materializer/named-content'
import { clearPureWasiProcV3Memo, putWasiImage, putWasiProcV3Descriptor, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { casRef, MemoryBytesStore, putTreeDag } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { signHostRequest } from './authority-fold.js'
import { votesDomain } from './entry-log.js'
import { GROUP, pageWithHosts, type Out, type TestHost } from './hosts.fixture.js'
import type { LogApplicationSession } from './log-application.js'
import { createLogIdentity } from './log-session.js'
import { signLogSignalFrame } from './log-signal-frame.js'
import { catWasm, RUNNER } from './wasi-cat.fixture.js'
import { publicNames } from './public-name.js'

const SOON = { timeout: 20_000, interval: 25 }

/** A page at the first host with a private list, a writer and a device yet to come; the second host goes to the first by itself. */
async function page(copies: readonly string[] = ['two']) {
  const p = await pageWithHosts(['one', 'two'], copies), [one, two] = p.hosts as unknown as readonly [TestHost, TestHost], writer = createLogIdentity(), theirs = new MemoryBytesStore(), store = new MemoryBytesStore()
  const ada = await p.open(p.owner, store)
  ada.session.setGroupKey(GROUP, p.key)
  await ada.caughtUp()
  await ada.admit({ key: writer.id, gives: [{ may: ['role:writer'] }] })
  const ben = await p.open(writer, theirs)
  await ben.sync(); await ada.sync(); await ben.sync()
  p.clock.t += 10
  await ada.write('a', 'add', 'open 1'); await ben.write('b', 'add', 'secret 1')
  await ada.sync(); await ben.sync(); await ada.sync()
  // A device does so some seconds after it opened the log
  await ada.session.carryInterpreter()
  const { logId } = p.genesis, domains = [AUTHORITY_DOMAIN, '/', 'b'].flatMap(d => [d, votesDomain(d)])
  /** All copies that a host has, by name. */
  const held = async (host: TestHost): Promise<string[]> => {
    const reader = signHostRequest({ to: host.service.address, action: 'read', logId, body: null, issuedAtMs: p.now(), signer: p.owner }), names: string[] = []
    for (const domain of domains.filter(d => !d.startsWith('votes/'))) {
      const page = await host.service.pullAfter(logId, domain, '', { reader, votesAfter: '' })
      names.push(...page.entries.map(e => e.copy), ...page.votes.map(e => e.copy))
    }
    return names.sort()
  }
  const boxes = async (host: TestHost, recipientHex: string) => (await host.service.listLockboxes(logId, signHostRequest({ to: host.service.address, action: 'list_lockboxes', logId, body: { recipientHex }, issuedAtMs: p.now(), signer: p.owner }))).length
  const hostsState = () => p.hosts.flatMap(h => h.service.copies?.of(logId) ?? [])
  const equal = () => expect.poll(async () => { const [a, b] = await Promise.all([held(one), held(two).catch(() => [])]); return { equal: b.length > 0 && a.join() === b.join(), counts: a.length - b.length, copies: hostsState() } }, SOON).toMatchObject({ equal: true })
  return { ...p, one, two, ada, ben, writer, theirs, store, held, boxes, equal, logId }
}
const settle = async (app: LogApplicationSession) => { await expect.poll(async () => { await app.sync(); return [app.status.syncError, app.status.pendingOperations] }, SOON).toEqual([null, 0]) }

it('a host that is added fetches the page by itself, with its keys and all content, and nobody finds it there before', async () => {
  const p = await page()
  expect(await p.ada.addHost(p.two.listed.address)).toBeNull()
  expect(p.ada.hosts).toEqual(p.hosts.map(h => h.listed))
  await p.equal()
  const has = await p.boxes(p.one, p.writer.id)
  expect(has).toBeGreaterThan(0)
  await expect.poll(() => p.boxes(p.two, p.writer.id), SOON).toBe(has)
  await expect.poll(() => p.two.service.copies!.of(p.logId), SOON).toMatchObject([{ address: p.one.listed.address, lacksHere: [], lacksThere: [], error: null }])
  // A new device opens the page there alone, programs and private list included
  const device = createLogIdentity()
  const { token, also } = await p.ada.createInvite({ gives: [{ may: ['role:writer'], at: '/' }] })
  expect(also).toEqual([p.two.listed.address])
  p.clock.t += 1_000
  await p.equal()
  p.one.out = 'hangs'
  const cy = await p.open(device, new MemoryBytesStore(), { hosts: { also: also!, patienceMs: 100 } })
  await cy.join({ inviteToken: token })
  await settle(cy)
  // The owner's device goes there as well, and hands on the key of the list
  await expect.poll(async () => { await p.ada.sync(); await cy.sync(); return [cy.topic('a'), cy.topic('b')] }, SOON).toEqual([['open 1'], ['secret 1']])
}, 90_000)

it('a domain that begins later goes to both hosts, one that has begun before the second is there and one that begins after', async () => {
  const p = await page(), module = `cas:sha256-${await p.ada.cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...s, tx.payload] } }, query(s) { return s } }'), [], 'public')}`
  const begin = async (topic: string) => {
    p.clock.t += 10
    await p.ada.setReducer({ topic, module, state: [], settings: { readers: 'public' }, then: [{ topic, command: 'add', input: `first in ${topic}` }] })
    await settle(p.ada)
  }
  await begin('early')
  expect(await p.ada.addHost(p.two.listed.address)).toBeNull()
  await p.equal()
  await p.ben.sync()
  await begin('later')
  const at = (host: TestHost) => Promise.all(['early', 'later'].map(async domain => {
    const reader = signHostRequest({ to: host.service.address, action: 'read', logId: p.logId, body: null, issuedAtMs: p.now(), signer: p.owner })
    return (await host.service.pullAfter(p.logId, domain, '', { reader })).entries.map(e => e.copy)
  }))
  const there = await at(p.one)
  expect(there.map(copies => copies.length)).toEqual([1, 1])
  await expect.poll(() => at(p.two).catch(() => []), SOON).toEqual(there)
  // The second alone is enough
  p.one.out = 'refuses'
  await expect.poll(async () => { await p.ben.sync(); return [p.ben.topic('early'), p.ben.topic('later')] }, SOON).toEqual([['first in early'], ['first in later']])
}, 90_000)

describe.each<[Out]>([['refuses'], ['hangs']])('the first host %s for an hour', out => {
  it('what is written at either comes to the other, live and after a break', async () => {
    const p = await page()
    await p.ada.addHost(p.two.listed.address)
    await p.equal()
    await p.ben.write('a', 'add', 'live'); await p.ben.sync()
    await p.equal()
    // The writer stays with the second; the owner's device is with nobody for a while
    p.one.out = out
    await settle(p.ben)
    await p.ben.write('a', 'add', 'at two'); await p.ben.write('b', 'add', 'secret at two')
    await settle(p.ben)
    p.clock.t += 3_600_000
    expect((await p.held(p.one)).length).toBeLessThan((await p.held(p.two)).length)
    p.one.out = null
    await p.equal()
    await settle(p.ada)
    await expect.poll(async () => { await p.ada.sync(); return [p.ada.topic('a'), p.ada.topic('b')] }, SOON).toEqual([['open 1', 'live', 'at two'], ['secret 1', 'secret at two']])
  }, 90_000)
})

it('a host that starts again compares once and goes on, and reads no lockbox twice', async () => {
  const p = await page()
  await p.ada.addHost(p.two.listed.address)
  await p.equal()
  await expect.poll(() => p.two.service.copies!.of(p.logId)[0]?.lacksHere, SOON).toEqual([])
  p.two.restart()
  await p.ben.write('a', 'add', 'after'); await p.ben.sync()
  await p.equal()
  p.calls()
  p.two.restart()
  await expect.poll(() => p.two.service.copies!.of(p.logId)[0]?.equalAtMs ?? null, SOON).not.toBeNull()
  // One request says that both have the same
  expect(p.one.calls.filter(m => ['compareCopies', 'entriesNamed', 'getContent', 'giveCopy', 'storeLockboxes'].includes(m))).toEqual(['compareCopies'])
}, 90_000)

it('of two hosts that reach each other one carries', async () => {
  const p = await page(['one', 'two'])
  await p.ada.addHost(p.two.listed.address)
  await p.equal()
  p.calls()
  await p.ben.write('a', 'add', 'x'); await p.ben.sync()
  await p.equal()
  expect(p.two.calls).toEqual([])
}, 90_000)

it('a removed host deletes its copy, gets nothing more, and the page has no list any more', async () => {
  const p = await page()
  await p.ada.addHost(p.two.listed.address)
  await p.equal()
  expect(await p.ada.removeHost(p.two.listed.address)).toBeNull()
  expect(p.ada.hosts).toBeNull()
  await expect(p.held(p.two)).rejects.toThrow('LOG_NOT_FOUND')
  expect(p.two.service.copies!.of(p.logId)).toEqual([])
  await expect(p.one.service.compareCopies(p.logId, {}, { reader: signHostRequest({ to: p.one.service.address, action: 'read', logId: p.logId, body: null, issuedAtMs: p.now(), signer: p.owner }) })).resolves.toBeDefined()
}, 90_000)

it('a signal of a device at one host is heard at the other', async () => {
  const p = await page()
  await p.ada.addHost(p.two.listed.address)
  await p.equal()
  const heard: string[] = [], stop = new AbortController(), reader = signHostRequest({ to: p.two.service.address, action: 'signal_poll', logId: p.logId, body: {}, issuedAtMs: p.now(), signer: p.owner })
  void p.two.service.watchSignals(reader, ({ signals }) => { for (const s of signals) heard.push(s.topic) }, stop.signal)
  const issuedAtMs = p.now()
  const said = signLogSignalFrame(p.writer.signingSeed, { logId: p.logId, author: p.writer.id, session: 'ef'.repeat(16), seq: 1, issuedAtMs, expiresAtMs: issuedAtMs + 30_000, topic: 'cursor', to: null, body: { kind: 'clear', text: '"here"' } }).bytes
  await p.one.service.relaySignalFrame(p.logId, said, null, [])
  await expect.poll(() => heard.filter(t => t === 'cursor'), SOON).toEqual(['cursor'])
  stop.abort()
}, 90_000)

it('a host that lost its store is told of the page and given all of it again by the other', async () => {
  const p = await page(['one', 'two'])
  await p.ada.addHost(p.two.listed.address)
  await p.equal()
  // The later of the list carries for both. That one knows of nothing any more
  p.two.restart(new MemoryBytesStore())
  p.one.restart()
  await p.ben.write('b', 'add', 'meanwhile'); await p.ben.sync()
  p.clock.t += 3_600_000
  await expect.poll(() => { p.one.service.copies!.look(); return p.one.service.copies!.of(p.logId)[0]?.equalAtMs ?? null }, SOON).not.toBeNull()
  await p.equal()
  await expect.poll(() => p.boxes(p.two, p.writer.id), SOON).toBe(await p.boxes(p.one, p.writer.id))
}, 90_000)

it('a host that gives something else than what was written is refused, and the copy stays as it is', async () => {
  const p = await page()
  const changed = (rows: readonly { readonly entry?: Uint8Array }[]) => rows.map(row => (row.entry === undefined ? row : { ...row, entry: row.entry.with(-1, row.entry.at(-1)! ^ 1) }))
  await p.ada.addHost(p.two.listed.address)
  await p.equal()
  const before = await p.held(p.two)
  const pullAfter = p.one.service.pullAfter.bind(p.one.service)
  p.one.lies = { pullAfter: async (...args) => { const answer = await pullAfter(...args); return { ...answer, entries: changed(answer.entries) as unknown as typeof answer.entries } }, compareCopies: () => Promise.reject(new Error('SERVICE_UNAVAILABLE')) }
  p.two.restart()
  await p.ben.write('a', 'add', 'x'); await p.ben.sync()
  await expect.poll(() => p.two.service.copies!.of(p.logId)[0]?.error, SOON).toBeTruthy()
  expect(await p.held(p.two)).toEqual(before)
  p.one.lies = {}
  p.two.restart()
  await p.equal()
}, 90_000)

it('a page is deleted at every host, and one that was out is asked again', async () => {
  const p = await page()
  await p.ada.addHost(p.two.listed.address)
  await p.equal()
  p.two.out = 'refuses'
  expect(await p.ada.deleteLog()).toMatchObject([{ address: p.two.listed.address }])
  await expect(p.held(p.one)).rejects.toThrow('LOG_NOT_FOUND')
  p.two.out = null
  // It doesn't come back where it was deleted
  await expect.poll(() => p.two.service.copies!.of(p.logId)[0]?.error, SOON).toMatch(/^LOG_DELETED/u)
  await expect(p.held(p.one)).rejects.toThrow('LOG_NOT_FOUND')
  expect(await p.ada.deleteLog()).toEqual([])
  await expect(p.held(p.two)).rejects.toThrow('LOG_NOT_FOUND')
}, 90_000)

it('what a program only names, its image, is kept by a second host too: until it is there, that one says that it lacks it', async () => {
  const p = await page(), { cas, session } = p.ada, ref = (hash: string) => `cas:sha256-${hash}`
  const pages = await Promise.all(Array.from({ length: 40 }, (_, i) => cas.put(new Uint8Array(4_000).fill(i + 1), [], 'public'))), image = await cas.put(utf8('an image'), pages, 'public')
  const program = await cas.put(utf8('a program'), [], 'public')
  const descriptor = await cas.put(utf8(canonicalJson({ format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: 'wasi-proc-v3', program: ref(program), image: ref(image), maxMemoryBytes: 1 << 20, maxFuel: 1_000 })), [program], 'public')
  await session.publishContent([descriptor])
  await p.ada.write('a', 'add', { runs: ref(descriptor) }); await p.ada.sync()
  // Nobody has put the image anywhere: writing doesn't ask for it, and both hosts say what is missing
  await p.ada.addHost(p.two.listed.address)
  await p.equal()
  await expect.poll(() => p.ada.hostStates(), SOON).toEqual(p.hosts.map((h, i) => ({ address: h.listed.address, inUse: i === 0, whole: false, lacks: { entries: 0, content: [image] }, since: {}, error: null })))
  await session.publishContent([image])
  p.two.service.copies!.look()
  await expect.poll(async () => { p.two.service.copies!.look(); return (await p.ada.hostStates()).map(h => h.whole) }, SOON).toEqual([true, true])
  p.one.out = 'hangs'
  expect((await p.two.service.getContent(p.logId, publicNames([pages[7]!, image, descriptor]))).absent).toEqual([])
  const [gone, left] = await p.ada.hostStates()
  expect(gone).toMatchObject({ whole: false, error: expect.any(String) as unknown })
  expect(left).toMatchObject({ whole: true, error: null })
}, 90_000)

it('a page whose program runs jobs from an image goes on at the second host: a new device runs them there with the first gone', async () => {
  const p = await page(), { cas, session } = p.ada
  const image = await putWasiImage(cas, { data: (await putTreeDag(cas, { 'info.txt': utf8('from the image') }, 'public')).ref })
  const descriptor = await putWasiProcV3Descriptor(cas, { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef(await cas.put(catWasm('/pkg/data/info.txt'), [], 'public')), image, maxMemoryBytes: 4 * 1024 * 1024, maxFuel: 10_000_000 })
  await session.publishContent([image.slice('cas:sha256-'.length)])
  expect((await session.bindTopic({ topic: 'jobs', module: casRef(await cas.put(utf8(RUNNER), [], 'public')), config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await p.ada.sync()
  await p.ada.addHost(p.two.listed.address)
  const { token } = await p.ada.createInvite({ gives: [{ may: ['role:writer'], at: '/' }] })
  p.clock.t += 1_000
  await p.equal()
  await expect.poll(async () => { p.two.service.copies!.look(); return (await p.ada.hostStates()).map(h => h.whole) }, SOON).toEqual([true, true])
  p.one.out = 'hangs'
  clearPureWasiProcV3Memo()
  const cy = await p.open(createLogIdentity(), new MemoryBytesStore(), { derive: { policy: { mode: 'execute' } }, hosts: { also: [p.two.listed.address], patienceMs: 100 } })
  await cy.join({ inviteToken: token })
  await settle(cy)
  await cy.write('jobs', 'run', {})
  await expect.poll(async () => { await cy.sync(); return cy.topic('jobs') }, SOON).toBe('from the image')
}, 90_000)
