/** Content of a private domain that a device lacks, and doesn't know where it lies: it asks the service for nothing whose name the service doesn't know already. */
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { DomainStates } from './log-session-states.js'
import { caught, copies, GROUP, KEYS, page, writes } from './runs.fixture.js'
import { LogSession, type LogPrincipalIdentity, type LogService } from './log-session.js'

const EXECUTE = { policy: { mode: 'execute' } } as const, TRUST = { policy: { mode: 'trust', trustedSigners: '*', threshold: 1 }, attest: 'all' } as const
/** Keeps texts as content, and reads them by the name it gave them or by what it is told. */
const NOTES = `
import { get, put } from 'chronolog:cas';
const size = at => { const { bytesHex, links } = JSON.parse(get(at)); return links.reduce((sum, link) => sum + size(link), bytesHex.length / 2); };
const read = (state, { look, ref }) => size(ref ?? state?.notes?.[look]);
export default {
  reduce(state, tx) {
    const { write, parts, say } = tx.payload, now = state ?? { notes: {}, read: [] };
    if (write) return { ok: true, state: { ...now, notes: { ...now.notes, [write]: 'cas:sha256-' + put(write, Array.from({ length: parts }, (_, i) => put(write + ' ' + i + ' ' + say))) } } };
    return { ok: true, state: { ...now, read: [...now.read, read(now, tx.payload)] } };
  },
  query(state, input) { return input ? read(state, input) : state; },
};`
type Notes = { readonly notes: Readonly<Record<string, string>>; readonly read: readonly number[] }
const LIMITS = { maxRoots: 4, maxNodes: 1_000, maxBytes: 1 << 24, maxEdges: 1_000 }
const hashOf = (ref: string) => ref.slice('cas:sha256-'.length)

/** The service, and each name that anybody asks it for. */
function asking(host: LogService) {
  const asked: string[] = []
  const own = new Proxy(host, { get: (of, name) => {
    const call = Reflect.get(of, name, of) as unknown
    if (typeof call !== 'function') return call
    return (...args: unknown[]) => { if (name === 'getContent' || name === 'holdsContent') asked.push(...args[1] as readonly string[]); return (call as (...args: unknown[]) => unknown).apply(of, args) }
  } })
  /** What a page loads a program or a package with, in one answer. */
  Object.defineProperty(host, 'fetchBlob', { configurable: true, value: (_: string, hash: string) => { asked.push(hash); return Promise.resolve(null) } })
  return { asked, own }
}

/** The service, which answers all but `at` only after `answer`. */
function holding(host: LogService, at: readonly string[] = ['info']) {
  let answer = () => {}
  const until = new Promise<void>(resolve => { answer = resolve }), held = new Proxy(host, { get: (of, name) => {
    const call = Reflect.get(of, name, of) as unknown
    return typeof call !== 'function' || at.includes(String(name)) ? call : async (...args: unknown[]) => { await until; return (call as (...args: unknown[]) => unknown).apply(of, args) }
  } })
  onTestFinished(() => { answer() })
  return { held, answer }
}

async function notes(derive: typeof EXECUTE | typeof TRUST = EXECUTE, beside: readonly string[] = []) {
  const p = await page(derive, undefined, false, { more: ['notes'], beside }), { asked, own } = asking(p.host)
  await p.bind('notes', 'source', { module: casRef(await p.a.cas.put(utf8(NOTES), [], 'public')), imports: {} })
  await p.a.sync()
  const say = async (app: LogApplicationSession, input: object, content?: readonly string[]) => {
    p.clock.t += 1_000
    const op = await app.submit({ updates: [{ topic: 'notes', command: 'do', input }], ...(content === undefined ? {} : { content }) })
    return { op, ...await op.materialized() }
  }
  /** A device that hasn't heard of anything yet. */
  const fresh = async (identity: LogPrincipalIdentity = p.member, from: LogService = own) => {
    const app = await LogApplicationSession.open({ genesis: p.genesis, identity, host: from, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => p.clock.t, derive, idlePrefetch: { schedule: work => { setTimeout(work, 0) }, visible: () => true } })
    onTestFinished(() => app.close())
    app.session.setGroupKey(GROUP, KEYS[0]!)
    return app
  }
  const state = async (app: LogApplicationSession) => (await app.query<Notes>('notes', null))
  return { ...p, asked, own, say, fresh, state }
}
const WAYS: Readonly<Record<string, (app: LogApplicationSession, hash: string) => Promise<unknown>>> = {
  'with all below it': (app, hash) => app.session.fetchContent([hash]),
  'alone': (app, hash) => app.session.fetchContent([hash], undefined, { links: false }),
  'within limits': (app, hash) => app.session.fetchContent([hash], LIMITS),
  'as nodes': async (app, hash) => { if ((await app.session.requestContent([hash])).absent.length > 0) throw new Error(`CONTENT_MISSING:${hash}`) },
  'as a range': (app, hash) => app.session.readContentRange(casRef(hash), 0, 10),
  'as private content': (app, hash) => app.content.get({ visibility: 'private', hash } as never),
  'ahead': (app, hash) => new Promise(resolve => { app.session.prefetch([hash], { priority: 'active' }).onRelease!(() => { resolve(undefined) }) }),
}

it.each(Object.entries(WAYS))('is not asked for in the clear by a device that has no state yet: %s', async (_, get) => {
  const p = await notes()
  await p.say(p.a, { write: 'big', parts: 40, say: 'only for us' })
  await p.settle(p.a)
  // The service gives it content at once, and all else only later: it can't have the state yet
  const hash = hashOf((await p.state(p.a)).notes['big']!), { held, answer } = holding(p.own, ['info', 'getContent', 'holdsContent', 'fetchBlob']), app = await p.fresh(p.member, held)
  const got = get(app, hash).catch(() => undefined)
  await Promise.race([got, new Promise(resolve => setTimeout(resolve, 300))])
  expect(p.asked).not.toContain(hash)
  answer()
  await got
  expect(p.asked).not.toContain(hash)
})

it('is not asked for in the clear when it is nowhere in the state either, and that is said', async () => {
  const p = await notes(), { hash } = await putBlobDag(p.a.cas, utf8('nobody named this'), 'private'), app = await p.fresh()
  await app.sync()
  await caught(app)
  await expect(app.session.fetchContent([hash])).rejects.toThrow(`CONTENT_MISSING:${hash}`)
  await expect(app.session.fetchContent([hash], undefined, { links: false })).rejects.toThrow(`CONTENT_MISSING:${hash}`)
  await expect(app.session.fetchContent([hash], LIMITS)).rejects.toThrow(`CONTENT_MISSING:${hash}`)
  expect(p.asked).not.toContain(hash)
})

it.each([['the writes', false], ['a signed state', true]])('comes sealed to a new device that starts from %s, for reads and writes, also after a change of keys', async (_, signed) => {
  const p = await notes()
  await p.say(p.a, { write: 'big', parts: 40, say: 'only for us' })
  await p.say(p.a, { write: 'small', parts: 1, say: 'only for us too' })
  await p.settle(p.a)
  await p.rotate(2, p.a)
  await p.say(p.a, { write: 'later', parts: 40, say: 'under the new key' })
  await p.settle(p.a)
  if (signed) expect(await p.a.publishCheckpoint('os')).not.toBeNull()
  const app = await p.fresh()
  app.session.setGroupKey(GROUP, KEYS[1]!)
  await app.sync()
  await caught(app)
  const { notes: refs } = await p.state(app), names: string[] = []
  for (const ref of Object.values(refs)) names.push(...await p.a.cas.reachable([hashOf(ref)]))
  expect(names).toHaveLength(3 + 40 + 1 + 40)
  for (const look of ['small', 'big']) expect(await app.query('notes', { look })).toBeGreaterThan(10)
  expect(await p.say(app, { look: 'later' })).toMatchObject({ outcome: 'accepted' })
  expect(await p.say(app, { ref: refs['big'] })).toMatchObject({ outcome: 'accepted' })
  await app.session.fetchContent(Object.values(refs).map(hashOf))
  expect(p.asked.filter(hash => names.includes(hash))).toEqual([])
})

it('is not asked for in the clear by a query that is told its name', async () => {
  const p = await notes(), hash = await p.a.cas.put(utf8('a text that this device alone has'), [], 'private'), app = await p.fresh()
  await app.sync()
  await caught(app)
  await app.query('notes', { ref: casRef(hash) }).catch(() => undefined)
  expect(p.asked).not.toContain(hash)
})

it('is asked of linked devices that read the domain, and of nobody else', async () => {
  const p = await notes(), { hash } = await putBlobDag(p.a.cas, utf8('nobody named this'), 'private')
  const session = new LogSession({ logId: p.genesis.logId, identity: p.member, host: p.own, domains: p.genesis.domains, now: () => p.clock.t, modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox: new QuickJsSandbox() } })
  onTestFinished(() => session.close())
  session.setGroupKey(GROUP, KEYS[0]!)
  await session.bootFromHost()
  const asks = (reads: boolean, heard: string[]) => session.attachBodyPeer({ readsAll: () => reads, fetchBody: () => Promise.resolve(null), fetchNodes: hashes => { heard.push(...hashes); return Promise.resolve([]) } })
  const member: string[] = [], stranger: string[] = []
  asks(true, member)
  asks(false, stranger)
  await expect(session.fetchContent([hash])).rejects.toThrow(`CONTENT_MISSING:${hash}`)
  expect(member).toContain(hash)
  expect([...stranger, ...p.asked]).not.toContain(hash)
})

it('that is public comes to a private domain as before, and one that comes later lets the entry go on that waits for it', async () => {
  const p = await notes(), text = 'known everywhere', hash = await p.a.cas.put(utf8(text), [], 'public')
  expect(await p.say(p.a, { ref: casRef(hash) }, [hash])).toMatchObject({ outcome: 'accepted' })
  await p.settle(p.a)
  let away = true
  const late = new Proxy(p.own, { get: (of, name) => {
    const call = Reflect.get(of, name, of) as unknown
    if (name === 'getContent') return async (...args: Parameters<LogService['getContent']>) => {
      const got = await p.own.getContent(...args), gone = (one: string) => away && one === hash
      return { nodes: got.nodes.filter(node => !gone(node.hash)), absent: [...got.absent, ...args[1].filter(gone)] }
    }
    return call
  } })
  const app = await LogApplicationSession.open({ genesis: p.genesis, identity: p.member, host: late, store: new MemoryBytesStore(), syncIntervalMs: 0, now: () => p.clock.t, derive: EXECUTE })
  onTestFinished(() => app.close())
  app.session.setGroupKey(GROUP, KEYS[0]!)
  await app.sync()
  expect([...app.session.interruptedFolds.values()]).toMatchObject([{ reason: 'missing-content' }])
  away = false
  p.clock.t += 60_000
  await app.sync()
  await caught(app)
  expect(await p.state(app)).toMatchObject({ read: [text.length] })
})

it('is taken from a linked device that has it, with all below it', async () => {
  const p = await notes(), text = 'nobody named this '.repeat(8_000), { hash } = await putBlobDag(p.a.cas, utf8(text), 'public'), app = await p.fresh()
  await app.sync()
  app.session.attachBodyPeer({ readsAll: () => true, fetchBody: () => Promise.resolve(null), fetchNodes: async hashes => {
    const nodes = await Promise.all(hashes.map(async one => ({ hash: one, encoded: await p.a.session.peerContentNode(one) })))
    return nodes.filter((node): node is { hash: string; encoded: Uint8Array } => node.encoded !== null)
  } })
  await app.session.fetchContent([hash])
  expect((await readBlobDag(app.cas, hash, 'public'))?.length).toBe(text.length)
  expect(p.asked).not.toContain(hash)
})

it('is asked for by name where the log itself says that it is public: a program, its descriptor and image, and what a write declares, a level at a time', async () => {
  const p = await notes(), chunk = await p.a.cas.put(utf8('at the bottom'), [], 'public'), middle = await p.a.cas.put(utf8('in the middle'), [chunk], 'public'), top = await p.a.cas.put(utf8('on top'), [middle], 'public')
  expect(await p.say(p.a, { write: 'small', parts: 1, say: 'with a tree' }, [top])).toMatchObject({ outcome: 'accepted' })
  await p.settle(p.a)
  const app = await p.fresh()
  await app.sync()
  await caught(app)
  for (const hash of [top, middle, chunk]) {
    await app.session.fetchContent([hash], undefined, { links: false })
    expect(await app.cas.getRaw(hash, 'public')).not.toBeNull()
    expect(p.asked).toContain(hash)
  }
  // After it was opened again nothing remembers what came, and the log says it still
  const again = await p.fresh()
  await again.sync()
  await again.session.fetchContent([top], undefined, { links: false })
  await again.session.fetchContent([middle], LIMITS)
  expect(await again.cas.get(chunk, 'public')).not.toBeNull()
  expect(await p.say(again, { look: 'small' })).toMatchObject({ outcome: 'accepted' })
})

it('of a public domain beside a private one is asked for by name', async () => {
  const p = await notes(EXECUTE, ['wall']), module = casRef(await p.a.cas.put(utf8(NOTES), [], 'public'))
  expect(await p.a.session.bindTopic({ domain: 'open', topic: 'wall', module })).toMatchObject({ ok: true })
  await p.a.sync()
  p.clock.t += 1_000
  await (await p.a.submit({ updates: [{ topic: 'wall', command: 'do', input: { write: 'big', parts: 40, say: 'for everybody' } }] })).materialized()
  await p.settle(p.a)
  await p.a.publishCheckpoint('open')
  const hash = hashOf((await p.a.query<Notes>('wall', null)).notes['big']!), app = await p.fresh()
  await app.sync()
  await caught(app)
  expect(await app.query('wall', { look: 'big' })).toBeGreaterThan(500)
  await app.session.fetchContent([hash])
})

it('is refused to a read in a public domain that is told its name, and public content is not', async () => {
  const p = await notes(EXECUTE, ['wall']), module = casRef(await p.a.cas.put(utf8(NOTES), [], 'public'))
  expect(await p.a.session.bindTopic({ domain: 'open', topic: 'wall', module })).toMatchObject({ ok: true })
  await p.a.sync()
  // One stands in both domains, one in the private one alone
  await p.say(p.a, { write: 'both', parts: 2, say: 'here and there' })
  await p.say(p.a, { write: 'ours', parts: 40, say: 'only for us' })
  p.clock.t += 1_000
  await (await p.a.submit({ updates: [{ topic: 'wall', command: 'do', input: { write: 'both', parts: 2, say: 'here and there' } }] })).materialized()
  await p.settle(p.a)
  for (const domain of ['os', 'open']) await p.a.publishCheckpoint(domain)
  const { ours, both } = (await p.state(p.a)).notes, app = await p.fresh(), at = p.clock.t
  await app.sync()
  await caught(app)
  const mine = casRef(await app.cas.put(utf8('a text that this device alone has'), [], 'private'))
  for (const ref of [ours!, mine]) {
    await expect(app.query('wall', { ref })).rejects.toMatchObject({ code: 'CONTENT_PRIVATE', message: expect.stringContaining(`CONTENT_PRIVATE:${hashOf(ref)}`) as string })
    await expect(app.simulate({ updates: [{ topic: 'wall', command: 'do', input: { ref } }], authorTimeMs: at })).rejects.toThrow(new RegExp(`^CONTENT_(?:PRIVATE|UNAVAILABLE):${hashOf(ref)}`, 'u'))
    expect(p.asked).not.toContain(hashOf(ref))
  }
  // The private domain reads its own, and the public one what stands there too
  expect(await app.query('notes', { look: 'ours' })).toBeGreaterThan(500)
  expect(await app.query('notes', { look: 'both' })).toBeGreaterThan(10)
  // As on a device that began at a later state, and made nothing of it itself
  await app.cas.deleteNodes([hashOf(both!)], 'public')
  expect(await app.query('wall', { ref: both! })).toBeGreaterThan(10)
  expect(p.asked).toContain(hashOf(both!))
  expect(p.asked).not.toContain(hashOf(ours!))
})

it('that a program made can be named by a later write, and the copy that its state has goes out with it', async () => {
  const p = await notes()
  await p.say(p.a, { write: 'big', parts: 40, say: 'only for us' })
  await p.settle(p.a)
  const ref = (await p.state(p.a)).notes['big']!, names = [...await p.a.cas.reachable([hashOf(ref)])]
  // The state is sealed for whoever reads it, and nobody has it yet but this device
  await p.a.session.exportCheckpoint('os')
  expect(await p.say(p.a, { ref }, [hashOf(ref)])).toMatchObject({ outcome: 'accepted' })
  await p.settle(p.a)
  expect(p.a.session.pendingCount).toBe(0)
  const app = await p.fresh()
  await app.sync()
  await caught(app)
  expect((await p.state(app)).read).toHaveLength(1)
  expect(p.asked.filter(hash => names.includes(hash))).toEqual([])
})

it('of a large private package is not asked about by whoever would publish it', async () => {
  const p = await notes(), all = await Promise.all(Array.from({ length: 200 }, (_, i) => p.a.cas.put(utf8(`part ${i}`), [], 'private'))), root = await p.a.cas.put(utf8('all of them'), all, 'private'), app = await p.fresh(p.owner)
  await app.cas.putManyVerified(await p.a.cas.collectSubgraph([root], { maxNodes: 1_000 }))
  await expect(app.session.publishContent([root])).rejects.toThrow(`CONTENT_NOT_PUBLIC:${root}`)
  expect(p.asked.filter(hash => hash === root || all.includes(hash))).toEqual([])
})

it('comes to an app that asks for it before the state is there', async () => {
  const p = await notes()
  await p.say(p.a, { write: 'big', parts: 3, say: 'only for us' })
  await p.settle(p.a)
  const hash = hashOf((await p.state(p.a)).notes['big']!), app = await p.fresh()
  expect(await app.content.get({ visibility: 'private', hash } as never)).toEqual((await p.a.cas.get(hash, 'private'))!.bytes)
  expect(p.asked).not.toContain(hash)
})

it('is said to be missing once the state is there and does not name it, and closing the page ends the wait', async () => {
  const p = await notes(), { hash } = await putBlobDag(p.a.cas, utf8('nobody named this'), 'private'), app = await p.fresh()
  await expect(app.content.get({ visibility: 'private', hash } as never)).rejects.toMatchObject({ code: 'CONTENT_MISSING' })
  const { held, answer } = holding(p.own), other = await p.fresh(p.member, held), got = other.content.get({ visibility: 'private', hash } as never), ended = expect(got).rejects.toThrow('SESSION_CLOSED')
  let over = false
  void got.catch(() => undefined).finally(() => { over = true })
  await new Promise(resolve => setTimeout(resolve, 50))
  expect(over).toBe(false)
  const closed = other.close()
  await ended
  answer()
  await closed
  expect(p.asked).not.toContain(hash)
})

it.each([['what the log says', EXECUTE, false], ['a place that nobody gives it', EXECUTE, true], ['what those who ran it say', TRUST, false]] as const)('is not asked for in the clear by a fold or a run of its own accord, with %s', async (_, derive, lost) => {
  const p = await page(derive, [writes('/src/new', 'only for us, in a file'), copies('/src/new', '/src/copy')], false, { more: ['notes'] }), { asked, own } = asking(p.host)
  await p.bind('notes', 'source', { module: casRef(await p.a.cas.put(utf8(NOTES), [], 'public')), imports: {} })
  await p.run(p.a)
  p.clock.t += 1_000
  await (await p.a.submit({ updates: [{ topic: 'notes', command: 'do', input: { write: 'big', parts: 40, say: 'only for us' } }] })).materialized()
  await p.settle(p.a)
  expect(await p.a.publishCheckpoint('os')).not.toBeNull()
  const big = hashOf((await p.a.query<Notes>('notes', null)).notes['big']!), { head } = await p.a.query<{ head: string }>('source', { kind: 'summary' })
  const { commits: [last] } = await p.a.query<{ commits: { treeRef: string }[] }>('source', { kind: 'commits', shas: [head] })
  const mine = new Set(await p.a.cas.reachable([big, hashOf(last!.treeRef)]))
  expect(mine.size).toBeGreaterThan(42)
  const app = await p.open(p.member, 1, derive, {}, own)
  await caught(app)
  onTestFinished(() => { vi.restoreAllMocks() })
  // As if a state came that names content and doesn't say where it lies
  const open = lost ? vi.spyOn(DomainStates.prototype, 'openInto').mockImplementation((_cas, hashes) => Promise.resolve(hashes)) : null
  // Another device writes: this one folds it, and has to read what it never had
  p.clock.t += 1_000
  await (await p.a.submit({ updates: [{ topic: 'notes', command: 'do', input: { look: 'big' } }, { topic: 'tool', command: 'run', input: { program: 1 } }] })).materialized()
  await p.a.sync()
  await app.sync()
  if (lost) {
    await vi.waitFor(() => { expect([...app.session.interruptedFolds.values()]).toMatchObject([{ reason: 'missing-content' }]) })
    expect(asked.filter(hash => mine.has(hash))).toEqual([])
    open!.mockRestore()
    p.clock.t += 60_000
    await app.sync()
  }
  await caught(app)
  expect(await app.query<Notes>('notes', null)).toEqual(await p.a.query<Notes>('notes', null))
  expect(await app.query('source', { kind: 'summary' })).toEqual(await p.a.query('source', { kind: 'summary' }))
  expect(asked.filter(hash => mine.has(hash))).toEqual([])
})
