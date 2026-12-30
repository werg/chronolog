/** What a device brings into a private domain itself: a package, a program, a long text. Its members get it, and the service never hears what it is. */
import { readFileSync } from 'node:fs'
import { hexToBytes, utf8 } from '@chronolog/canonical'
import { putWasiProcV3Descriptor, WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '@chronolog/materializer'
import { STANDARD_PROGRAMS } from '@chronolog/materializer/std-modules'
import { casRef, decodeCasNode, MemoryBytesStore, putBlobDag, putPackageDag, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { wat } from '../../materializer/src/wasi-proc-v3-test-fixture.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogService, createLogServiceHandler } from './log-service.js'
import { caught, GROUP, KEYS, page, watched } from './runs.fixture.js'

const EXECUTE = { policy: { mode: 'execute' } } as const, SECRET = 'only for the members of this page'
/** What `spawn` says of a program that printed it. */
const PRINTED = `"stdoutBase64":"${Buffer.from(SECRET).toString('base64')}"`
/** Commands to try programs with, and `spawn`, which runs the package `tool`. */
const TOOL = new Uint8Array(readFileSync(new URL('../../../proofs/system/fixtures/tool.wasm', import.meta.url)))

/** Installs the package `install` as `tool`, or runs a command. */
const BOX = `
import { derive } from 'chronolog:derive';
import { get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const { install, args, stdinRef } = tx.payload, now = state ?? {};
    if (install) return { ok: true, state: { ...now, tool: install, bytes: JSON.parse(get(install)).bytesHex.length } };
    const packages = now.tool ? { packages: { tool: now.tool } } : {}, stdin = stdinRef ? { stdinRef } : {};
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { args, intentId: '${'4'.repeat(64)}', ...packages, ...stdin }, context: {} });
    if (out.rejected) return { ok: false, code: 'run:' + out.rejected };
    return { ok: true, state: { ...now, out: out.stdout, exitCode: out.exitCode } };
  },
  query(state) { return state; },
};`

const bindings = async (cas: ContentAddressedStore, partition: CasPartition) => ({
  topic: 'box', module: casRef(await cas.put(utf8(BOX), [], partition)),
  config: { derive: { descriptors: [await putWasiProcV3Descriptor(cas, {
    format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program: casRef((await putBlobDag(cas, TOOL, partition)).hash), maxMemoryBytes: 16 << 20, maxFuel: 400_000_000,
  }, partition)] } },
})
/** A page with the topic `box`. `app`: a device of its owner, and `said` is all that the service hears from there and from the others that `join` opens. */
async function boxPage({ open = false, bound = true }: { readonly open?: boolean; readonly bound?: boolean } = {}) {
  const p = await page(EXECUTE, undefined, false, { more: ['box'], open }), { host, said } = watched(p.host)
  const join = (epochs = 1) => p.open(p.member, epochs, EXECUTE, {}, host), app = await p.open(p.owner, 1, EXECUTE, {}, host)
  if (bound) expect(await app.session.bindTopic(await bindings(app.cas, 'public'))).toMatchObject({ ok: true })
  await app.sync()
  /** Whether the service was told of any of these, by name or in words. */
  const heard = (hashes: Iterable<string>, ...words: readonly string[]) => [...[...hashes].flatMap(hash => [hash, Buffer.from(hexToBytes(hash)).toString('latin1')]), ...words].filter(word => said.some(one => one.includes(word)))
  return { ...p, app, heard, host, join, said, service: p.host }
}
/** A package with a program that prints SECRET, and `files`. */
async function secret(cas: ContentAddressedStore, partition: CasPartition, files: Readonly<Record<string, string>> = {}) {
  const program = wat(`(module (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
    (memory (export "memory") 1) (data (i32.const 64) "${SECRET}")
    (func (export "_start") (i32.store (i32.const 0) (i32.const 64)) (i32.store (i32.const 4) (i32.const ${SECRET.length}))
      (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))`)
  const { hash, ref } = await putPackageDag(cas, { runtime: 'wasi-proc-v3', files: { 'bin/tool.wasm': program, 'share/note': SECRET, ...files }, wasm: { entry: 'bin/tool.wasm', abi: 'wasi-proc-v3' }, tool: { bin: { tool: 'bin/tool.wasm' } } }, partition)
  return { hash, ref, all: [...await cas.reachable([hash])] }
}
type Page = Awaited<ReturnType<typeof boxPage>>
const say = async (p: Pick<Page, 'clock'>, app: LogApplicationSession, input: object, content?: readonly string[]) => {
  p.clock.t += 1_000
  const op = await app.submit({ updates: [{ topic: 'box', command: 'do', input }], ...(content === undefined ? {} : { content }) })
  return { op, ...await op.materialized() }
}
const RUN = { args: ['tool', 'spawn', '', 'x', ';;', 'cat', '/pkg/tool/share/note'] }
const box = (app: LogApplicationSession) => app.query<{ readonly tool?: string; readonly out?: string } | null>('box', null)
const openHere = async (app: LogApplicationSession, hashes: readonly string[]) => (await Promise.all(hashes.map(async hash => await app.cas.getRaw(hash, 'public') !== null))).filter(Boolean).length

it('a package that a write names by its own hash runs for the members, and nobody else hears of it', async () => {
  const p = await boxPage(), { app } = p, made = await secret(app.cas, 'private')
  const trial = await app.simulate({ updates: [{ topic: 'box', command: 'do', input: { install: made.ref } }], content: [made.hash], states: ['box'] })
  expect(trial).toMatchObject({ outcomes: [{ outcome: 'accepted' }], states: { box: { tool: made.ref } } })
  expect(await say(p, app, { install: made.ref }, [made.hash])).toMatchObject({ outcome: 'accepted' })
  await p.settle(app)
  const other = await p.join()
  await caught(other)
  expect(await box(other)).toMatchObject({ tool: made.ref })
  expect(await say(p, other, RUN)).toMatchObject({ outcome: 'accepted' })
  await p.settle(app, other)
  for (const each of [app, other]) {
    const { out } = (await box(each))!
    expect(out).toContain(SECRET)
    expect(out).toContain(PRINTED)
    expect(await openHere(each, made.all)).toBe(0)
  }
  expect(p.heard(made.all, SECRET)).toEqual([])
})

it.each([['the writes', false], ['a checkpoint', true]])('a device that is let in after a change of keys installs and runs it, from %s', async (_, checkpoint) => {
  const p = await boxPage(), { app } = p, made = await secret(app.cas, 'private')
  await say(p, app, { install: made.ref }, [made.hash])
  await p.settle(p.a, app)
  await p.rotate(2, p.a, app)
  await say(p, app, { args: ['tool', 'echo', 'after the change'] })
  await p.settle(p.a, app)
  if (checkpoint) expect(await app.publishCheckpoint('/')).not.toBeNull()
  const later = await p.join(2)
  await caught(later)
  expect(await say(p, later, RUN)).toMatchObject({ outcome: 'accepted' })
  // It is the same content for whoever brings it once more, also under the new key
  expect(await say(p, later, { install: made.ref }, [made.hash])).toMatchObject({ outcome: 'accepted' })
  await p.settle(later, app)
  expect((await box(app))!.out).toContain(PRINTED)
  expect(await box(later)).toEqual(await box(app))
  expect(p.heard(made.all, SECRET)).toEqual([])
})

it('a run reads a long text that its write brought, on each device', async () => {
  const p = await boxPage(), { app } = p, text = Array.from({ length: 9_000 }, (_, i) => `line ${i} of a page\n`).join('')
  const { hash } = await putBlobDag(app.cas, utf8(text), 'private'), all = [...await app.cas.reachable([hash])], asks = { args: ['tool', 'wc'], stdinRef: casRef(hash) }
  expect(all.length).toBeGreaterThan(1)
  expect(await say(p, app, asks)).toMatchObject({ outcome: 'rejected', rejectionCode: expect.stringMatching(/^content:undeclared/u) })
  expect(await say(p, app, asks, [hash])).toMatchObject({ outcome: 'accepted' })
  await p.settle(app)
  const other = await p.join()
  await caught(other)
  for (const each of [app, other]) expect(await box(each)).toMatchObject({ out: `9000 ${text.length}\n` })
  expect(other.session.costs()).toMatchObject({ executedSteps: 1 })
  expect(p.heard(all, 'of a page')).toEqual([])
})

it('goes out with the write when the device is opened again that was closed before, and nobody sees half of it until then', async () => {
  const p = await boxPage(), store = new MemoryBytesStore()
  let gone = false
  const own = new Proxy(p.host, { get: (of, name) => {
    const value = Reflect.get(of, name, of) as unknown
    if (gone && (name === 'putContent' || name === 'submitEntries')) return () => Promise.reject(new TypeError('the tab is closed'))
    return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(of) : value
  } })
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis: p.genesis, identity: p.member, host: own, store, syncIntervalMs: 0, now: () => p.clock.t, derive: EXECUTE })
    onTestFinished(() => app.close())
    app.session.setGroupKey(GROUP, KEYS[0]!)
    await app.sync().catch(() => undefined)
    return app
  }
  const author = await open(), made = await secret(author.cas, 'private')
  await caught(author)
  gone = true
  const { op, outcome } = await say(p, author, { install: made.ref }, [made.hash])
  expect(outcome).toBe('accepted')
  expect(author.session.pendingCount).toBe(1)
  await author.close()
  await p.settle(p.app)
  expect(await box(p.app)).toBeNull()
  expect(p.app.session.interruptedFolds.size).toBe(0)
  gone = false
  const again = await open()
  expect(again.session.refusalOf(op.id)).toBeUndefined()
  await p.settle(again, p.app)
  expect(again.session.pendingCount).toBe(0)
  expect(await box(p.app)).toMatchObject({ tool: made.ref })
  expect(await say(p, p.app, RUN)).toMatchObject({ outcome: 'accepted' })
})

it('is refused at once where it would have to go out openly, or isn\'t here, and then nothing is recorded', async () => {
  const open = await boxPage({ open: true }), made = await secret(open.app.cas, 'private'), reason = new RegExp(`^CONTENT_UNAVAILABLE:${made.hash}: this device keeps ${made.hash} as private content`, 'u')
  const ways: Parameters<LogApplicationSession['submit']>[0][] = [
    { updates: [{ topic: 'box', input: { args: ['tool', 'echo'] } }], content: [made.hash] },
    // What a public write names, it declares
    { updates: [{ topic: 'box', input: { install: made.ref } }] },
  ]
  const before = open.app.session.ownChanges()
  for (const way of ways) {
    await expect(open.app.submit(way)).rejects.toThrow(reason)
    await expect(open.app.simulate(way)).rejects.toThrow(reason)
  }
  await expect(open.app.session.bindTopic({ topic: 'box', module: made.ref })).rejects.toThrow(reason)
  expect(open.app.session.pendingCount).toBe(0)
  expect(open.app.session.ownChanges()).toEqual(before)
  expect(await box(open.app)).toBeNull()
  expect(open.heard(made.all, SECRET)).toEqual([])
  const p = await boxPage(), away = 'a7'.repeat(32), partly = await p.app.cas.put(utf8('a list'), [away], 'private')
  for (const root of [away, partly]) {
    await expect(p.app.submit({ updates: [{ topic: 'box', input: { args: ['tool', 'echo'] } }], content: [root] })).rejects.toThrow(`CONTENT_MISSING:${away}`)
  }
  await expect(p.app.simulate({ updates: [{ topic: 'box', input: { args: ['tool', 'echo'] } }], content: [away] })).rejects.toThrow(`CONTENT_MISSING:${away}`)
  await expect(p.app.session.bindTopic({ topic: 'box', module: casRef(away) })).rejects.toThrow(`CONTENT_MISSING:${away}`)
  expect(p.app.session.pendingCount).toBe(0)
  expect(p.heard([away, partly])).toEqual([])
})

it('a program and a descriptor made for a private page run for its members, also for one who comes after a change of keys', async () => {
  const p = await boxPage({ bound: false }), { app } = p, params = await bindings(app.cas, 'private')
  const roots = [params.module, ...params.config.derive.descriptors].map(ref => ref.slice('cas:sha256-'.length)), all = [...await app.cas.reachable(roots)]
  // The first state stands in the authority, which anybody may read
  await expect(app.session.bindTopic({ ...params, initialState: { tool: params.module } })).rejects.toThrow(`CONTENT_UNAVAILABLE:${roots[0]}`)
  expect(await app.session.bindTopic(params)).toMatchObject({ ok: true })
  await app.sync()
  expect(await say(p, app, { args: ['tool', 'echo', 'one'] })).toMatchObject({ outcome: 'accepted' })
  await p.settle(p.a, app)
  await p.rotate(2, p.a, app)
  // The same program is the same binding, whoever names it so
  expect(await app.session.bindTopic(params)).toMatchObject({ ok: true, submitted: false })
  const [again] = await app.session.bindTopics([params])
  expect(again).toMatchObject({ ok: true, submitted: false })
  const later = await p.join(2)
  await caught(later)
  expect(await box(later)).toMatchObject({ out: 'one\n' })
  expect(await say(p, later, { args: ['tool', 'echo', 'two'] })).toMatchObject({ outcome: 'accepted' })
  await p.settle(later, app)
  expect(await box(app)).toMatchObject({ out: 'two\n' })
  // Whoever asks what is bound finds what they bound
  for (const each of [app, later]) expect(each.session.bindings().find(b => b.topics.includes('box'))).toMatchObject({ module: params.module, config: params.config })
  for (const each of [app, later]) expect(await openHere(each, all)).toBe(0)
  expect(p.heard(all, 'chronolog:derive')).toEqual([])
})

it('a binding that says the plain name of private content is refused at once, and one of public content binds as before', async () => {
  const p = await boxPage({ bound: false }), { app } = p, bind = ({ topic, ...params }: Awaited<ReturnType<typeof bindings>>) => ({ relation: 'bind' as const, topics: [topic], exportName: 'default', imports: {}, builtins: {}, initialState: null, ...params })
  const params = await bindings(app.cas, 'private'), all = [...await app.cas.reachable([params.module, ...params.config.derive.descriptors].map(ref => ref.slice('cas:sha256-'.length)))]
  const refused = { code: 'CONTENT_PRIVATE', message: expect.stringMatching(/^CONTENT_PRIVATE:[0-9a-f]{64}: .*`bindTopic`/u) as string }, before = app.session.ownChanges()
  await expect(app.session.submitAuthority([bind(params)])).rejects.toMatchObject(refused)
  await expect(app.session.submitAuthorityAs(p.owner, [bind(params)])).rejects.toMatchObject(refused)
  expect(app.session.pendingCount).toBe(0)
  expect(app.session.ownChanges()).toEqual(before)
  expect(await app.session.bindTopic(params)).toMatchObject({ ok: true })
  await p.settle(app)
  // Another device knows them by what it opened, and once that is gone by the copies
  const later = await p.join()
  await caught(later)
  await expect(later.session.submitAuthority([bind({ ...params, topic: 'box2' })])).rejects.toMatchObject(refused)
  await later.cas.deleteNodes(all, 'private')
  await expect(later.session.submitAuthority([bind({ ...params, topic: 'box2' })])).rejects.toMatchObject(refused)
  expect(p.heard(all, 'chronolog:derive')).toEqual([])
  const open = await boxPage({ bound: false }), shown = await bindings(open.app.cas, 'public')
  await open.app.session.publishContent([shown.module, ...shown.config.derive.descriptors].map(ref => ref.slice('cas:sha256-'.length)))
  expect(await open.app.session.submitAuthority([bind(shown)])).toMatchObject({ ok: true })
  await open.app.sync()
  expect(await say(open, open.app, { args: ['tool', 'echo', 'one'] })).toMatchObject({ outcome: 'accepted' })
})

it.each(['public', 'private'])('public content that names private content is refused where a %s domain names it, and goes out once all below it is public', async label => {
  const p = await boxPage({ open: label === 'public' }), { app } = p, leaf = await app.cas.put(utf8(SECRET), [], 'private')
  const middle = await app.cas.put(utf8('some of it'), [leaf, await app.cas.put(utf8('for anyone'), [], 'public')], 'public'), top = await app.cas.put(utf8('all of it'), [middle], 'public')
  const input = { args: ['tool', 'echo', 'one'] }, reason = new RegExp(`^CONTENT_UNAVAILABLE:${leaf}: .* and public content names it$`, 'u'), before = app.session.ownChanges()
  for (const root of [top, middle]) await expect(app.submit({ updates: [{ topic: 'box', input }], content: [root] })).rejects.toThrow(reason)
  if (label === 'public') await expect(app.simulate({ updates: [{ topic: 'box', input }], content: [top] })).rejects.toThrow(reason)
  await expect(app.session.bindTopic({ topic: 'box', module: casRef(top) })).rejects.toThrow(reason)
  expect(app.session.pendingCount).toBe(0)
  expect(app.session.ownChanges()).toEqual(before)
  expect(p.heard([top, middle, leaf], SECRET)).toEqual([])
  if (label === 'private') return
  await app.cas.put(utf8(SECRET), [], 'public')
  expect(await say(p, app, input, [top])).toMatchObject({ outcome: 'accepted' })
  await p.settle(app)
  expect(app.session.pendingCount).toBe(0)
  expect(p.heard([top])).not.toEqual([])
})

it('a large public tree is looked through once, and never where the log names it already', async () => {
  const p = await boxPage({ open: true }), { app } = p, store = new MemoryBytesStore(), input = { args: ['tool', 'echo', 'one'] }
  const open = async () => {
    const device = await LogApplicationSession.open({ genesis: p.genesis, identity: p.member, host: p.host, store, syncIntervalMs: 0, now: () => p.clock.t, derive: EXECUTE })
    onTestFinished(() => device.close())
    await device.sync()
    await caught(device)
    return device
  }
  const first = await open(), files = await Promise.all(Array.from({ length: 1_000 }, (_, i) => first.cas.put(utf8(`{"file":${i}}`), [], 'public')))
  const lists = await Promise.all(Array.from({ length: 10 }, (_, i) => first.cas.put(utf8(`list ${i}`), files.slice(i * 100, i * 100 + 100), 'public'))), top = await first.cas.put(utf8('all lists'), lists, 'public')
  /** How many of the files a write that names all of them reads before it is made. They are JSON, which may name content: other files need no reading at all. */
  const reads = async (device: LogApplicationSession) => {
    const get = vi.spyOn(device.cas, 'getMany')
    p.clock.t += 1_000
    const op = await device.submit({ updates: [{ topic: 'box', command: 'do', input }], content: [top] }), read = new Set(get.mock.calls.flatMap(([hashes]) => hashes))
    get.mockRestore()
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
    return files.filter(hash => read.has(hash)).length
  }
  expect(await reads(first)).toBe(1_000)
  expect(await reads(first)).toBe(0)
  await p.settle(first, app)
  await first.close()
  expect(await reads(await open())).toBeLessThan(600)
})

it('a private program that is gone from the device is asked for by its copy alone, and opened again', async () => {
  const p = await boxPage({ bound: false }), { app, service } = p, params = await bindings(app.cas, 'private'), plain = params.module.slice('cas:sha256-'.length)
  const all = [...await app.cas.reachable([params.module, ...params.config.derive.descriptors].map(ref => ref.slice('cas:sha256-'.length)))]
  expect(await app.session.bindTopic(params)).toMatchObject({ ok: true })
  await app.sync()
  await say(p, app, { args: ['tool', 'echo', 'one'] })
  await p.settle(p.a, app)
  const later = await p.join()
  await caught(later)
  expect(await box(later)).toMatchObject({ out: 'one\n' })
  const copy = [...later.session.authority!.bindings(Number.MAX_SAFE_INTEGER).values()].find(b => b.topics.includes('box'))!.module.slice('cas:sha256-'.length)
  await later.cas.deleteNodes([plain], 'private')
  await later.cas.deleteNodes([copy], 'public')
  expect([await later.cas.ensureLoaded(plain), await later.cas.ensureLoaded(copy)]).toEqual([false, false])
  // Another topic with this program needs it once more. First the service hasn't the copy either: a trial says so, and a write waits
  const content = vi.spyOn(service, 'getContent').mockImplementation((_, hashes) => Promise.resolve({ nodes: [], absent: hashes }))
  const asked = () => new Set(content.mock.calls.flatMap(([, hashes]) => hashes)), updates = [{ topic: 'box2', command: 'do', input: { args: ['tool', 'echo', 'two'] } }]
  expect(await app.session.bindTopic({ ...params, topic: 'box2' })).toMatchObject({ ok: true })
  await later.sync()
  await expect(later.simulate({ updates })).rejects.toThrow(`CAS_MISSING_NODE: ${copy}`)
  p.clock.t += 1_000
  const waiting = await later.submit({ updates })
  expect(asked()).toEqual(new Set([copy]))
  content.mockRestore()
  await later.sync()
  await caught(later)
  expect(await waiting.materialized()).toMatchObject({ outcome: 'accepted' })
  expect(await later.query('box2', null)).toMatchObject({ out: 'two\n' })
  expect(await later.cas.getRaw(plain, 'private')).not.toBeNull()
  expect(p.heard(all, 'chronolog:derive')).toEqual([])
})

it('a checkpoint names the copies of a private program, and a new device gets them with the first answer', async () => {
  const p = await boxPage({ bound: false }), { app, service } = p, params = await bindings(app.cas, 'private')
  const roots = [params.module, ...params.config.derive.descriptors].map(ref => ref.slice('cas:sha256-'.length)), all = [...await app.cas.reachable(roots)]
  expect(await app.session.bindTopic(params)).toMatchObject({ ok: true })
  await app.sync()
  expect(await say(p, app, { args: ['tool', 'echo', SECRET] })).toMatchObject({ outcome: 'accepted' })
  await p.settle(p.a, app)
  expect(await app.publishCheckpoint('/')).toHaveLength(1)
  const { programs = [], first = [] } = (await service.getLatestCheckpoint(p.genesis.logId, '/', app.session.reader('/')))!.bundle!
  // What the binding says to anybody is the copies' names, and those stand here too
  const { module, config } = [...app.session.authority!.bindings(Number.MAX_SAFE_INTEGER).values()].find(b => b.topics.includes('box'))!
  const bound = new Set(JSON.stringify([module, config]).match(/[0-9a-f]{64}/gu)), copies = programs.filter(hash => bound.has(hash))
  expect(copies.length).toBeGreaterThanOrEqual(roots.length)
  expect(first.length).toBeGreaterThan(0)
  expect([...programs, ...first].filter(hash => all.includes(hash))).toEqual([])
  const boot = vi.spyOn(service, 'boot'), content = vi.spyOn(service, 'getContent'), later = await p.join()
  await caught(later)
  expect(later.session.checkpointBaseOf('/')).toBeDefined()
  expect(await box(later)).toMatchObject({ out: `${SECRET}\n` })
  const came = (await Promise.all(boot.mock.results.map(({ value }) => value as ReturnType<typeof service.boot>))).flatMap(answer => answer.content.map(node => node.hash))
  // All but the standard programs, which the device takes from its build
  const standard = new Set(Object.values(STANDARD_PROGRAMS).map(({ ref }) => ref.slice('cas:sha256-'.length)))
  expect(came).toEqual(expect.arrayContaining([...programs, ...first].filter(hash => !standard.has(hash))))
  expect(content.mock.calls.flatMap(([, hashes]) => hashes).filter(hash => programs.includes(hash) || first.includes(hash))).toEqual([])
  expect(p.heard(all, SECRET, 'chronolog:derive')).toEqual([])
})

it('a package of many files goes out and comes in with a few requests', async () => {
  const COUNT = 1_500, files = Object.fromEntries(Array.from({ length: COUNT }, (_, i) => [`share/f${i}`, `${SECRET} ${i}`])), p = await boxPage()
  // A service that gives a whole tree in one answer, as the one that pages have
  const handle = createLogServiceHandler({ call: async (method, args) => (p.service[method] as (...a: unknown[]) => unknown).apply(p.service, [...args]) })
  const wire = connectLogService('https://example.test/log', { signals: false, fetch: async (input, init) => (await handle(new Request(input, init)))! })
  let asked = 0
  const host = new Proxy(p.host, { get: (of, name) => {
    const call = name === 'fetchBlob' ? wire.fetchBlob : Reflect.get(of, name, of) as unknown
    return typeof call !== 'function' ? call : (...args: unknown[]) => { if (['putContent', 'holdsContent', 'getContent', 'fetchBlob'].includes(String(name))) asked++; return (call as (...args: unknown[]) => unknown).apply(of, args) }
  } })
  const count = () => { const n = asked; asked = 0; return n }
  const app = await p.open(p.owner, 1, EXECUTE, {}, host), made = await secret(app.cas, 'private', files)
  count()
  await say(p, app, { install: made.ref }, [made.hash])
  await p.settle(app)
  // As many as four thousand nodes go in one request
  expect(count()).toBeLessThanOrEqual(6)
  const member = await p.open(p.member, 1, EXECUTE, {}, host)
  await caught(member)
  expect(await box(member)).toMatchObject({ tool: made.ref })
  expect(count()).toBeLessThanOrEqual(16)
  expect(await app.publishCheckpoint('/')).not.toBeNull()
  const other = await p.open(p.member, 1, EXECUTE, {}, host)
  await caught(other)
  count()
  await other.session.fetchContent([made.hash])
  expect(count()).toBeLessThanOrEqual(8)
  expect(decodeCasNode((await other.cas.getRaw(made.hash, 'private'))!).links.length).toBeGreaterThanOrEqual(COUNT)
  for (const hash of made.all) expect(await other.cas.getRaw(hash, 'private')).not.toBeNull()
  expect(p.heard(made.all.slice(0, 50), SECRET)).toEqual([])
}, 120_000)
