/** What a device wrote without a host goes to it in one request (`publishTogether`), whole or not at all. */
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { GROUP, LIST, PATIENCE_MS, pageWithHosts } from './hosts.fixture.js'
import { LogApplicationSession, type OpenLogApplicationOptions } from './log-application.js'
import { buildLogGenesis, createLogIdentity, groupEpoch, type LogPrincipalIdentity, type LogServiceApi } from './log-session.js'
import { connectLogService } from './log-service.js'
import { SessionPublishing } from './log-session-publishing.js'

const SOON = { timeout: 20_000, interval: 25 }, WRITES = new Set(['openLog', 'submitEntries', 'submitTogether', 'putContent', 'storeLockboxes'])

/** A page that no host has yet, held open by Ann. `over`: what her host's calls do instead. */
async function begun(over: (api: LogServiceApi) => Partial<LogServiceApi> = () => ({})) {
  const p = await pageWithHosts(['one']), one = p.hosts[0]!, { clock, now } = p
  const { voterId, issuerPublicKeyHex } = one.service.service.info(), key = new Uint8Array(32).fill(9), ann = createLogIdentity()
  const { genesis, entries } = buildLogGenesis({
    creator: ann, createdAtMs: clock.t, initialGroups: [groupEpoch(GROUP, key)], settings: { b: { readers: { group: GROUP } } },
  }, { voterId, issuerPublicKeyHex })
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore(), options: Partial<OpenLogApplicationOptions> = {}) => {
    const api = p.reach(one.listed.address), host = identity === ann ? Object.assign(api, over({ ...api })) : api
    const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, now, hosts: { patienceMs: PATIENCE_MS }, ...options })
    onTestFinished(() => app.close())
    return app
  }
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store }), module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
  const app = await open(ann, store, { begins: entries, deferSync: true })
  app.setOnline(false)
  app.session.setGroupKey(GROUP, key)
  /** Two topics with a program, a write to each, and a member. */
  const make = async (member: LogPrincipalIdentity) => {
    for (const topic of ['a', 'b']) expect(await app.session.bindTopic({ topic, module, initialState: [] })).toMatchObject({ ok: true })
    await app.write('a', 'add', 'one'); await app.write('b', 'add', 'secret')
    await app.admit({ key: member.id, gives: [{ may: ['role:writer'] }] })
    one.calls.length = 0
  }
  const sent = () => one.calls.filter(call => WRITES.has(call))
  const reads = async (identity: LogPrincipalIdentity) => { const reader = await open(identity); await reader.sync(); return [reader.topic('a'), reader.topic('b')] }
  return { one, clock, ann, app, store, open, make, sent, reads, module, key }
}

it('a new log is opened with all that was written to it, in one request', async () => {
  const p = await begun(), ben = createLogIdentity()
  await p.make(ben)
  const more = await p.app.cas.put(utf8('named by nobody yet'), [], 'public')
  p.app.session.setOnline(true)
  expect(await p.app.session.publishTogether({ content: [more] })).toBeGreaterThan(4)
  expect(p.sent()).toEqual(['openLog'])
  expect([p.app.session.pendingCount, p.app.topic('a'), p.app.topic('b')]).toEqual([0, ['one'], ['secret']])
  expect((await p.one.service.service.holdsContent(p.app.session.logId, [more])).held).toEqual([more])
  // The log goes on from there, for her and for others
  p.app.setOnline(true)
  await p.app.write('a', 'add', 'two')
  await p.app.sync()
  expect(p.one.calls.filter(call => call === 'openLog')).toHaveLength(1)
  await expect.poll(() => p.reads(ben), SOON).toEqual([['one', 'two'], ['secret']])
}, 60_000)

it('a log that a host has gets what was written without it in one request', async () => {
  const p = await begun(), ben = createLogIdentity(), cat = createLogIdentity()
  await p.make(ben)
  p.app.setOnline(true)
  await p.app.sync()
  p.app.setOnline(false)
  expect(await p.app.session.bindTopic({ topic: 'c', module: p.module, initialState: [] })).toMatchObject({ ok: true })
  await p.app.write('c', 'add', 'new'); await p.app.write('a', 'add', 'two')
  await p.app.admit({ key: cat.id, gives: [{ may: ['role:writer'] }] })
  p.one.calls.length = 0
  p.app.session.setOnline(true)
  expect(await p.app.session.publishTogether()).toBeGreaterThan(2)
  expect(p.sent().filter(call => call !== 'storeLockboxes')).toEqual(['submitTogether'])
  expect(p.app.session.pendingCount).toBe(0)
  const cats = await p.open(cat)
  await expect.poll(async () => { await cats.sync(); return [cats.topic('a'), cats.topic('c')] }, SOON).toEqual([['one', 'two'], ['new']])
}, 60_000)

it('what the host refuses together goes by itself, and nothing is lost', async () => {
  let refused = 0
  const refuse = (): never => { refused++; throw new Error('FORBIDDEN: not all of it at once') }
  const p = await begun(api => ({
    openLog: async params => (params.entries?.length ?? 0) > 1 ? refuse() : api.openLog(params),
    submitTogether: async () => refuse(),
  })), ben = createLogIdentity()
  await p.make(ben)
  p.app.session.setOnline(true)
  expect(await p.app.session.publishTogether()).toBe(0)
  expect(p.app.session.pendingCount).toBeGreaterThan(0)
  expect(refused).toBe(1)
  p.app.setOnline(true)
  await expect.poll(async () => { await p.app.sync(); return p.app.session.pendingCount }, SOON).toBe(0)
  await expect.poll(() => p.reads(ben), SOON).toEqual([['one'], ['secret']])
}, 60_000)

it('a log whose opening was taken but not answered goes on after a reload, with each write there once', async () => {
  let lose = true
  const p = await begun(api => ({ openLog: async params => { const out = await api.openLog(params); if (lose) throw new TypeError('fetch failed'); return out } })), ben = createLogIdentity()
  await p.make(ben)
  p.app.session.setOnline(true)
  await expect(p.app.session.publishTogether()).rejects.toThrow('fetch failed')
  expect(p.app.session.pendingCount).toBeGreaterThan(0)
  await p.app.close()
  lose = false
  const again = await p.open(p.ann, p.store)
  await expect.poll(async () => { await again.sync().catch(() => undefined); return again.session.pendingCount }, SOON).toBe(0)
  expect([again.topic('a'), again.topic('b')]).toEqual([['one'], ['secret']])
  await expect.poll(() => p.reads(ben), SOON).toEqual([['one'], ['secret']])
  expect(p.one.calls.filter(call => call === 'openLog').length).toBeLessThanOrEqual(2)
}, 60_000)

it('changes whose time others may have closed do not go together', async () => {
  const p = await begun(), ben = createLogIdentity()
  await p.make(ben)
  p.app.setOnline(true)
  await p.app.sync()
  p.app.setOnline(false)
  expect(await p.app.session.bindTopic({ topic: 'c', module: p.module, initialState: [] })).toMatchObject({ ok: true })
  await p.app.write('c', 'add', 'late')
  p.clock.t += 10 * 60_000
  p.one.calls.length = 0
  p.app.session.setOnline(true)
  expect(await p.app.session.publishTogether()).toBe(0)
  expect(p.sent()).toEqual([])
  p.app.setOnline(true)
  await expect.poll(async () => { await p.app.sync(); return [p.app.session.pendingCount, p.app.topic('c')] }, SOON).toEqual([0, ['late']])
}, 60_000)

it('a sync counts the writes that opened the log, once', async () => {
  const p = await begun(), ben = createLogIdentity()
  await p.make(ben)
  const { session } = p.app, syncs = vi.spyOn(session, 'syncWithHost')
  p.app.setOnline(true)
  await p.app.sync()
  await p.app.sync()
  // Beside it only a change that the page makes once it is there
  expect(p.sent().filter(call => call !== 'submitEntries')).toEqual(['openLog'])
  const counts = await Promise.all(syncs.mock.results.map(async ({ value }) => ((await value) as { readonly pushedCount: number }).pushedCount))
  expect([counts.reduce((sum, n) => sum + n, 0), session.pendingCount]).toEqual([2, 0])
}, 60_000)

it('a change can be taken back until the request is on its way, and not from then on', async () => {
  let meanwhile = async (): Promise<void> => undefined
  const p = await begun(api => ({ submitTogether: async (...given) => { await meanwhile(); return api.submitTogether(...given) } })), ben = createLogIdentity()
  await p.make(ben)
  p.app.setOnline(true)
  await p.app.sync()
  p.app.setOnline(false)
  const { session } = p.app, waiting = () => session.ownChanges().filter(change => change.state === 'here').map(({ id }) => id)
  for (const topic of ['c', 'd']) expect(await session.bindTopic({ topic, module: p.module, initialState: [] })).toMatchObject({ ok: true })
  const [first, second] = waiting()
  expect(await session.takeBackChange(first!)).toBe(true)
  await p.app.write('a', 'add', 'two')
  const back: boolean[] = []
  meanwhile = async () => { back.push(await session.takeBackChange(second!)) }
  session.setOnline(true)
  expect(await session.publishTogether()).toBeGreaterThan(1)
  expect(back).toEqual([false])
  expect(session.authority!.latest().registers.bindings.has('d')).toBe(true)
}, 60_000)

/** The id of the write of `topic` that carried `input`. */
const written = async (app: LogApplicationSession, topic: string, input: string): Promise<string> =>
  (await app.history({ topics: [topic], limit: 32 })).commands.find(one => one.parts.some(part => part.input === input))!.factId

/** `length` bytes that don't compress. */
function noise(length: number, seed: number): Uint8Array {
  let x = seed + 1
  return Uint8Array.from({ length }, () => { x = (Math.imul(x, 1664525) + 1013904223) >>> 0; return x >>> 24 })
}

/** A page that its host has, with `over` of Ann's calls, and no connection from here on. */
async function hosted(over: Parameters<typeof begun>[0] = () => ({})) {
  const p = await begun(over), ben = createLogIdentity()
  await p.make(ben)
  p.app.setOnline(true)
  await p.app.sync()
  p.app.setOnline(false)
  /** A change that names content the host lacks. */
  const bindNew = async (topic: string) => {
    const module = `cas:sha256-${await p.app.cas.put(utf8(`${LIST}\n// ${topic}`), [], 'public')}`
    expect(await p.app.session.bindTopic({ topic, module, initialState: [] })).toMatchObject({ ok: true })
  }
  const changes = () => p.app.session.ownChanges().filter(change => change.state === 'here').map(({ id }) => id)
  /** Content of a write of `a` that is too large to go inside a request, so that it is uploaded by itself. */
  const writeLarge = async (input: string): Promise<string> => {
    const leaves: string[] = []
    for (let i = 0; i < 12; i++) leaves.push(await p.app.cas.put(noise(256 * 1024, i), [], 'public'))
    const content = await p.app.cas.put(utf8(input), leaves, 'public')
    await p.app.submit({ updates: [{ topic: 'a', command: 'add', input }], content: [content] })
    return content
  }
  return { ...p, ben, bindNew, changes, writeLarge }
}

/** Run `before` ahead of every upload of content by any session, until the test is over. */
function onPublish(before: (roots: readonly string[]) => void | Promise<void>) {
  const publish = Reflect.get(SessionPublishing.prototype, 'publishContent')
  const spy = vi.spyOn(SessionPublishing.prototype, 'publishContent').mockImplementation(async function (this: SessionPublishing, roots) { await before(roots); return publish.call(this, roots) })
  onTestFinished(() => { spy.mockRestore() })
  return spy
}

it('a write taken back while the content goes out is not sent with the rest', async () => {
  let onItsWay = async (): Promise<void> => undefined
  const p = await hosted(api => ({ submitTogether: async (...given) => { await onItsWay(); return api.submitTogether(...given) } }))
  await p.bindNew('c')
  await p.app.write('a', 'add', 'gone'); await p.writeLarge('kept')
  const gone = await written(p.app, 'a', 'gone'), kept = await written(p.app, 'a', 'kept'), { session } = p.app
  const back: boolean[] = []
  onPublish(async () => { if (back.length === 0) back.push(await session.takeBack(gone)) })
  // Once the request is on its way somebody may have it
  onItsWay = async () => { back.push(await session.takeBack(kept)) }
  session.setOnline(true)
  await session.publishTogether()
  p.app.setOnline(true)
  await p.app.sync()
  expect([back[0], back.slice(1).every(one => !one), session.pendingCount]).toEqual([true, true, 0])
  await expect.poll(() => p.reads(p.ben), SOON).toEqual([['one', 'kept'], ['secret']])
}, 60_000)

it('a write taken back while an earlier domain goes out is not sent after it', async () => {
  let meanwhile = async (): Promise<void> => undefined
  const p = await hosted(api => ({ submitEntries: async (...given) => { await meanwhile(); return api.submitEntries(...given) } }))
  await p.app.write('a', 'add', 'two'); await p.app.write('b', 'add', 'gone')
  const two = await written(p.app, 'a', 'two'), gone = await written(p.app, 'b', 'gone'), { session } = p.app, back: boolean[] = []
  meanwhile = async () => { meanwhile = async () => undefined; back.push(await session.takeBack(gone), await session.takeBack(two)) }
  session.setOnline(true)
  await session.publishPending()
  expect([back, session.pendingCount]).toEqual([[true, false], 0])
  await expect.poll(() => p.reads(p.ben), SOON).toEqual([['one', 'two'], ['secret']])
}, 60_000)

it.each([
  ['refused', new Error('CONTENT_UNAUTHORIZED: not this one')],
  ['not answered', new TypeError('fetch failed')],
])('content whose upload is %s does not keep the rest from going', async (how, failure) => {
  const p = await hosted(), cat = createLogIdentity(), { session } = p.app
  await p.app.admit({ key: cat.id, gives: [{ may: ['role:writer'] }] })
  await p.app.write('b', 'add', 'more')
  const content = await p.writeLarge('named')
  const upload = onPublish(roots => { if (roots.includes(content)) throw failure })
  session.setOnline(true)
  p.app.setOnline(true)
  if (how === 'refused') {
    expect(await session.publishTogether()).toBe(0)
    await p.app.sync()
    await expect.poll(() => p.reads(p.ben), SOON).toEqual([['one', 'named'], ['secret', 'more']])
    expect(p.app.members().map(member => member.principalHex)).toContain(cat.id)
  } else {
    // It may be there the next time: nothing goes before that
    await expect(session.publishTogether()).rejects.toThrow('fetch failed')
    upload.mockRestore()
    await expect.poll(async () => { await p.app.sync(); return session.pendingCount }, SOON).toBe(0)
    await expect.poll(() => p.reads(p.ben), SOON).toEqual([['one', 'named'], ['secret', 'more']])
  }
}, 60_000)

/** What the host does with what is handed in: takes it and loses the answer, says no, or takes it as it is. */
function handing(lost: Error = new TypeError('fetch failed')) {
  const host = { does: 'takes' as 'takes' | 'loses the answer' | 'refuses' }
  const over = (api: LogServiceApi): Partial<LogServiceApi> => ({
    submitTogether: async (...given) => {
      if (host.does === 'refuses') throw new Error('FORBIDDEN: not all of it at once')
      const out = await api.submitTogether(...given)
      if (host.does === 'loses the answer') throw lost
      return out
    },
    submitEntries: async (logId, params) => {
      if (host.does === 'refuses') return params.items.map(() => ({ ok: false, code: 'INGRESS_RATE_LIMITED', principalHex: '', bucket: 0n }))
      const out = await api.submitEntries(logId, params)
      if (host.does === 'loses the answer') throw lost
      return out
    },
  })
  return { host, over }
}

it.each([
  ['with a write, in one request', true, new TypeError('fetch failed')],
  ['with a write, in a request that timed out', true, new Error('LOG_SERVICE_TIMEOUT: submitTogether was silent for over 60000 ms')],
  ['by itself', false, new TypeError('fetch failed')],
])('a change that went %s is taken back only where the host refused it', async (_, joint, failure) => {
  const { host, over } = handing(failure), p = await hosted(over), cat = createLogIdentity(), dee = createLogIdentity(), { session } = p.app
  await p.app.admit({ key: cat.id, gives: [{ may: ['role:writer'] }] })
  if (joint) await p.app.write('a', 'add', 'two')
  const [refused] = p.changes()
  host.does = 'refuses'
  session.setOnline(true)
  await (joint ? session.publishTogether() : session.publishPending())
  expect(await session.takeBackChange(refused!)).toBe(true)
  session.setOnline(false)
  await p.app.admit({ key: dee.id, gives: [{ may: ['role:writer'] }] })
  if (joint) await p.app.write('a', 'add', 'three')
  const [lost] = p.changes()
  host.does = 'loses the answer'
  session.setOnline(true)
  await expect(joint ? session.publishTogether() : session.publishPending()).rejects.toThrow(failure.message)
  expect(await session.takeBackChange(lost!)).toBe(false)
  await p.app.close()
  host.does = 'takes'
  const again = await p.open(p.ann, p.store)
  expect(await again.session.takeBackChange(lost!)).toBe(false)
  await expect.poll(async () => { await again.sync(); return again.session.pendingCount }, SOON).toBe(0)
  expect(again.members().map(member => member.principalHex)).toContain(dee.id)
  expect(again.members().map(member => member.principalHex)).not.toContain(cat.id)
}, 60_000)

it('a change made while the host is known not to answer can still be taken back', async () => {
  let away = false
  const fail = async <T>(call: () => Promise<T>): Promise<T> => { if (away) throw new TypeError('fetch failed'); return call() }
  const p = await hosted(api => ({ submitTogether: (...given) => fail(() => api.submitTogether(...given)), submitEntries: (...given) => fail(() => api.submitEntries(...given)), pullAfter: (...given) => fail(() => api.pullAfter(...given)) }))
  const cat = createLogIdentity(), dee = createLogIdentity(), { session } = p.app
  away = true
  p.app.setOnline(true)
  await p.app.admit({ key: cat.id, gives: [{ may: ['role:writer'] }] })
  const [first] = p.changes()
  await p.app.admit({ key: dee.id, gives: [{ may: ['role:writer'] }] })
  const [, second] = p.changes()
  // Nor do they go together while it doesn't
  await p.app.write('a', 'add', 'two')
  const two = await written(p.app, 'a', 'two')
  await expect(session.publishTogether()).rejects.toThrow('fetch failed')
  // The first was on its way when nobody knew
  expect([await session.takeBack(two), await session.takeBackChange(second!), await session.takeBackChange(first!)]).toEqual([true, true, false])
}, 60_000)

it('a change taken back while an earlier one goes out is not sent after it', async () => {
  let meanwhile = async (): Promise<void> => undefined
  const p = await hosted(api => ({
    submitTogether: async () => { throw new Error('FORBIDDEN: not all of it at once') },
    submitEntries: async (...given) => { await meanwhile(); return api.submitEntries(...given) },
  })), cat = createLogIdentity(), dee = createLogIdentity(), { session } = p.app
  await p.app.admit({ key: cat.id, gives: [{ may: ['role:writer'] }] })
  await p.app.admit({ key: dee.id, gives: [{ may: ['role:writer'] }] })
  const [, second] = p.changes(), back: boolean[] = []
  meanwhile = async () => { meanwhile = async () => undefined; back.push(await session.takeBackChange(second!)) }
  session.setOnline(true)
  expect((await session.publishPending()).rejected).toEqual([])
  p.app.setOnline(true)
  await p.app.sync()
  expect([back, session.pendingCount]).toEqual([[true], 0])
  expect(p.app.members().map(member => member.principalHex)).toContain(cat.id)
  expect(p.app.members().map(member => member.principalHex)).not.toContain(dee.id)
}, 60_000)

it.each(['takes', 'refuses'])('a time asked to be closed while a write waits is asked for once the host has it: it %s the joint request', async does => {
  let taken = false
  const asked: { domain: string; after: boolean }[] = []
  const p = await hosted(api => ({
    submitTogether: async (...given) => { if (does === 'refuses') throw new Error('FORBIDDEN: not all of it at once'); const out = await api.submitTogether(...given); taken = true; return out },
    submitEntries: async (...given) => { const out = await api.submitEntries(...given); if (given[1].domain === '/') taken = true; return out },
    askClosing: async (logId, request) => { asked.push({ domain: request.body.domain, after: taken }); return api.askClosing(logId, request) },
  })), { session } = p.app
  await p.bindNew('c')
  await p.app.write('a', 'add', 'two')
  const two = await written(p.app, 'a', 'two')
  session.askClosing('a', two)
  expect(asked).toEqual([])
  session.setOnline(true)
  await session.publishTogether()
  // Not before the write is there: a time closed without it would shut it out
  expect(asked.length).toBe(does === 'takes' ? 1 : 0)
  await session.publishPending()
  expect(asked).toEqual([{ domain: session.domainOf('a'), after: true }])
}, 60_000)

it.each([
  ['refuses', new Error('CONTENT_UNAUTHORIZED: not from this device')],
  ['does not answer', new TypeError('fetch failed')],
  ['is too busy for', Object.assign(new Error('LOG_SERVICE_RATE_LIMITED: 429'), { status: 429 })],
  ['is not heard about from a proxy, which answers for', Object.assign(new Error('CONTENT_UNAUTHORIZED: upstream'), { status: 502 })],
])('a change whose content the host %s does not hold back what a later sync could give', async (how, failure) => {
  let failing = false
  const fail = async <T>(call: () => Promise<T>): Promise<T> => { if (failing) throw failure; return call() }
  // Not all of it in one request, so that the change goes by itself
  const p = await hosted(api => ({
    submitTogether: async () => { throw new Error('FORBIDDEN: not all of it at once') },
    putContent: (...given) => fail(() => api.putContent(...given)),
  })), cat = createLogIdentity(), { session } = p.app
  const bens = await p.open(p.ben)
  await bens.sync()
  await bens.write('a', 'add', 'bens')
  await bens.sync()
  await p.bindNew('c')
  await p.app.admit({ key: cat.id, gives: [{ may: ['role:writer'] }] })
  await p.app.write('a', 'add', 'two')
  const [bind] = p.changes()
  failing = true
  session.setOnline(true)
  p.app.setOnline(true)
  if (how === 'refuses') {
    expect((await session.publishPending()).rejected).toMatchObject([{ factId: bind, code: 'CONTENT_UNAUTHORIZED' }])
    await p.app.sync()
    expect([p.changes(), p.app.topic('a')]).toEqual([[bind], expect.arrayContaining(['one', 'bens', 'two'])])
    await expect.poll(async () => { await bens.sync(); return [bens.topic('a'), bens.members().some(member => member.principalHex === cat.id)] }, SOON)
      .toEqual([expect.arrayContaining(['one', 'bens', 'two']), true])
  } else {
    await expect(session.publishPending()).rejects.toThrow(failure.message)
    expect(p.changes()).toHaveLength(2)
  }
  failing = false
  await expect.poll(async () => { await p.app.sync(); return session.pendingCount }, SOON).toBe(0)
  expect(session.authority!.latest().registers.bindings.has('c')).toBe(true)
}, 60_000)

/** The error a client has for an answer of `status` with `body` as JSON, as something in front of a service gives it. */
async function answered(status: number, body: unknown): Promise<Error> {
  const client = connectLogService('https://proxy.test/log', { signals: false, fetch: async () => new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } }) })
  return client.holdsContent('a'.repeat(64), []).then(() => { throw new Error('answered') }, (err: Error) => err)
}

it.each([
  [502, { error: 'upstream timed out' }, 'the service may have'],
  [504, { error: { code: 'GATEWAY_TIMEOUT', message: 'the origin did not answer' } }, 'the service may have'],
  [503, {}, 'the service may have'],
  [408, { error: 'the request took too long' }, 'the service may have'],
  [400, { error: 'FORBIDDEN: not all of it at once' }, 'nobody has'],
])('a joint request answered %i %o leaves a change that %s', async (status, body, who) => {
  const failure = await answered(status, body), refused = who === 'nobody has'
  const p = await hosted(api => ({ submitTogether: async (...given) => { if (!refused) await api.submitTogether(...given); throw failure } })), cat = createLogIdentity(), { session } = p.app
  await p.app.admit({ key: cat.id, gives: [{ may: ['role:writer'] }] })
  await p.app.write('a', 'add', 'two')
  const [change] = p.changes()
  session.setOnline(true)
  if (refused) expect(await session.publishTogether()).toBe(0)
  else await expect(session.publishTogether()).rejects.toThrow(failure.message)
  expect(await session.takeBackChange(change!)).toBe(refused)
}, 60_000)
