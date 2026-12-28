/** The log and a branch of it are the same kind of place for whoever reads and writes there (`LogPlace`). */
import { expect, it, type TestContext } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore, putPackageDag } from '@chronolog/records'
import type { LogPlace } from './log-branch.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

const LIST = `export default {
  reduce(state, tx) {
    const items = state?.items ?? [];
    if (tx.intent === 'last') return { ok: true, keep: true, result: items.at(-1) ?? null };
    return { ok: true, state: { items: [...items, tx.payload] } };
  },
  query(state) { return state?.items ?? []; },
}`

async function opened(context: TestContext) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, creatorAccountId: 'owner' })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  context.onTestFinished(() => app.close())
  await app.sync()
  const { ref } = await putPackageDag(app.cas, { name: 'test/list', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': LIST }, exports: { '.': 'index.mjs' } }, 'public')
  for (const topic of ['a', 'b']) expect((await app.session.bindTopic({ topic, module: ref, imports: {} })).ok).toBe(true)
  await app.sync()
  const { port1, port2 } = new MessageChannel(), sent: { value?: { states?: Record<string, unknown> } }[] = []
  const post = port1.postMessage.bind(port1)
  port1.postMessage = (data: unknown) => { sent.push(data as typeof sent[number]); post(data) }
  const stop = serveLogApplication(app, port1), remote = await connectLogApplication(port2)
  context.onTestFinished(() => { remote.close(); stop(); port1.close(); port2.close() })
  /** The topics whose states the last view brought to the client. */
  const brought = () => Object.keys(sent.filter(message => message.value?.states !== undefined).at(-1)!.value!.states!)
  return { app, remote, brought }
}
const add = (topic: string, input: string) => ({ updates: [{ topic, command: 'add', input }] })

it('the log and a branch, here and through a port, read, try and write alike', async context => {
  const { app, remote } = await opened(context)
  const places: readonly LogPlace[] = [app, await app.branch({ follow: false }), remote, await remote.branch({ follow: false })]
  for (const [at, place] of places.entries()) {
    const before = await place.query<string[]>('a')
    expect((await place.simulate(add('a', 'tried'))).states).toEqual({})
    expect((await place.simulate({ ...add('a', 'tried'), states: ['a', 'b'] })).states).toMatchObject({ a: { items: [...before, 'tried'] } })
    expect(await place.query('a')).toEqual(before)
    const view = await place.readView()
    expect(await place.submit(add('a', 'kept'))).toMatchObject({ stored: true })
    await expect.poll(() => place.query('a')).toEqual([...before, 'kept'])
    // What was read together stays together
    expect([view.topic<{ items: string[] }>('a')?.items ?? [], await view.query('a')]).toEqual([before, before])
    // On a branch it never leaves an entry; the log sends it all the same if it takes long, as it may on a busy machine
    if (at % 2 === 1) expect(await place.submit({ updates: [{ topic: 'a', command: 'last', input: null }], mayOnlyRead: true })).toMatchObject({ stored: false, outcomes: [{ outcome: 'accepted', result: 'kept' }] })
    const after = await place.readView()
    expect(after.topicSource('a')!.stateRoot).not.toBe(view.topicSource('a')!.stateRoot)
    expect(after.topicSource('b')!.stateRoot).toBe(view.topicSource('b')!.stateRoot)
    expect(after.stateRoot).not.toBe(view.stateRoot)
    view.release()
    expect(() => view.topic('a')).toThrow('READ_VIEW_RELEASED')
  }
}, 60_000)

it('a view of a branch brings a client only the topics that changed since its last one', async context => {
  const { remote, brought } = await opened(context), branch = await remote.branch({ follow: false })
  await branch.submit(add('a', 'one'))
  await branch.submit(add('b', 'two'))
  const first = await branch.readView()
  expect(brought()).toEqual(['a', 'b'])
  await branch.submit(add('b', 'three'))
  const second = await branch.readView()
  expect(brought()).toEqual(['b'])
  expect([second.topic('a'), second.topic('b')]).toEqual([{ items: ['one'] }, { items: ['two', 'three'] }])
  expect(first.topic('b')).toEqual({ items: ['two'] })
  // The log never had any of it
  expect(await remote.query('a')).toEqual([])
  // Another branch has views of its own
  const other = await remote.branch({ follow: false })
  expect((await other.readView()).topic<{ items?: string[] } | null>('a')?.items ?? []).toEqual([])
  await branch.reset()
  expect((await branch.readView()).topic<{ items?: string[] } | null>('b')?.items ?? []).toEqual([])
}, 60_000)

it('content put on a local branch stays there until it is published', async context => {
  const { app } = await opened(context), branch = await app.branch({ follow: false }), bytes = utf8('only here')
  const ref = await branch.content.put(bytes)
  expect(await branch.content.get(ref)).toEqual(bytes)
  expect(await branch.content.get(ref, { offset: 5 })).toEqual(utf8('here'))
  expect(await branch.content.has(ref)).toBe(true)
  expect([await app.content.has(ref), await app.content.get(ref, { localOnly: true })]).toEqual([false, null])
  await branch.submit({ updates: [{ topic: 'a', command: 'add', input: ref }] })
  await branch.publish()
  expect(await app.content.get(ref)).toEqual(bytes)
}, 60_000)
