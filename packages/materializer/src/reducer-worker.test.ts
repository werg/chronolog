import { utf8 } from '@chronolog/canonical'
import type { WhoMay } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, type TestContext } from 'vitest'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { createWorkerReducerHost, type FromWorker, type HostRead, type ReducerWorkerEndpoint } from './reducer-host.js'
import './reducer-host-local.js'
import { serveReducerWorker } from './reducer-worker.js'
import { mayAll } from './who-may.fixture.js'

/** A worker on this thread: every message is cloned as one between threads is. `reads` gets what it asks the session. */
function clonedWorker(reads: HostRead[]): ReducerWorkerEndpoint {
  let toHost: ((message: unknown) => void) | undefined, toWorker: ((message: unknown) => void) | undefined
  setTimeout(() => {
    serveReducerWorker({
      postMessage: message => {
        const copy = structuredClone(message) as FromWorker
        if (copy.t === 'read') reads.push(copy.read)
        setImmediate(() => toHost?.(copy))
      },
      onMessage: listener => { toWorker = listener },
    })
  }, 0)
  return {
    postMessage: message => { const copy = structuredClone(message); setImmediate(() => toWorker?.(copy)) },
    onMessage: listener => { toHost = listener },
    onError: () => undefined,
    terminate: () => undefined,
  }
}

const AUTHOR = 'p0', CIRCLE = `circle:${'c'.repeat(64)}:${'d'.repeat(32)}`
const people = (count: number): string[] => Array.from({ length: count }, (_, i) => `p${i}`)
const every = (nth: number, word: string) => Object.fromEntries(people(1_200).filter((_, i) => i % nth === 0).map(who => [who, [word]]))
/** Every second one binds at the topic that runs, every third one on the page. */
const HERE = mayAll(every(2, 'bind')), PAGE = mayAll(every(3, 'bind'))
const RIGHTS: WhoMay = {
  can: (who, word, at) => (at === 'page' ? PAGE : HERE).can(who, word, at),
  words: (who, at) => (at === 'page' ? PAGE : HERE).words(who, at),
  holders: (word, at) => (at === 'page' ? PAGE : HERE).holders(word, at),
  inCircle: (who, circle) => circle === CIRCLE && Number(who.slice(1)) % 5 === 0,
  via: (who, word, at) => (at === 'page' ? PAGE : HERE).via(who, word, at),
  only: (who, word, at, reads) => (at === 'page' ? PAGE : HERE).only(who, word, at, reads),
}

/** Calls `ask(who, ctx)` for each of `names`, on a worker and on a bare sandbox, which have to agree. */
async function both(context: TestContext, ask: string, more: { readonly whoMay?: WhoMay; readonly reads?: readonly string[] } = {}) {
  const reads: HostRead[] = []
  const host = createWorkerReducerHost({ spawn: () => clonedWorker(reads), maxWorkers: 1, startupTimeoutMs: 20_000 }), there = host.sandbox({}), here = new QuickJsSandbox()
  context.onTestFinished(async () => { there.dispose(); here.dispose(); await host.close() })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const ref = `cas:sha256-${await cas.put(utf8(`const ask = ${ask}
    export default { reduce(state, tx, ctx) { return { ok: true, state: tx.payload.map(who => { try { return ask(who, ctx) } catch (error) { return error.message } }) } } }`), [], 'public')}`
  await expect.poll(() => host.workersReady, { timeout: 20_000 }).toBe(true)
  return async (names: readonly string[]) => {
    const call = (on: Pick<QuickJsSandbox, 'invoke'>) => on.invoke({
      imports: { 'app/asks': ref }, builtins: {}, moduleSpecifier: 'app/asks', exportName: 'default',
      method: 'reduce', logId: 'aa'.repeat(32), topic: 't', state: null, payload: names, topics: {}, whoMay: RIGHTS,
      tx: { author: AUTHOR, opId: 'bb'.repeat(32), operationId: 'op', authorTimestampMs: 1 },
      cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 50_000_000, reportUsage: true, ...more,
    })
    const before = host.poolStats()
    reads.length = 0
    const [far, near] = [await call(there), await call(here)], after = host.poolStats()
    // The usage too: what a call costs doesn't depend on where it ran
    expect(far).toEqual(near)
    if (!far.ok || far.usage === undefined) throw new Error('the call failed, or says nothing of its fuel')
    return {
      state: (far.value as { readonly state: JsonValue }).state, reads: [...reads],
      workerCalls: after.workerCalls - before.workerCalls, inProcessCalls: after.inProcessCalls - before.inProcessCalls,
    }
  }
}

it('a worker answers about rights as the process does, and asks for everybody at once where a call asks about many', async context => {
  const call = await both(context, `(who, ctx) => [ctx.can('bind', { who }), ctx.can('bind', { who, at: '/' })]`)
  const answers = (count: number) => people(count).map((_, i) => [i % 2 === 0, i % 3 === 0])
  const few = await call(people(40))
  expect(few.state).toEqual(answers(40))
  expect(few.reads.length).toBeLessThanOrEqual(2 * 17)
  const many = await call(people(1_100))
  expect(many.state).toEqual(answers(1_100))
  expect(many.reads.length).toBeLessThanOrEqual(2 * 17)
  expect(many).toMatchObject({ workerCalls: 1, inProcessCalls: 0 })
  // What the author holds where the program runs came with the call
  expect((await call([AUTHOR])).reads).toEqual([{ kind: 'can', payload: { who: AUTHOR, word: 'bind', at: 'page' } }])
}, 60_000)

it.for([[['path'], [[false, false, [[{ of: 'path', any: ['docs'] }]]], [false, false, []]]], [[], [[false, false, []], [false, false, []]]]] as const)('what is narrowed is told by `ctx.only` to a call that reads %j and counts for nothing else, on a worker too', { timeout: 60_000 }, async ([reads, answers], context) => {
  const docs = [[{ of: 'path', any: ['docs'] }]], read = (who: string, word: string, kinds: readonly string[] = []) => who === AUTHOR && word === 'bind' && kinds.includes('path')
  const whoMay: WhoMay = {
    ...mayAll({}), can: (who, word, _at, kinds) => read(who, word, kinds), via: (who, word, _at, kinds) => (read(who, word, kinds) ? { power: 'f'.repeat(64), head: null } : null),
    only: (who, word, _at, kinds) => (read(who, word, kinds) ? docs : []),
  }
  const call = await both(context, `(who, ctx) => [ctx.can('bind', { who }), ctx.via('bind', { who }) !== null, ctx.only('bind', { who })]`, { whoMay, reads })
  expect((await call([AUTHOR, 'p1'])).state).toEqual(answers)
})

it('a word that the log does not know is an error for everybody, however many a call asks about', async context => {
  const call = await both(context, `(who, ctx) => ctx.can('crm.nowhere', { who })`)
  const { state, reads } = await call(people(40))
  expect((state as string[]).map(said => said.split(': ')[0])).toEqual(Array(40).fill('capability:unknown'))
  expect(reads).toHaveLength(1)
}, 60_000)

it('a refusal says the same on a worker', async context => {
  const reads: HostRead[] = []
  const host = createWorkerReducerHost({ spawn: () => clonedWorker(reads), maxWorkers: 1, startupTimeoutMs: 20_000 }), sandbox = host.sandbox({})
  context.onTestFinished(async () => { sandbox.dispose(); await host.close() })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const ref = `cas:sha256-${await cas.put(utf8(`export default { reduce(state, tx, ctx) { ctx.need('govern', { at: '/' }) } }`), [], 'public')}`
  await expect.poll(() => host.workersReady, { timeout: 20_000 }).toBe(true)
  expect(await sandbox.invoke({
    imports: { 'app/asks': ref }, builtins: {}, moduleSpecifier: 'app/asks', exportName: 'default', method: 'reduce', logId: 'aa'.repeat(32), topic: 't', state: null, payload: null, topics: {},
    whoMay: RIGHTS, tx: { author: AUTHOR, opId: 'bb'.repeat(32), operationId: 'op', authorTimestampMs: 1 },
    cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
  })).toEqual({ ok: true, value: { ok: false, code: 'AUTHORITY_ASK:govern@page' }, lacks: { word: 'govern', at: 'page', by: 't' } })
  expect(host.poolStats()).toMatchObject({ workerCalls: 1, inProcessCalls: 0 })
}, 60_000)

it('a call that asks about more than the session should be asked for runs in process', async context => {
  const call = await both(context, `(who, ctx) => ctx.inCircle('${CIRCLE}', who)`)
  expect(await call(people(40))).toMatchObject({ state: people(40).map((_, i) => i % 5 === 0), workerCalls: 1, inProcessCalls: 0 })
  expect(await call(people(1_100))).toMatchObject({ state: people(1_100).map((_, i) => i % 5 === 0), workerCalls: 1, inProcessCalls: 1 })
}, 60_000)
