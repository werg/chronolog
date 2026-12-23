import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'
import { connectLogApplication, serveLogApplication, type LogOwnerPort } from './log-owner.js'

const COUNTER_MODULE = `
export default {
  reduce(state, tx) {
    const cur = state && Array.isArray(state.log) ? state : { count: 0, log: [] };
    const by = Number(tx.payload?.by ?? 1);
    return { ok: true, state: { count: cur.count + by, log: [...cur.log, by] } };
  },
  query(state, req) {
    const cur = state && Array.isArray(state.log) ? state : { count: 0, log: [] };
    if (req?.kind === 'sum') return { count: cur.count, len: cur.log.length };
    return cur;
  },
};
`

function makePortPair(): readonly [LogOwnerPort, LogOwnerPort] {
  const listenersA = new Set<(event: MessageEvent) => void>()
  const listenersB = new Set<(event: MessageEvent) => void>()
  const portA: LogOwnerPort = {
    postMessage: data => {
      const ev = { data: structuredClone(data) } as MessageEvent
      queueMicrotask(() => {
        for (const fn of listenersB) fn(ev)
      })
    },
    addEventListener: (_type, fn) => { listenersA.add(fn) },
    removeEventListener: (_type, fn) => { listenersA.delete(fn) },
  }
  const portB: LogOwnerPort = {
    postMessage: data => {
      const ev = { data: structuredClone(data) } as MessageEvent
      queueMicrotask(() => {
        for (const fn of listenersA) fn(ev)
      })
    },
    addEventListener: (_type, fn) => { listenersB.add(fn) },
    removeEventListener: (_type, fn) => { listenersB.delete(fn) },
  }
  return [portA, portB]
}

describe('Phase 2B: immutable SnapshotHandle isolation in LogApplicationSession and LogOwnerPort', () => {
  it('isolates view.query() and view.topic() from subsequent live mutations both locally and over LogOwnerPort', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'alice',
      domains: [{ domain: 'counter', isDefaultDomain: true, topics: ['counter', 'other'] }],
    })

    const setupStore = new MemoryBytesStore()
    const setupCas = new ContentAddressedStore({ store: setupStore })
    const sandbox = new QuickJsSandbox()
    const modHash = await setupCas.put(utf8(COUNTER_MODULE), [], 'public')
    const modRef = `cas:sha256-${modHash}`
    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox },
    })
    await setup.bootFromHost()
    for (const topic of ['counter', 'other', 'other/*']) expect((await setup.bindTopic({
      domain: 'counter',
      topic,
      module: modRef,
      imports: { 'app/counter': modRef },
      initialState: { count: 0, log: [] },
      ...(topic === 'other/*' ? { config: { instanceCommands: ['add'] } } : {}),
    })).ok).toBe(true)

    const app = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    await app.sync()

    const [serverPort, clientPort] = makePortPair()
    const sent: unknown[] = []
    const send = serverPort.postMessage.bind(serverPort)
    serverPort.postMessage = data => { sent.push(data); send(data) }
    const stopServing = serveLogApplication(app, serverPort)
    const remote = await connectLogApplication(clientPort)

    try {
      const unrelated: string[][] = []
      const stopOther = app.onChange(change => unrelated.push([...change.changedTopics]), { topics: ['other'] })
      const op1 = await app.write('counter', 'add', { by: 10 })
      expect((await op1.materialized()).outcome).toBe('accepted')

      // Capture immutable views on BOTH direct session and remote port client at count = 10
      const localView = await app.readView()
      const remoteView = await remote.readView()
      const frames = sent as { event?: string; topics?: Record<string, unknown>; value?: { states?: Record<string, unknown> } }[]
      expect(frames.filter(f => f.event === 'change').flatMap(f => Object.keys(f.topics!))).not.toContain('other')
      expect(frames.find(f => f.value?.states)?.value?.states).toEqual({})
      remote.topic<{ count: number }>('counter')!.count = 999
      expect(remoteView.topic<{ count: number }>('counter')?.count).toBe(10)

      stopOther()
      expect(unrelated).toEqual([])
      expect(localView.stateRoot).toMatch(/^[0-9a-f]{64}$/u)
      expect(localView.revision.stateRoot).toBe(localView.stateRoot)
      expect(remoteView.stateRoot).toBe(localView.stateRoot)
      expect(localView.topics).toContain('counter')
      expect(remoteView.topics).toContain('counter')

      // Advance the live session to count = 35
      const op2 = await app.write('counter', 'add', { by: 25 })
      expect((await op2.materialized()).outcome).toBe('accepted')

      // Live session sees 35
      expect(await app.query('counter', { kind: 'sum' })).toEqual({ count: 35, len: 2 })
      expect(await remote.query('counter', { kind: 'sum' })).toEqual({ count: 35, len: 2 })

      // Captured views MUST STILL see 10 in BOTH topic() and query()!
      expect(localView.topic<{ count: number }>('counter')?.count).toBe(10)
      expect(await localView.query('counter', { kind: 'sum' })).toEqual({ count: 10, len: 1 })
      expect(remoteView.topic<{ count: number }>('counter')?.count).toBe(10)
      expect(await remoteView.query('counter', { kind: 'sum' })).toEqual({ count: 10, len: 1 })

      // An explicitly provisioned family creates one child as part of the
      // user's write. No stand-alone bind, no inheritance from a sibling.
      const spawn = await app.write('other/one', 'add', { by: 3 })
      expect((await spawn.materialized()).outcome).toBe('accepted')
      expect(await app.query('other/one', { kind: 'sum' })).toEqual({ count: 3, len: 1 })
      expect(localView.topic('other/one')).toBeUndefined()
      expect(app.topic('other')).toEqual({ count: 0, log: [] })
      const bad = await app.write('other/two', 'bad', { by: 2 })
      expect((await bad.materialized()).outcome).toBe('rejected')
      expect(app.topic('other/two')).toBeUndefined()
      const atomic = await app.submit({ operationId: 'atomic.spawn', updates: [
        { topic: 'other/three', command: 'add', input: { by: 1 } },
        { topic: 'other/four', command: 'bad', input: {} },
      ] })
      expect((await atomic.materialized()).outcome).toBe('rejected')
      expect(app.topic('other/three')).toBeUndefined()
      expect(app.session.domainOfTopic('other/one/nested')).toBeUndefined()
      expect(app.session.domainOfTopic('counter/one')).toBeUndefined()

      const privateBranch = await app.branch({ domain: 'counter', scratchpad: true, follow: false })
      try {
        expect((await privateBranch.write('other/private', 'add', { by: 4 })).accepted).toBe(true)
        expect(await privateBranch.query('other/private', { kind: 'sum' })).toEqual({ count: 4, len: 1 })
        expect(app.topic('other/private')).toBeUndefined()
      } finally {
        await privateBranch.close()
      }

      // Releasing blocks further access
      localView.release()
      remoteView.release()
      expect(() => localView.topic('counter')).toThrow('READ_VIEW_RELEASED')
      await expect(localView.query('counter', { kind: 'sum' })).rejects.toThrow('READ_VIEW_RELEASED')
      await expect(remoteView.query('counter', { kind: 'sum' })).rejects.toThrow('READ_VIEW_RELEASED')
    } finally {
      remote.close()
      stopServing()
      await app.close()
      sandbox.dispose()
    }
  })
})
