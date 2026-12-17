import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { computeFactId } from '@chronolog/kernel'
import { perfCounters } from '@chronolog/canonical'
import { MessageChannel } from 'node:worker_threads'
import {
  LogApplicationSession,
  LogService,
  LogSession,
  PeerFactLink,
  admitPrincipal,
  createLog,
  createLogIdentity,
  createOrderedSignalLane,
  createTopicGroup,
} from './index.js'
import { memoryFrameLanePair } from './log-peer-facts.js'
import { connectLogApplication, serveLogApplication, type LogOwnerPort } from './log-owner.js'
import { TopicAffinityController, factCommandTopics, isAssertionOnlyFact } from './log-topic-affinity.js'

const KV_PROGRAM = `export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : {}
    return { ok: true, state: { ...cur, ...(tx.payload && typeof tx.payload === 'object' ? tx.payload : {}) } }
  },
  query(state) { return state ?? {} },
}`

async function waitUntil(pred: () => boolean, timeoutMs = 2000): Promise<void> {
  const start = Date.now()
  while (!pred()) {
    if (Date.now() - start > timeoutMs) throw new Error('TIMED_OUT_WAITING_FOR_CONDITION')
    await new Promise(r => setTimeout(r, 10))
  }
}

async function setupKvLog(topics: readonly string[] = ['wm', 'win/a', 'win/b']) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const alice = createLogIdentity({ accountId: 'alice' })
  const bob = createLogIdentity({ accountId: 'bob' })
  const genesis = await createLog(host, {
    creator: alice,
    domains: [{ domain: 'app', isDefaultDomain: true, topics: [...topics] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: alice, principalHex: bob.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({
    logId: genesis.logId, identity: alice, host, domains: genesis.domains,
    modules: { cas, sandbox: new QuickJsSandbox() },
  })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(KV_PROGRAM), [], 'public')}`
  for (const topic of topics) {
    expect((await setup.bindTopic({ domain: 'app', topic, module, initialState: {} })).ok).toBe(true)
  }
  await setup.close()
  return { host, alice, bob, genesis }
}

describe('TopicAffinityController & per-topic interest groups', () => {
  it('ref-counts joined topics, merges always topics, and switches between focused and all modes', () => {
    const events: string[][] = []
    const ctrl = new TopicAffinityController({ mode: 'focused', always: ['wm', 'vfs'], backgroundFlushMs: 1000, backgroundFoldMs: 1000 })
    ctrl.onChange(() => events.push(ctrl.active()))

    expect(ctrl.mode).toBe('focused')
    expect(ctrl.isInterested('wm')).toBe(true)
    expect(ctrl.isInterested('proc-tree/a')).toBe(false)
    expect(ctrl.wireTopics()).toEqual(['vfs', 'wm'])

    const leave1 = ctrl.join('proc-tree/a')
    const leave2 = ctrl.join('proc-tree/a')
    expect(ctrl.isInterested('proc-tree/a')).toBe(true)
    expect(ctrl.active()).toEqual(['proc-tree/a', 'vfs', 'wm'])
    expect(events).toHaveLength(1)

    leave1()
    expect(ctrl.isInterested('proc-tree/a')).toBe(true)
    expect(events).toHaveLength(1)

    leave2()
    expect(ctrl.isInterested('proc-tree/a')).toBe(false)
    expect(events).toHaveLength(2)

    ctrl.setMode('all')
    expect(ctrl.isInterested('anything')).toBe(true)
    expect(ctrl.wireTopics()).toBe('*')
  })

  it('fast-exchanges interested topics immediately, queues non-interested facts for background trickle, and flushes immediately on interest join', async () => {
    const { host, alice, bob, genesis } = await setupKvLog()

    const writer = await LogApplicationSession.open({
      genesis,
      identity: alice,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      topicAffinity: { mode: 'all', backgroundFlushMs: 5_000 },
    })
    const reader = await LogApplicationSession.open({
      genesis,
      identity: bob,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      topicAffinity: { mode: 'focused', always: ['wm'], backgroundFlushMs: 5_000, backgroundFoldMs: 5_000 },
    })
    await Promise.all([writer.sync(), reader.sync()])

    const leaveWinA = reader.interests.join('win/a')
    const [left, right] = memoryFrameLanePair()
    const stop = new AbortController()
    const linkW = new PeerFactLink({
      session: writer.session, lane: left, peerMayRead: () => true, selfReads: () => true,
      initiator: false, signal: stop.signal, peerKey: bob.publicKeyHex,
    })
    const linkR = new PeerFactLink({
      session: reader.session, lane: right, peerMayRead: () => true, selfReads: () => true,
      initiator: true, signal: stop.signal, peerKey: alice.publicKeyHex,
    })
    const stopForward = writer.session.onPeerFacts(ev => {
      if (ev.source === 'author') linkW.push(ev.domain, ev.factIds)
    })
    linkW.start()
    linkR.start()
    await Promise.all([linkW.settled(), linkR.settled()])

    // 1. Write to focused topic `win/a`: delivered and folded immediately!
    const opA = await writer.write('win/a', 'set', { x: 1 })
    await waitUntil(() => {
      const state = reader.topic('win/a')
      return reader.session.peerItems('app').some(i => i.id === opA.id) &&
        typeof state === 'object' && state !== null && 'x' in state && (state as { x?: number }).x === 1
    })
    expect(reader.topic('win/a')).toEqual({ x: 1 })

    // 2. Write to unfocused topic `win/b`: NOT pushed immediately (held in background trickle queue)!
    const opB = await writer.write('win/b', 'set', { y: 2 })
    await new Promise(r => setTimeout(r, 80))
    expect(reader.session.peerItems('app').some(i => i.id === opB.id)).toBe(false)

    // 3. Joining `win/b` immediately flushes the deferred fact over the peer link!
    const leaveWinB = reader.interests.join('win/b')
    await waitUntil(() => reader.session.peerItems('app').some(i => i.id === opB.id))
    expect((await reader.readView()).topic('win/b')).toEqual({ y: 2 })

    leaveWinA()
    leaveWinB()
    stopForward()
    stop.abort()
    await Promise.all([writer.close(), reader.close()])
  })

  it('defers folding non-interested incoming peer facts in focused mode and flushes transparently on readView', async () => {
    const { host, alice, bob, genesis } = await setupKvLog()

    const writer = await LogApplicationSession.open({
      genesis, identity: alice, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    })
    const reader = await LogApplicationSession.open({
      genesis, identity: bob, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      topicAffinity: { mode: 'focused', always: ['wm'], backgroundFoldMs: 10_000 },
    })
    await Promise.all([writer.sync(), reader.sync()])

    let changes = 0
    reader.session.onChange(() => { changes++ })
    const opB = await writer.write('win/b', 'set', { k: 'bg' })
    const { facts } = await writer.session.peerFacts('app', [opB.id])
    expect(factCommandTopics(facts[0]!)).toEqual(['win/b'])
    expect(isAssertionOnlyFact(facts[0]!)).toBe(false)

    // Ingesting an unfocused topic fact stores it without immediately folding/notifying
    const ingested = await reader.session.ingestPeerFacts('app', facts)
    expect(ingested.added).toEqual([computeFactId(facts[0]!)])
    expect(changes).toBe(0)

    // Reading through readView transparently flushes the deferred fold — zero stale reads!
    expect((await reader.readView()).topic('win/b')).toEqual({ k: 'bg' })
    expect(changes).toBe(1)

    await Promise.all([writer.close(), reader.close()])
  })

  it('createTopicGroup binds interests + signals and createOrderedSignalLane delivers in order across drops', async () => {
    const joinedInterests: string[] = []
    const leftInterests: string[] = []
    const sent: { topic: string; payload: unknown }[] = []
    const listeners = new Set<(frame: { topic: string; payload: unknown; authorId: string; via: string }) => void>()
    const mockSession = {
      interests: {
        join(topic: string) {
          joinedInterests.push(topic)
          return () => { leftInterests.push(topic) }
        },
      },
      signals: {
        available: true,
        join: () => () => {},
        async send(topic: string, payload: unknown) { sent.push({ topic, payload }) },
        async *subscribe({ topics, signal }: { topics?: readonly string[]; signal?: AbortSignal } = {}) {
          const queue: { topic: string; payload: unknown; authorId: string; via: string }[] = []
          let wake: (() => void) | null = null
          const wakeQueue = () => {
            const fn = wake
            if (fn) { wake = null; fn() }
          }
          const push = (f: { topic: string; payload: unknown; authorId: string; via: string }) => {
            if (!topics || topics.includes(f.topic)) { queue.push(f); wakeQueue() }
          }
          listeners.add(push)
          signal?.addEventListener('abort', wakeQueue, { once: true })
          try {
            while (!signal?.aborted) {
              if (queue.length > 0) { yield queue.shift()!; continue }
              await new Promise<void>(r => { wake = r })
              wake = null
            }
          } finally {
            listeners.delete(push)
            signal?.removeEventListener('abort', wakeQueue)
          }
        },
      },
      presence: { available: true, entries: () => [] },
    }

    const group = createTopicGroup(mockSession, { topic: 'proc-tree/p1' })
    expect(group.isOpen).toBe(false)
    group.open()
    await new Promise(r => setTimeout(r, 10))
    expect(group.isOpen).toBe(true)
    expect(joinedInterests).toEqual(['proc-tree/p1'])

    const received: unknown[] = []
    const lane = createOrderedSignalLane(group.signals, 'input', {
      onMessage: (_author, payload) => received.push(payload),
      flushMs: 5,
      resendMs: 20,
    })
    await new Promise(r => setTimeout(r, 10))

    // Deliver out-of-order packets 2 then 1 from remote peer -> delivered strictly as [1, 2]
    const emit = (body: unknown) => {
      for (const l of listeners) l({ topic: 'proc-tree/p1', payload: { lane: 'input', payload: body }, authorId: 'peer-1', via: 'peer' })
    }
    emit({ s: 'remote', f: 1, a: {}, p: [[2, 'second']] })
    await new Promise(r => setTimeout(r, 10))
    expect(received).toEqual([])
    emit({ s: 'remote', f: 1, a: {}, p: [[1, 'first']] })
    await waitUntil(() => received.length === 2)
    expect(received).toEqual(['first', 'second'])

    lane.close()
    group.close()
    await new Promise(r => setTimeout(r, 10))
    expect(leftInterests).toEqual(['proc-tree/p1'])
  })

  it('bridges remote interests over LogOwner and releases client leases on close', async () => {
    const { host, alice, genesis } = await setupKvLog(['wm', 'doc/1'])
    const app = await LogApplicationSession.open({
      genesis,
      identity: alice,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      topicAffinity: { mode: 'focused', always: ['wm'] },
    })
    await app.sync()
    const { port1, port2 } = new MessageChannel()
    const stopServe = serveLogApplication(app, port1 as unknown as LogOwnerPort)
    const remote = await connectLogApplication(port2 as unknown as LogOwnerPort)

    expect(await remote.interests.mode()).toBe('focused')
    expect(await remote.interests.active()).toEqual(['wm'])

    const leave = await remote.interests.join('doc/1')
    expect(await remote.interests.active()).toEqual(['doc/1', 'wm'])
    expect(app.interests.active()).toEqual(['doc/1', 'wm'])

    leave()
    await waitUntil(() => !app.interests.active().includes('doc/1'))
    expect(app.interests.active()).toEqual(['wm'])

    // Unreleased lease is cleaned up automatically when the owner detaches
    await remote.interests.join('doc/1')
    expect(app.interests.active()).toEqual(['doc/1', 'wm'])
    stopServe()
    expect(app.interests.active()).toEqual(['wm'])

    remote.close()
    port1.close()
    port2.close()
    await app.close()
  })

  it('does not trigger a full live-fold rebuild when an assertion-only companion fact sorts before its command at the same authorTime', async () => {
    const { host, alice, genesis } = await setupKvLog(['wm'])
    const store = new MemoryBytesStore()
    const app = await LogApplicationSession.open({
      genesis, identity: alice, host, store, syncIntervalMs: 0,
    })
    await app.sync()

    // Author several writes with previews so a log-targeted assertion-only companion fact is emitted
    // at the exact same authorTime (half will have companionFactId < commandFactId!).
    const rebuildsBefore = perfCounters()['session.live-fold.rebuild'] ?? 0
    for (let i = 0; i < 8; i++) {
      await app.submit({
        updates: [{ topic: 'wm', command: 'set', input: { [`k${i}`]: i } }],
        preview: { mediaType: 'text/plain', bytes: new TextEncoder().encode(`p${i}`) },
      })
    }
    const rebuildsAfter = perfCounters()['session.live-fold.rebuild'] ?? 0
    expect(rebuildsAfter).toBe(rebuildsBefore)

    // Verify incremental fold matches a fresh cold refold identically
    const liveView = await app.readView()
    await app.sync()
    const cold = await LogApplicationSession.open({
      genesis, identity: alice, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    })
    await cold.sync()
    const coldView = await cold.readView()
    expect(liveView.topic('wm')).toEqual(coldView.topic('wm'))
    expect(liveView.stateRoot).toBe(coldView.stateRoot)

    await Promise.all([app.close(), cold.close()])
  })
})
