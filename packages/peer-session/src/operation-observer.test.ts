import { expect, it } from 'vitest'
import { openMessages } from './log-ux.fixture.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { observeOperation } from './operation-observer.js'

it('releases its change and status subscriptions when the reader stops, at a terminal outcome and on abort', async () => {
  const live = new Set<{ readonly listener: () => void }>()
  const listen = (listener: () => void): () => void => {
    const entry = { listener }
    live.add(entry)
    return () => { live.delete(entry) }
  }
  let outcome = 'pending'
  const session = {
    signal: new AbortController().signal,
    operations: { get: () => Promise.resolve({ inspect: () => Promise.resolve({ outcome }) }) },
    onChange: listen, onStatus: listen,
  }
  const policy = { key: (v: { outcome: string }) => v.outcome, terminal: (v: { outcome: string }) => v.outcome !== 'pending' }

  const terminal = observeOperation(session, { operationId: 'op' }, policy)[Symbol.asyncIterator]()
  expect(await terminal.next()).toEqual({ done: false, value: { outcome: 'pending' } })
  expect(live.size).toBe(2)
  outcome = 'accepted'
  for (const { listener } of [...live]) listener()
  expect(await terminal.next()).toEqual({ done: false, value: { outcome: 'accepted' } })
  expect(live.size).toBe(0)
  expect((await terminal.next()).done).toBe(true)

  outcome = 'pending'
  const controller = new AbortController()
  const aborted = observeOperation(session, { operationId: 'op', signal: controller.signal }, policy)[Symbol.asyncIterator]()
  expect(await aborted.next()).toEqual({ done: false, value: { outcome: 'pending' } })
  const waiting = aborted.next()
  expect(live.size).toBe(2)
  controller.abort()
  expect((await waiting).done).toBe(true)
  expect(live.size).toBe(0)
})


it('observes settled operations locally and over a port and cancels idle reads', async () => {
  const { session } = await openMessages()
  const { port1, port2 } = new MessageChannel()
  const stop = serveLogApplication(session, port1)
  const remote = await connectLogApplication(port2)
  try {
    const op = await session.write('messages', 'say', { text: 'hello' }, { operationId: 'observe' })
    await op.finalized()
    const localRead = await session.readView()
    const remoteRead = await remote.readView()
    try {
      expect(remoteRead.revision.digest).toBe(localRead.revision.digest)
      expect(remoteRead.revision.evidence).toBe(localRead.revision.evidence)
      expect(remoteRead.evidenceForDomain('app')).toEqual(localRead.evidenceForDomain('app'))
      expect(remoteRead.evidenceForDomain('app')).toMatchObject({ ordering: { state: 'final', provisional: 0 } })
    } finally { remoteRead.release(); localRead.release() }
    for (const owner of [session, remote]) {
      const settled = owner.operations.subscribe({ operationId: 'observe' })[Symbol.asyncIterator]()
      expect(await settled.next()).toMatchObject({ done: false, value: { opId: op.id, finalized: true } })
      expect((await settled.next()).done).toBe(true)
      const controller = new AbortController()
      const idle = owner.operations.subscribe({ operationId: 'missing', signal: controller.signal })[Symbol.asyncIterator]()
      const waiting = idle.next()
      controller.abort()
      // An abort that lands during a read still ends the idle subscription (no hang)
      const hung = new Promise(resolve => setTimeout(() => resolve('hung'), 5_000))
      expect(await Promise.race([waiting, hung])).toEqual({ done: true, value: undefined })
    }
  } finally { remote.close(); stop(); port1.close(); port2.close(); await session.close() }
})
