import { expect, it } from 'vitest'
import { openMessages } from './log-ux.fixture.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'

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
