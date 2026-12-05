import { expect, it } from 'vitest'
import { sessionFixture } from './test-fixture.js'
import { createApplicationOwner } from './session-owner.js'
import { connectApplicationOwner } from './worker-application.js'

it('native and attached observers receive retention-only facts and cancel idle reads', async () => {
  const f = await sessionFixture({ count: 2 }), session = await f.open(0), peer = await f.open(1)
  const owner = createApplicationOwner(session), channel = new MessageChannel()
  owner.attach(channel.port1)
  const client = await connectApplicationOwner(channel.port2, { applicationId: session.applicationId })
  const operation = await session.command('say', 'observe', { operationId: 'observed' })
  await operation.materialized()
  const native = session.operations.subscribe({ operationId: 'observed', signal: AbortSignal.timeout(10_000) })[Symbol.asyncIterator]()
  const attached = client.operations.subscribe({ operationId: 'observed', signal: AbortSignal.timeout(10_000) })[Symbol.asyncIterator]()
  try {
    expect((await native.next()).value?.retained).toHaveLength(0)
    expect((await attached.next()).value?.retained).toHaveLength(0)
    const revision = session.revision().digest
    await peer.mergeFacts(await session.exportFacts())
    await peer.retainMany([{ opId: operation.id }])
    await session.mergeFacts(await peer.exportFacts())
    expect(session.revision().digest).toBe(revision)
    for (const iterator of [native, attached]) {
      let found = false
      for (let index = 0; index < 10; index++) {
        const next = await iterator.next()
        if (next.done) break
        if (next.value.retained.length > 0) { found = true; break }
      }
      expect(found).toBe(true)
    }
    const idle = native.next()
    await native.return?.()
    expect((await idle).done).toBe(true)
  } finally {
    await native.return?.(); await attached.return?.()
    await client.close(); await owner.close(); await peer.close()
  }
})
