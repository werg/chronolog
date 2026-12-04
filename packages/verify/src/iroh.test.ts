import { Endpoint, EndpointAddr } from '@number0/iroh'
import fc from 'fast-check'
import { expect, it } from 'vitest'
import { acceptIrohPeer, dialIrohPeer, frameIrohConnection, IROH_ALPN } from '@chronolog/peer-session/iroh'
import { sessionFixture } from '../../peer-session/src/test-fixture.js'

async function bind() {
  const builder = Endpoint.builder()
  builder.applyMinimal()
  builder.bindAddr('127.0.0.1:0')
  builder.alpns([Array.from(new TextEncoder().encode(IROH_ALPN))])
  return builder.bind()
}

it('reconciles independent private writers over fresh Iroh links and retrieves encrypted content', async () => {
  const fixture = await sessionFixture()
  const a = await fixture.open(0), b = await fixture.open(1)
  const left = await bind(), right = await bind()
  try {
    await fc.assert(fc.asyncProperty(fc.string({ maxLength: 30 }), fc.boolean(), async (text, reverse) => {
      const sender = reverse ? b : a, receiver = reverse ? a : b
      await Promise.all([a.command('say', text), b.command('say', text + '!')])
      const payload = crypto.getRandomValues(new Uint8Array(4096))
      const ref = await sender.content.put(payload)
      const [outbound, inbound] = await Promise.all([
        dialIrohPeer(left, new EndpointAddr(right.id(), null, right.boundSockets())), acceptIrohPeer(right),
      ])
      const links = await Promise.all([a.connectPeer({ connection: outbound }), b.connectPeer({ connection: inbound })])
      try {
        await Promise.all(links.map(link => link.synchronize()))
        expect(links[0].transportKind).toBe('direct')
        expect(a.partitionRoots()).toEqual(b.partitionRoots())
        expect(await receiver.content.get(ref, { maxBytes: payload.length })).toEqual(payload)
        const stop = new AbortController()
        const messages = receiver.signals.subscribe({ topics: ['example'], signal: stop.signal })[Symbol.asyncIterator]()
        try {
          const message = messages.next()
          await sender.signals.send('example', text)
          expect((await message).value?.payload).toBe(text)
        } finally { stop.abort(); await messages.return?.() }
      } finally { await Promise.all(links.map(link => link.close())) }
    }), { numRuns: 4 })
  } finally {
    await Promise.all([a.close(), b.close()])
    await Promise.all([left.close(), right.close()])
  }
}, 60_000)

it('cancels a waiting lane handshake and reuses the listening endpoint', async () => {
  const left = await bind(), right = await bind()
  const address = new EndpointAddr(right.id(), null, right.boundSockets())
  try {
    const inbound = async () => {
      const incoming = await right.acceptNext()
      if (!incoming) throw new Error('Endpoint closed')
      return (await incoming.accept()).connect()
    }
    const [client, server] = await Promise.all([
      left.connect(address, Array.from(new TextEncoder().encode(IROH_ALPN))), inbound(),
    ])
    const stop = new AbortController()
    const waiting = frameIrohConnection(server, { signal: stop.signal })
    stop.abort()
    await expect(waiting).rejects.toThrow()
    await client.closed()
    const pair = await Promise.all([dialIrohPeer(left, address), acceptIrohPeer(right)])
    await Promise.all(pair.map(link => link.close()))
  } finally { await Promise.all([left.close(), right.close()]) }
})
