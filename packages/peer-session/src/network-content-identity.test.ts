import { expect, it } from 'vitest'
import { createNetworkContent } from './network-content.js'
import { contentFixture } from './content-test-fixture.js'

it('binds content sources to a complete canonical ML-DSA-65 peer identity', async () => {
  const fixture = await contentFixture()
  const peerId = fixture.identities[0]!.publicKey
  const controller = new AbortController()
  const open = (id: string) => createNetworkContent({ content: fixture.contents[0]!, peerId: id, signal: controller.signal, authorize: () => true, send: async () => {} })
  try {
    for (const bad of [peerId.slice(0, 64), peerId.slice(2), peerId + '00', peerId.toUpperCase(), 'zz' + peerId.slice(2)]) {
      expect(() => open(bad)).toThrow('CONTENT_PEER_INVALID')
    }
    const source = open(peerId)
    source.close()
  } finally { controller.abort(); await fixture.close() }
})
