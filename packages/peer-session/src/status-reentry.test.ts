import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { defineApplication } from './definition.js'

describe('session status notices', () => {
  it('a status set from inside a listener reaches every listener last, never before the outer notice', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      privateLog: false,
      imports: { 'app/x': 'export default { reduce(s){return {ok:true,state:s,events:[]}}, query(s){return s} }' },
      topics: { x: { module: 'app/x' } },
    })
    const session = await createApplicationSession({
      device, genesis: created.genesisBytes, casNodes: created.casNodes,
      definition: defineApplication({ id: 'r', version: '1', commands: {}, queries: {} }),
    })
    try {
      const first: { peers: number; flag: unknown }[] = [], last: { peers: number; flag: unknown }[] = []
      session.onStatus(status => {
        first.push({ peers: status.connectedPeers, flag: status.extensions?.flag ?? null })
        if (status.connectedPeers === 1 && status.extensions?.flag !== 'on') session.setStatusExtension('flag', 'on')
      })
      session.onStatus(status => last.push({ peers: status.connectedPeers, flag: status.extensions?.flag ?? null }))
      session.setConnectedPeers(1)
      const latest = { peers: 1, flag: 'on' }
      expect({ peers: session.status.connectedPeers, flag: session.status.extensions?.flag }).toEqual(latest)
      expect(first.at(-1)).toEqual(latest)
      expect(last.at(-1)).toEqual(latest)
      // The later listener never sees the newer status before the older one.
      expect(last).toEqual([{ peers: 0, flag: null }, { peers: 1, flag: null }, latest])
    } finally {
      await session.close()
    }
  })
})
