import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'

describe('session signals follow role- and subject-matching $admission rules', () => {
  it('rejects a reader, keeps agent/* to agent members, and admits a new writer without rewriting rules', async () => {
    const [admin, reader, writer, agent, late] = await Promise.all([0, 1, 2, 3, 4].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const seed = (d: typeof admin, roles: { writer?: boolean; subject?: string } = {}) => ({
      publicKey: d!.identity.publicKey, wrapKey: d!.wrapKey.publicKey, reader: true, writer: roles.writer ?? true, ...(roles.subject ? { subject: roles.subject } : {}),
    })
    const created = await createLogGenesis({
      creator: { ...seed(admin), administrator: true },
      members: [seed(reader, { writer: false }), seed(writer), seed(agent, { subject: 'agent' })],
      signalPolicy: {
        rules: [
          { topicPattern: 'agent/*', effect: 'allow', authors: [['agent', 'writer']] },
          { topicPattern: 'agent/*', effect: 'deny', authors: ['*'] },
          { topicPattern: '*', effect: 'allow', authors: ['writer'] },
        ],
      },
    })
    const open = (d: typeof admin) => createApplicationSession({ device: d!, genesis: created.genesisBytes, casNodes: created.casNodes })
    const [sAdmin, sReader, sWriter, sAgent, sLate] = await Promise.all([admin, reader, writer, agent, late].map(open))
    try {
      await expect(sReader!.signals.send('presence', { here: true })).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await expect(sWriter!.signals.send('presence', { here: true })).resolves.toBeDefined()
      await expect(sWriter!.signals.send('agent/stream', { delta: 'x' })).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await expect(sAdmin!.signals.send('agent/stream', { delta: 'x' })).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await expect(sAgent!.signals.send('agent/stream', { delta: 'x' })).resolves.toBeDefined()
      // Only the admin is online; admitting a writer is enough for it to publish.
      await expect(sLate!.signals.send('presence', { here: true })).rejects.toThrow('SIGNAL_UNAUTHORIZED')
      await (await sAdmin!.admitMember({ publicKey: late!.identity.publicKey, wrapKey: late!.wrapKey.publicKey, reader: true, writer: true })).materialized()
      await sLate!.mergeFacts(await sAdmin!.exportFacts())
      await expect(sLate!.signals.send('presence', { here: true })).resolves.toBeDefined()
    } finally {
      await Promise.all([sAdmin, sReader, sWriter, sAgent, sLate].map(s => s!.close()))
    }
  })
})
