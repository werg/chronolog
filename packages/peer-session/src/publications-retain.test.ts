import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'

const hex = (n: number): string => n.toString(16).padStart(64, '0')

describe('$publications retain: bounded opaque retention sets', () => {
  it('keeps the last three root sets per key, caps roots and keys, and only publishers write them', async () => {
    const [admin, writer] = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const gen = await createLogGenesis({
      privateLog: false,
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, administrator: true, writer: true, reader: true, publisher: true },
      members: [{ publicKey: writer!.identity.publicKey, wrapKey: writer!.wrapKey.publicKey, writer: true, reader: true }],
    })
    const s = await createApplicationSession({ device: admin!, genesis: gen.genesisBytes, casNodes: gen.casNodes })
    const w = await createApplicationSession({ device: writer!, genesis: gen.genesisBytes, casNodes: gen.casNodes })
    const retain = async (session: typeof s, input: Record<string, unknown>) => (await (await session.submit({
      visibility: 'public', awaitMaterialized: true, updates: [{ topic: '$publications', input: { action: 'retain', ...input } }],
    })).materialized())
    try {
      const key = 'ab'.repeat(32)
      for (let n = 1; n <= 4; n++) expect((await retain(s, { key, roots: [hex(n), hex(n)] })).outcome).toBe('accepted')
      const state = s.topic('$publications') as { retained: Record<string, { sets: string[][] }> }
      // Duplicates collapse; only the newest three sets stay.
      expect(state.retained[key]!.sets).toEqual([[hex(2)], [hex(3)], [hex(4)]])

      expect((await retain(s, { key, roots: Array.from({ length: 1025 }, (_, i) => hex(i)) })).rejectionCode).toBe('invalid_retain_roots')
      expect((await retain(s, { key, roots: ['not-a-hash'] })).rejectionCode).toBe('invalid_retain_roots')
      expect((await retain(s, { key: 'short', roots: [] })).rejectionCode).toBe('invalid_retain_key')
      for (let k = 1; k < 32; k++) expect((await retain(s, { key: hex(1000 + k), roots: [hex(k)] })).outcome).toBe('accepted')
      expect((await retain(s, { key: hex(5000), roots: [] })).rejectionCode).toBe('too_many_retain_keys')
      // Dropping a key frees its slot.
      expect((await retain(s, { key, roots: null })).outcome).toBe('accepted')
      expect((await retain(s, { key: hex(5000), roots: [] })).outcome).toBe('accepted')

      await w.mergeFacts(await s.exportFacts())
      expect((await retain(w, { key: hex(6000), roots: [] })).rejectionCode).toBe('publisher_required')
    } finally {
      await s.close()
      await w.close()
    }
  }, 120_000)
})
