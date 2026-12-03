import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'

describe('key groups (one model for envelope groups, private path seals and partition digests)', () => {
  it('scopes a group-bound topic to its members, keeps its name and paths out of public state, and keeps shared partition roots identical', async () => {
    const [admin, bob] = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      members: [{ publicKey: bob!.identity.publicKey, wrapKey: bob!.wrapKey.publicKey, reader: true, writer: true }],
      privateLog: true,
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const sAdmin = await createApplicationSession({ device: admin!, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    const sBob = await createApplicationSession({ device: bob!, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    try {
      const group = await sAdmin.groups.create({ topics: { payroll: { module: 'chronolog/crdt', export: 'lwwMap' } }, members: [] })
      expect((await group.operation.materialized()).outcome).toBe('accepted')
      const G = group.groupId
      expect(sAdmin.groups.list()).toEqual(['default', G].sort())
      expect((await (await sAdmin.command('payroll:set', { key: 'alice', value: 100 })).materialized()).outcome).toBe('accepted')
      expect((await (await sAdmin.command('notes:set', { key: 'hello', value: 'world' })).materialized()).outcome).toBe('accepted')

      // Private path seal of a group topic: enforced in the group's partition, absent from `$seals`.
      const sealed = await sAdmin.seal({ paths: [{ topic: 'payroll', path: 'entries.alice', mode: 'frozen' }] })
      expect((await sealed.materialized()).outcome).toBe('accepted')
      // The group topic is stored as g.<G>.payroll and bound inside G's partition only.
      const payroll = `g.${G}.payroll`
      expect(sAdmin.resolveTopic('payroll')).toBe(payroll)
      expect(sAdmin.privateSeals(G)).toEqual({ [payroll]: { 'entries.alice': 'frozen' } })
      expect(sAdmin.seals().paths).toEqual({})
      expect(JSON.stringify(sAdmin.seals())).not.toContain('payroll')
      expect(JSON.stringify(sAdmin.topic('$reducers'))).not.toContain('payroll')
      const breach = await sAdmin.command('payroll:set', { key: 'alice', value: 1 })
      expect((await breach.materialized()).rejectionCode).toBe('seal:path_frozen')

      await sBob.mergeFacts(await sAdmin.exportFacts())
      // Bob holds the default key only: he reads notes, never payroll, and cannot write payroll.
      expect((await sBob.query('notes')).value).toEqual({ hello: 'world' })
      expect(sBob.topic('payroll')).toBeNull()
      expect(sBob.groups.hasKey(G)).toBe(false)
      // Bob cannot even resolve the name: it is unbound for him.
      expect(sBob.resolveTopic('payroll')).toBe('payroll')
      await expect(sBob.command('payroll:set', { key: 'x', value: 1 })).rejects.toThrow()

      // Public state names neither the topic nor its sealed path.
      const publicState = JSON.stringify([sBob.topic('$keys'), sBob.topic('$seals')])
      expect(publicState).not.toContain('alice')
      expect(JSON.stringify(sBob.topic('$keys'))).not.toContain('payroll')

      // Partition digests: the partitions both replicas hold are identical; only admin holds G.
      const rootsA = sAdmin.partitionRoots(), rootsB = sBob.partitionRoots()
      expect(Object.keys(rootsA).sort()).toEqual(['default', 'public', G].sort())
      expect(Object.keys(rootsB).sort()).toEqual(['default', 'public'])
      expect(rootsB.public).toEqual(rootsA.public)
      expect(rootsB.default).toEqual(rootsA.default)

      // Membership changes: add bob (O(1) grant), then remove him (forward-secret rotation).
      await (await sAdmin.groups.addMember(G, bob!.identity.publicKey)).materialized()
      await sBob.mergeFacts(await sAdmin.exportFacts())
      expect(sBob.groups.hasKey(G, 0)).toBe(true)
      expect((await sBob.query('payroll')).value).toEqual({ alice: 100 })
      const removed = await sAdmin.groups.removeMember(G, bob!.identity.publicKey)
      expect((await removed.operation.materialized()).outcome).toBe('accepted')
      expect(removed.epoch).toBe(1)
      await sBob.mergeFacts(await sAdmin.exportFacts())
      expect(sBob.groups.hasKey(G, 1)).toBe(false)
      expect(sAdmin.groups.currentEpoch(G)).toBe(1)
    } finally {
      await Promise.all([sAdmin.close(), sBob.close()])
    }
  })
})
