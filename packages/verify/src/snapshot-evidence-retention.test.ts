import { expect, it } from 'vitest'
import fc from 'fast-check'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice, type ApplicationDevice, type ApplicationSession } from '@chronolog/peer-session'
import { openSnapshotBundle } from '../../peer-session/src/snapshot-codec.js'
import { PENDING_SNAPSHOT_KEY } from '../../peer-session/src/snapshot.js'

it('reopens retained observation snapshots without importing evidence inside the ownership read fence', async () => {
  await fc.assert(fc.asyncProperty(
    fc.constantFrom('materialized-cache', PENDING_SNAPSHOT_KEY), fc.integer({ min: 1, max: 10_000 }),
    async (slot, value) => {
      const sessions: ApplicationSession[] = [], devices: ApplicationDevice[] = []
      const openDevice = async (store: MemoryBytesStore, create = true) => {
        const device = await openApplicationDevice({ store, ...(create ? { create: true as const } : {}) })
        devices.push(device)
        return device
      }
      try {
        const sourceDevice = await openDevice(new MemoryBytesStore())
        const store = new MemoryBytesStore(), targetDevice = await openDevice(store)
        const sourceGenesis = await createLogGenesis({ privateLog: false,
          creator: { publicKey: sourceDevice.identity.publicKey },
          imports: { registry: 'export default { reduce(_state, tx) { return { ok: true, state: tx.payload }; } };' },
          topics: { $registry: { module: 'registry', initialState: { active: false } } },
        })
        const targetGenesis = await createLogGenesis({ privateLog: false,
          creator: { publicKey: targetDevice.identity.publicKey },
          imports: { dependent: `export default {
            reduce(_state, tx, ctx) {
              const observed = ctx.query('$observations', { name: 'device' });
              return observed?.status === 'verified' && observed.result?.value === true
                ? { ok: true, state: tx.payload } : { ok: false, code: 'device_inactive' };
            }, query(state) { return state; }
          };` },
          topics: { app: { module: 'dependent', initialState: null } },
        })
        const source = await createApplicationSession({ device: sourceDevice, genesis: sourceGenesis.genesisBytes, casNodes: sourceGenesis.casNodes })
        sessions.push(source)
        const target = await createApplicationSession({ device: targetDevice, genesis: targetGenesis.genesisBytes, casNodes: targetGenesis.casNodes })
        sessions.push(target)
        await source.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: '$registry', input: { active: true } }] })
        const projection = { kind: 'json-path' as const, topic: '$registry', path: ['active'] }
        await target.observations.connect({ name: 'device', source: source.logId, projection })
        const verified = await target.observations.receive(await source.observations.export(projection))
        const operation = await target.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: 'app', input: value }] })
        expect((await operation.materialized()).outcome).toBe('accepted')
        const revision = target.revision().digest
        const bundle = await target.exportMaterializedSnapshot()
        expect(bundle).not.toBeNull()
        const opened = await openSnapshotBundle(bundle!, target.logId, false, () => undefined)
        expect(opened?.cache.observationEvidence).toContain(verified.id)
        expect(opened?.casNodes.some(node => node.hash === parseCasRef(verified.id))).toBe(true)
        expect(opened?.casNodes.some(node => node.partition === 'public')).toBe(true)
        await target.close()

        // A self-sealed wire snapshot is also a valid own cache. Keeping its inline public
        // proof nodes exercises the same decode path as a restaged original signed bundle.
        // Both pointer kinds must acquire their hold before importing independent evidence.
        await store.put(`v2/${target.logId}/${slot}`, bundle!)
        const cold = new ContentAddressedStore({ store })
        await cold.collectGarbage([])
        expect(await cold.get(parseCasRef(verified.id), 'public')).not.toBeNull()
        const resumed = await createApplicationSession({
          device: await openDevice(store, false), genesis: targetGenesis.genesisBytes,
        })
        sessions.push(resumed)
        expect(resumed.revision().digest).toBe(revision)
        expect((await resumed.query('app')).value).toBe(value)
        expect(await resumed.observations.get('device')).toMatchObject({ status: 'verified', result: { value: true } })
        await resumed.close()
        const afterClose = new ContentAddressedStore({ store })
        await afterClose.collectGarbage([])
        expect(await afterClose.get(parseCasRef(verified.id), 'public')).not.toBeNull()
        expect((await afterClose.retention.snapshot()).owners.some(owner => owner.owner.includes('/cache-read/') || owner.owner.includes('/pending-state/'))).toBe(false)
      } finally {
        for (const session of sessions.reverse()) await session.close()
        for (const device of devices.reverse()) await device.close()
      }
    },
  ), { numRuns: 4, examples: [['materialized-cache', 1], [PENDING_SNAPSHOT_KEY, 2]] })
})
