import { describe, expect, it, vi } from 'vitest'
import { signKeyExposure, TopicKernel } from '@chronolog/materializer'
import { MemoryBytesStore } from '@chronolog/records'
import type { AdmissionEvidence } from '@chronolog/authority'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'

describe('rotation-debt read lifetime', () => {
  it('retains the captured kernel and epoch counts through rotation and evidence replacement', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      keysPolicy: { maxOpsPerEpoch: 3 },
      topics: { notes: { module: 'chronolog/crdt', export: 'lwwMap' } },
    })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]) })
    let resume!: () => void, entered!: () => void
    const gate = new Promise<void>(resolve => { resume = resolve })
    const captured = new Promise<void>(resolve => { entered = resolve })
    let paused = false
    let retired: TopicKernel | undefined
    let disposed = 0
    // Suspend the first read-owner allocation after synchronous capture, before the graph
    // is durably retained. Other reads and materialization remain free to advance.
    // eslint-disable-next-line @typescript-eslint/unbound-method
    const pinState = TopicKernel.prototype.pinState
    let interception: { mockRestore(): void } | undefined
    let reading: ReturnType<typeof session.keysNeedsRotation> | undefined
    try {
      const initial = await session.rotateEpoch()
      expect((await initial.operation.materialized()).outcome).toBe('accepted')
      for (let i = 0; i < 2; i++) {
        expect((await (await session.command('notes:set', { key: String(i), value: i })).materialized()).outcome).toBe('accepted')
      }
      expect(await session.keysNeedsRotation()).toMatchObject({ needsRotation: false, epochOpsCount: 2, maxOpsPerEpoch: 3 })
      interception = vi.spyOn(TopicKernel.prototype, 'pinState').mockImplementation(function<T>(this: TopicKernel, capture: () => T) {
        if (!paused) {
          paused = true
          retired = this
          const dispose = this.dispose.bind(this)
          vi.spyOn(this, 'dispose').mockImplementation(() => { disposed++; dispose() })
          const retention = this.cas.retention
          const createOwner = retention.createOwner.bind(retention)
          let blocked = false
          vi.spyOn(retention, 'createOwner').mockImplementation(async options => {
            if (!blocked && options.label.startsWith('view/')) {
              blocked = true
              entered()
              await gate
            }
            return createOwner(options)
          })
        }
        return pinState.call(this, capture)
      })
      reading = session.keysNeedsRotation()
      // Handle a regression's rejection while the test drives the replacement, without swallowing it.
      void reading.catch(() => undefined)
      await captured
      const newKey = new Uint8Array(32).fill(87)
      const rotated = await session.rotateEpoch({ newEpochKey: newKey })
      expect((await rotated.operation.materialized()).outcome).toBe('accepted')
      expect(session.currentEpoch()).toBe(1)
      const notice = signKeyExposure(session.logId, 'default', newKey,
        { publicKey: '44'.repeat(1952), wrapKey: '55'.repeat(1184) }) as unknown as AdmissionEvidence
      // Verified new evidence replaces the main kernel while the old read is suspended.
      await session.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [notice] })
      expect(retired).toBeDefined()
      expect(disposed).toBe(0)
      resume()
      expect(await reading).toMatchObject({ needsRotation: false, staleMembers: [], staleGroups: [],
        epochOpsCount: 2, maxOpsPerEpoch: 3, groups: { default: { needsRotation: false, epochOpsCount: 2, maxOpsPerEpoch: 3 } } })
      expect(disposed).toBe(1)
      expect(await session.keysNeedsRotation()).toMatchObject({ needsRotation: true, staleGroups: ['default'], epochOpsCount: 0 })
    } finally {
      resume()
      await reading?.catch(() => undefined)
      interception?.mockRestore()
      vi.restoreAllMocks()
      await session.close()
    }
  })
})
