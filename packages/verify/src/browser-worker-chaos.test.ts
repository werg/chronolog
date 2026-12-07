import { MessageChannel } from 'node:worker_threads'
import { describe, expect, it } from 'vitest'
import { MemoryBytesStore, type BytesStore } from '@chronolog/records'
import { openApplicationDevice } from '../../peer-session/src/device.js'
import { createApplicationSession } from '../../peer-session/src/runtime.js'
import { createApplicationOwner } from '../../peer-session/src/session-owner.js'
import { connectApplicationOwner } from '../../peer-session/src/worker-application.js'
import type { ApplicationWorkerEndpoint } from '../../peer-session/src/worker-transport.js'
import { createLiveView } from '../../peer-session/src/live-view.js'
import { sessionFixture } from '../../peer-session/src/test-fixture.js'

/**
 * Wrap a BytesStore with injectable write failures (simulating browser IndexedDB QuotaExceededError
 * or abrupt tab kill mid-write) while preserving full atomic conditionalBatch semantics.
 */
function quotaFaultStore(inner: MemoryBytesStore, state: { failWrites: boolean }): BytesStore {
  const quotaErr = (): Error => Object.assign(new Error('QuotaExceededError: simulated storage full'), { name: 'QuotaExceededError' })
  return {
    get: key => inner.get(key),
    put: async (key, value) => {
      if (state.failWrites) throw quotaErr()
      return inner.put(key, value)
    },
    putMany: async entries => {
      if (state.failWrites) throw quotaErr()
      return inner.putMany(entries)
    },
    compareAndSwap: async (key, expected, next) => {
      if (state.failWrites) throw quotaErr()
      return inner.compareAndSwap(key, expected, next)
    },
    conditionalBatch: async (guards, writes) => {
      if (state.failWrites) throw quotaErr()
      return inner.conditionalBatch(guards, writes)
    },
    delete: key => inner.delete(key),
    deleteMany: keys => inner.deleteMany(keys),
    keys: prefix => inner.keys(prefix),
    entries: () => inner.entries(),
    iterateEntries: () => inner.iterateEntries(),
    iteratePrefix: prefix => inner.iteratePrefix(prefix),
    latestChangeSeq: () => inner.latestChangeSeq(),
    readChangesSince: afterSeq => inner.readChangesSince(afterSeq),
  }
}

describe('browser multi-tab store-sync & worker owner failover chaos', () => {
  it('converges 3 tabs sharing one store across concurrent writes, transient QuotaExceededError, fold-packing, stale-tab GC, and cold reopen', async () => {
    const fixture = await sessionFixture({ count: 2 })
    const sharedInner = new MemoryBytesStore()
    const faultA = { failWrites: false }
    const fold = { high: 6, keep: 2, checkpoint: 2, pack: 2 }

    const openTab = async (store: BytesStore) => createApplicationSession({
      device: await openApplicationDevice({
        store,
        create: true,
        managedSigner: fixture.identities[0]!,
        managedWrapKey: fixture.wrapPairs[0]!,
      }),
      genesis: fixture.genesisBytes,
      casNodes: fixture.casNodes,
      epochKeys: new Map([[0, fixture.epochKey]]),
      fold,
    })

    const tabA = await openTab(quotaFaultStore(sharedInner, faultA))
    const tabB = await openTab(sharedInner)
    const tabC = await openTab(sharedInner)
    let tabCold: Awaited<ReturnType<typeof openTab>> | undefined
    try {
      const committedIds: string[] = []

      // Phase 1: Interleaved writes across Tab A and Tab B while Tab C stays completely stale.
      for (let i = 0; i < 6; i++) {
        const opA = await tabA.command('say', `a-${i}`, { operationId: `a-${i}`, authorTimestampMs: BigInt(100 + i * 20) })
        expect((await opA.materialized()).outcome).toBe('accepted')
        committedIds.push(opA.id)

        const opB = await tabB.command('say', `b-${i}`, { operationId: `b-${i}`, authorTimestampMs: BigInt(110 + i * 20) })
        expect((await opB.materialized()).outcome).toBe('accepted')
        committedIds.push(opB.id)
      }

      // Phase 2: Transient QuotaExceededError on Tab A must fail the attempted write cleanly
      // without corrupting shared storage or losing any previously committed operations.
      faultA.failWrites = true
      await expect(
        tabA.command('say', 'quota-fail', { operationId: 'quota-fail', authorTimestampMs: 900n }),
      ).rejects.toThrow(/QuotaExceededError/)
      faultA.failWrites = false

      // Phase 3: Tab A recovers, writes more ops past fold/pack threshold, flushes cache, and runs GC
      // while Tab C is still stale on the store.
      for (let i = 6; i < 10; i++) {
        const opA = await tabA.command('say', `a-${i}`, { operationId: `a-${i}`, authorTimestampMs: BigInt(100 + i * 20) })
        expect((await opA.materialized()).outcome).toBe('accepted')
        committedIds.push(opA.id)
      }
      await tabA.syncFromStore()
      await tabA.flushMaterializedCache()
      await tabA.collectGarbage()

      // Stale Tab C runs GC before syncing (must not delete Tab A's newly packed journal!), then syncs.
      await tabC.collectGarbage()
      await tabB.syncFromStore()
      await tabC.syncFromStore()
      await tabA.syncFromStore()

      expect(tabB.revision().stateRoot).toBe(tabA.revision().stateRoot)
      expect(tabB.revision().historyDigest).toBe(tabA.revision().historyDigest)
      expect(tabC.revision().stateRoot).toBe(tabA.revision().stateRoot)
      expect(tabC.revision().historyDigest).toBe(tabA.revision().historyDigest)

      const msgsA = tabA.topic('messages') as readonly unknown[]
      expect(msgsA).toHaveLength(committedIds.length)
      expect(tabB.topic('messages')).toEqual(msgsA)
      expect(tabC.topic('messages')).toEqual(msgsA)
      expect(msgsA).not.toContain('quota-fail')

      // Phase 4: Close all tabs and cold-reopen from the shared store; verify exact parity.
      const expectedRoot = tabA.revision().stateRoot
      const expectedDigest = tabA.revision().historyDigest
      await Promise.all([tabA.close(), tabB.close(), tabC.close()])

      tabCold = await openTab(sharedInner)
      expect(tabCold.revision().stateRoot).toBe(expectedRoot)
      expect(tabCold.revision().historyDigest).toBe(expectedDigest)
      expect(tabCold.topic('messages')).toEqual(msgsA)
    } finally {
      await tabCold?.close().catch(() => {})
      await Promise.allSettled([tabA.close(), tabB.close(), tabC.close()])
    }
  }, 30_000)

  it('survives abrupt worker port disconnects, live-view churn, and full ApplicationSessionOwner restart/failover over shared storage', async () => {
    const fixture = await sessionFixture({ count: 1 })
    const store = new MemoryBytesStore()

    const bootOwner = async () => {
      const session = await createApplicationSession({
        device: await openApplicationDevice({
          store,
          create: true,
          managedSigner: fixture.identities[0]!,
          managedWrapKey: fixture.wrapPairs[0]!,
        }),
        genesis: fixture.genesisBytes,
        casNodes: fixture.casNodes,
        epochKeys: new Map([[0, fixture.epochKey]]),
      })
      const owner = createApplicationOwner(session)
      return { session, owner }
    }

    const { owner: owner1 } = await bootOwner()
    const ch1 = new MessageChannel()
    const ch2 = new MessageChannel()
    owner1.attach(ch1.port1 as unknown as ApplicationWorkerEndpoint, {})
    owner1.attach(ch2.port1 as unknown as ApplicationWorkerEndpoint, {})

    const client1 = await connectApplicationOwner(ch1.port2 as unknown as ApplicationWorkerEndpoint, { applicationId: fixture.applicationId })
    const client2 = await connectApplicationOwner(ch2.port2 as unknown as ApplicationWorkerEndpoint, { applicationId: fixture.applicationId })
    const view1 = createLiveView(client1, async v => (await v.readEvents()).events.map(e => e.payload))

    let owner2: Awaited<ReturnType<typeof bootOwner>>['owner'] | undefined
    let clientReborn: Awaited<ReturnType<typeof connectApplicationOwner>> | undefined
    let viewReborn: ReturnType<typeof createLiveView<readonly unknown[]>> | undefined
    try {
      // Concurrent commands from both tab clients + held readView on client1.
      const heldView = await client1.readView()
      const [op1, op2, op3] = await Promise.all([
        client1.command('say', 'tab1-first', { operationId: 't1-1', authorTimestampMs: 10n }),
        client2.command('say', 'tab2-first', { operationId: 't2-1', authorTimestampMs: 20n }),
        client1.command('say', 'tab1-second', { operationId: 't1-2', authorTimestampMs: 30n }),
      ])
      expect((await op1.materialized()).outcome).toBe('accepted')
      expect((await op2.materialized()).outcome).toBe('accepted')
      expect((await op3.materialized()).outcome).toBe('accepted')

      // Abruptly sever client2's physical MessagePort while client1 keeps working.
      ch2.port2.close()
      ch2.port1.close()
      const op4 = await client1.command('say', 'after-tab2-crash', { operationId: 't1-3', authorTimestampMs: 40n })
      expect((await op4.materialized()).outcome).toBe('accepted')
      await heldView.release()

      await expect.poll(async () => (await view1.ready()).value).toEqual([
        'tab1-first',
        'tab2-first',
        'tab1-second',
        'after-tab2-crash',
      ])

      // Simulate worker owner crash / full restart: close owner1, pending requests on client1 must reject cleanly.
      view1.close()
      await owner1.close()
      await expect(client1.command('say', 'dead-owner', { operationId: 'dead-1', authorTimestampMs: 50n })).rejects.toThrow()
      await client1.detach().catch(() => {})
      await client2.detach().catch(() => {})

      // Failover: boot replacement owner2 over the exact same BytesStore and attach a new tab client.
      const booted2 = await bootOwner()
      owner2 = booted2.owner
      const ch3 = new MessageChannel()
      owner2.attach(ch3.port1 as unknown as ApplicationWorkerEndpoint, {})
      clientReborn = await connectApplicationOwner(ch3.port2 as unknown as ApplicationWorkerEndpoint, { applicationId: fixture.applicationId })
      viewReborn = createLiveView(clientReborn, async v => (await v.readEvents()).events.map(e => e.payload))

      expect((await viewReborn.ready()).value).toEqual([
        'tab1-first',
        'tab2-first',
        'tab1-second',
        'after-tab2-crash',
      ])

      // New writes on the failover owner succeed and update the reactive live view.
      const op5 = await clientReborn.command('say', 'post-failover', { operationId: 't3-1', authorTimestampMs: 60n })
      expect((await op5.materialized()).outcome).toBe('accepted')
      await expect.poll(async () => (await viewReborn!.ready()).value).toEqual([
        'tab1-first',
        'tab2-first',
        'tab1-second',
        'after-tab2-crash',
        'post-failover',
      ])
    } finally {
      view1.close()
      viewReborn?.close()
      await clientReborn?.detach().catch(() => {})
      await owner2?.close().catch(() => {})
      await owner1.close().catch(() => {})
    }
  }, 30_000)
})
