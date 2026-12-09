import { expect, it } from 'vitest'
import fc from 'fast-check'
import { readKeyTreeFromCas } from '@chronolog/crypto'
import { CAS_COMPRESSED_MAX_PLAIN_BYTES, ContentAddressedStore, decodeCasBody, decodeCasNode, MemoryBytesStore, parseCasRef,
  type BytesStoreCondition, type BytesStoreMutation, type BytesStoreWriteOptions } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'

it('generated tree membership changes retain every published graph across competing GC and close', async () => {
  await fc.assert(fc.asyncProperty(
    fc.integer({ min: 1, max: 4 }),
    fc.boolean(),
    fc.array(fc.constantFrom('rotate', 'admit', 'remove'), { minLength: 1, maxLength: 4 }),
    async (collectEvery, fromJoin, actions) => {
      class InterleavedStore extends MemoryBytesStore {
        armed = false
        writes = 0
        collections = 0
        override async conditionalBatch(condition: BytesStoreCondition, changes: readonly BytesStoreMutation[], options?: BytesStoreWriteOptions): Promise<boolean> {
          const committed = await super.conditionalBatch(condition, changes, options)
          if (!committed || !this.armed) return committed
          const wroteTree = changes.some(change => {
            if (!change.key.startsWith('cas/pub/') || change.value === null) return false
            const bytes = decodeCasNode(decodeCasBody(change.value, CAS_COMPRESSED_MAX_PLAIN_BYTES)).bytes
            if (bytes[0] !== 123) return false
            const value = JSON.parse(new TextDecoder().decode(bytes)) as { readonly format?: unknown }
            return typeof value.format === 'string' && value.format.startsWith('chronolog-keytree-')
          })
          if (wroteTree && (++this.writes === 1 || this.writes % collectEvery === 0)) {
            // A fresh instance knows no live session roots. Only durable publication/owner
            // records can protect this write before the next signed operation names it.
            const collector = new ContentAddressedStore({ store: this })
            collector.markPartial()
            await collector.collectGarbage([])
            this.collections++
          }
          return committed
        }
      }
      const store = new InterleavedStore()
      const owner = await openApplicationDevice({ store, create: true })
      const newcomer = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
      const created = await createLogGenesis({
        privateLog: true, keysPolicy: { distribution: 'tree', ...(fromJoin ? { history: 'from-join' } : {}) },
        creator: { publicKey: owner.identity.publicKey, wrapKey: owner.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      })
      const session = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes,
        epochKeys: new Map([[0, created.epoch0Key!]]) })
      let closed = false
      try {
        const roots = new Set<string>()
        store.armed = true
        for (const action of ['rotate', ...actions]) {
          const present = session.isMember(newcomer.identity.publicKey)
          if (action === 'admit' && present || action === 'remove' && !present) continue
          const operation = action === 'admit'
            ? await session.admitMember({ publicKey: newcomer.identity.publicKey, wrapKey: newcomer.wrapKey.publicKey })
            : action === 'remove'
              ? await session.removeMember(newcomer.identity.publicKey)
              : (await session.rotateTreeEpoch()).operation
          expect((await operation.materialized()).outcome).toBe('accepted')
          for (const group of Object.values(session.keysState().groups)) {
            for (const epoch of Object.values(group.epochs)) if (epoch.treeRef !== undefined) roots.add(parseCasRef(epoch.treeRef))
          }
        }
        expect(store.collections).toBeGreaterThan(0)
        expect(roots.size).toBeGreaterThan(0)
        store.armed = false
        await session.close(); closed = true
        const cold = new ContentAddressedStore({ store })
        cold.markPartial()
        await cold.collectGarbage([])
        for (const root of roots) {
          const tree = await readKeyTreeFromCas(root, async hash => (await cold.get(hash, 'public'))?.bytes ?? null)
          expect(tree.ok).toBe(true)
        }
        expect((await cold.retention.snapshot()).owners.some(owner => owner.owner.endsWith('/publication'))).toBe(false)
      } finally {
        store.armed = false
        if (!closed) await session.close()
        await owner.close(); await newcomer.close()
      }
    },
  ), { numRuns: 6, examples: [[1, true, ['admit', 'rotate', 'remove']], [3, false, ['admit', 'remove', 'admit']]] })
})
