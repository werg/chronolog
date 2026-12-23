import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, encodeCasNode, hashCasNode } from '@chronolog/records'

const scope = (index: number): string => index.toString(16).padStart(64, '0')

/** An index-only graph oracle, independent of the CAS traversal and retention representation. */
function reachableIndices(roots: readonly number[], edges: readonly (readonly number[])[]): Set<number> {
  const result = new Set<number>(), pending = [...roots]
  while (pending.length > 0) {
    const index = pending.pop()!
    if (result.has(index)) continue
    result.add(index)
    pending.push(...edges[index]!)
  }
  return result
}

describe('shared physical CAS security and availability', () => {
  it('collects exactly the unowned graph after arbitrary overlapping owners retire, without granting its collector private reads', async () => {
    await fc.assert(fc.asyncProperty(
      fc.array(fc.record({ parent: fc.nat(31), private: fc.boolean() }), { minLength: 2, maxLength: 12 }),
      fc.array(fc.array(fc.nat(31), { minLength: 1, maxLength: 5 }), { minLength: 2, maxLength: 5 }),
      fc.array(fc.nat(31), { minLength: 1, maxLength: 8 }),
      async (nodes, selections, retirements) => {
        const store = new MemoryBytesStore()
        const source = new ContentAddressedStore({ store, scope: scope(1) })
        source.trackRecentWrites()
        const publication = await source.beginPublication()
        const hashes: string[] = [], edges: number[][] = []
        for (let index = 0; index < nodes.length; index++) {
          const node = nodes[index]!
          const parents = index === 0 ? [] : [...new Set([node.parent % index, (node.parent + 1) % index])]
          edges.push(parents)
          hashes.push(await publication.cas.put(utf8(`node:${index}`), parents.map(parent => hashes[parent]!), node.private ? 'private' : 'public'))
        }
        const roots = selections.map(selection => [...new Set(selection.map(index => index % nodes.length))])
        const owners = await Promise.all(roots.map((selected, index) => source.retention.createOwner({
          label: `log:${index}`, roots: selected.map(node => hashes[node]!),
        })))
        await publication.finish()
        const active = new Set(owners.map((_, index) => index))
        const collector = new ContentAddressedStore({ store, scope: scope(2) })
        collector.markPartial()
        const verify = async (): Promise<void> => {
          const expected = reachableIndices([...active].flatMap(index => roots[index]!), edges)
          // Explicit cache discards may bypass recent-write grace, never another owner's
          // transitive graph. Check their exact result before ordinary GC can hide mistakes.
          await source.deleteNodes(hashes.filter((_, index) => nodes[index]!.private), 'private')
          await source.deleteNodes(hashes.filter((_, index) => !nodes[index]!.private), 'public')
          expect(await store.keys('cas/')).toEqual([...expected].map(index => `cas/${nodes[index]!.private ? 'priv' : 'pub'}/${hashes[index]!}`).sort())
          await collector.collectGarbage([])
          expect(await store.keys('cas/')).toEqual([...expected].map(index => `cas/${nodes[index]!.private ? 'priv' : 'pub'}/${hashes[index]!}`).sort())
          // Physical marking must traverse private edges without turning a retention root,
          // child link, key-only index, or the collector's work into a log access grant.
          const reader = new ContentAddressedStore({ store, scope: scope(2) })
          await reader.preload()
          for (const index of expected) {
            expect(await reader.getRaw(hashes[index]!)).toEqual(nodes[index]!.private ? null : encodeCasNode(utf8(`node:${index}`), edges[index]!.map(parent => hashes[parent]!)))
          }
        }
        await verify()
        for (const selected of retirements) {
          const index = selected % owners.length
          await source.retention.commit({ owners: [{ owner: owners[index]!.owner, release: true }] })
          active.delete(index)
          await verify()
        }
        await source.retention.commit({ owners: owners.filter((_, index) => active.has(index)).map(owner => ({ owner: owner.owner, release: true })) })
        expect((await collector.collectGarbage([])).kept).toBe(0)
        expect(await store.keys('cas/')).toEqual([])
      },
    ), { numRuns: 24 })
  })

  it('unions every concurrent explicit grant and never propagates it to a linked private node', async () => {
    await fc.assert(fc.asyncProperty(fc.array(fc.integer({ min: 2, max: 18 }), { minLength: 2, maxLength: 18 }), async recipients => {
      const store = new MemoryBytesStore()
      const source = new ContentAddressedStore({ store, scope: scope(1) })
      const leaf = await source.put(utf8('private omitted source state'))
      const raw = encodeCasNode(utf8('selected source pointer'), [leaf]), hash = hashCasNode(raw)
      const publication = await source.beginPublication()
      await publication.cas.putRaw(hash, raw, 'private')
      await publication.finish({ owners: [{ owner: 'retained-source', roots: [hash] }] })
      await Promise.all(recipients.map(index => new ContentAddressedStore({ store, scope: scope(index) }).putRaw(hash, raw, 'private')))
      const collector = new ContentAddressedStore({ store, scope: scope(99) })
      await collector.collectGarbage([])
      for (const index of new Set(recipients)) {
        const reader = new ContentAddressedStore({ store, scope: scope(index), maxCacheEntries: 4 })
        reader.markPartial()
        const release = reader.retainReads()
        try {
          expect(await reader.ensureLoaded(hash, 'private')).toBe(true)
          expect(await reader.getRaw(hash, 'private')).toEqual(raw)
          expect(await reader.getRaw(leaf, 'private')).toBeNull()
          expect(reader.getSync(leaf, 'private')).toBeNull()
        } finally { release() }
      }
      expect(await collector.getRaw(hash)).toBeNull()
      expect(await store.keys('cas/')).toHaveLength(2)
    }), { numRuns: 24 })
  })
})
