/**
 * Layer 3: `ProllyMemoryTree` re-chunks only what a mutation touched, and its root is always the
 * root a whole build of the same entries gives (`prollyTreeRoot`, which equals `buildProllyTree`).
 * Random batches of sets and deletes, in both key modes, with a small chunker (deep trees from few
 * entries) and the default one; every intermediate tree is checked, and the tree a mutation
 * started from is left as it was.
 */
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { ProllyMemoryTree, prollyTreeRoot } from '@chronolog/prolly'
import type { ProllyKeyMode, ProllyMutation } from '@chronolog/prolly'

const arbMutation = (keys: number): fc.Arbitrary<ProllyMutation> =>
  fc.oneof(
    { weight: 3, arbitrary: fc.record({ type: fc.constant('set' as const), key: fc.integer({ min: 0, max: keys - 1 }).map(k => utf8(`k${k}`)), value: fc.integer({ min: 0, max: 3 }).map(v => utf8(`v${v}`)) }) },
    { weight: 1, arbitrary: fc.record({ type: fc.constant('delete' as const), key: fc.integer({ min: 0, max: keys - 1 }).map(k => utf8(`k${k}`)) }) },
  )

function apply(model: Map<string, Uint8Array>, batch: readonly ProllyMutation[]): void {
  for (const m of batch) {
    const k = new TextDecoder().decode(m.key)
    if (m.type === 'set') model.set(k, m.value)
    else model.delete(k)
  }
}

const wholeRoot = (model: Map<string, Uint8Array>, keyMode: ProllyKeyMode, chunker?: { targetSize: number; minSize: number; maxSize: number }): string =>
  prollyTreeRoot([...model].map(([k, v]) => ({ key: utf8(k), value: v })), { keyMode, domain: 'memory-tree', ...(chunker !== undefined ? { chunker } : {}) })

describe('ProllyMemoryTree', () => {
  for (const keyMode of ['order-keyed', 'hash-keyed'] as const) {
    it(`mutates to the root a whole build gives (${keyMode}, a small chunker)`, async () => {
      const chunker = { targetSize: 4, minSize: 2, maxSize: 8 }
      await fc.assert(
        fc.asyncProperty(fc.array(fc.array(arbMutation(300), { minLength: 1, maxLength: 40 }), { minLength: 1, maxLength: 12 }), async batches => {
          const model = new Map<string, Uint8Array>()
          let tree = ProllyMemoryTree.build([], { keyMode, domain: 'memory-tree', chunker })
          for (const batch of batches) {
            const before = tree.root
            const next = tree.mutate(batch)
            expect(tree.root).toBe(before)
            apply(model, batch)
            tree = next
            expect(tree.root).toBe(wholeRoot(model, keyMode, chunker))
            expect(tree.size).toBe(model.size)
          }
        }),
        { numRuns: 60 },
      )
    })
  }

  it('keeps the default chunker root across sparse edits of a large tree', async () => {
    const model = new Map<string, Uint8Array>()
    for (let i = 0; i < 3_000; i++) model.set(`k${i}`, utf8(`v${i}`))
    let tree = ProllyMemoryTree.build([...model].map(([k, v]) => ({ key: utf8(k), value: v })), { keyMode: 'order-keyed', domain: 'memory-tree' })
    expect(tree.root).toBe(wholeRoot(model, 'order-keyed'))
    await fc.assert(
      fc.asyncProperty(fc.array(arbMutation(3_500), { minLength: 1, maxLength: 20 }), async batch => {
        tree = tree.mutate(batch)
        apply(model, batch)
        expect(tree.root).toBe(wholeRoot(model, 'order-keyed'))
      }),
      { numRuns: 25 },
    )
  })
})
