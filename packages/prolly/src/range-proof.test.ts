import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  buildProllyTree,
  decodeProllyRangeProof,
  encodeProllyRangeProof,
  nextPrefixBytes,
  proveProllyRange,
  verifyProllyRangeProof,
  type ProllyEntry,
} from './index.js'

const text = (b: Uint8Array) => new TextDecoder().decode(b)
const entry = (k: string, v: string): ProllyEntry => ({ key: utf8(k), value: utf8(v) })

describe('Prolly prefix/range completeness proofs', () => {
  it('proves empty trees, empty sub-ranges, middle prefixes, edges, and full-tree ranges with CBOR round-trip', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const domain = 'export:channel/production'

    // 1. Empty tree
    const emptyRoot = await buildProllyTree(cas, [], { keyMode: 'order-keyed', domain })
    const emptyProof = await proveProllyRange(cas, emptyRoot, { prefix: utf8('advisory/') })
    expect(emptyProof.entries).toHaveLength(0)
    expect(verifyProllyRangeProof(emptyRoot, emptyProof, { expectedPrefix: utf8('advisory/'), expectedDomain: domain }))
      .toMatchObject({ valid: true, count: 0, startIndex: 0, endIndex: 0 })

    // 2. Multi-level tree spanning release channel key namespaces
    const pairs: ProllyEntry[] = []
    for (let i = 0; i < 12; i++) pairs.push(entry(`advisory/adv-${String(i).padStart(2, '0')}`, `{"seq":${i + 1}}`))
    for (let i = 0; i < 10; i++) pairs.push(entry(`pkg/tool-${String(i).padStart(2, '0')}`, `{"pkg":${i}}`))
    for (let i = 0; i < 15; i++) pairs.push(entry(`std/mod-${String(i).padStart(2, '0')}`, `{"std":${i}}`))
    for (let i = 0; i < 8; i++) pairs.push(entry(`template/tpl-${String(i).padStart(2, '0')}`, `{"tpl":${i}}`))

    const root = await buildProllyTree(cas, pairs, {
      keyMode: 'order-keyed',
      domain,
      chunker: { targetSize: 4, minSize: 2, maxSize: 8 },
    })

    // Left-edge prefix (`advisory/`)
    const advProof = await proveProllyRange(cas, root, { prefix: utf8('advisory/') })
    expect(advProof.left).toBeUndefined()
    expect(advProof.right).toBeDefined()
    expect(advProof.entries.map(e => text(e.key))).toEqual(
      Array.from({ length: 12 }, (_, i) => `advisory/adv-${String(i).padStart(2, '0')}`),
    )
    const advRoundTripped = decodeProllyRangeProof(encodeProllyRangeProof(advProof))
    expect(verifyProllyRangeProof(root, advRoundTripped, { expectedPrefix: utf8('advisory/'), expectedDomain: domain }))
      .toMatchObject({ valid: true, count: 12, startIndex: 0, endIndex: 12 })

    // Middle prefix (`std/`)
    const stdProof = await proveProllyRange(cas, root, { prefix: utf8('std/') })
    expect(stdProof.left).toBeDefined()
    expect(stdProof.right).toBeDefined()
    expect(stdProof.entries).toHaveLength(15)
    expect(verifyProllyRangeProof(root, stdProof, { expectedPrefix: utf8('std/'), expectedDomain: domain }))
      .toMatchObject({ valid: true, count: 15, startIndex: 22, endIndex: 37 })

    // Right-edge prefix (`template/`)
    const tplProof = await proveProllyRange(cas, root, { prefix: utf8('template/') })
    expect(tplProof.left).toBeDefined()
    expect(tplProof.right).toBeUndefined()
    expect(tplProof.entries).toHaveLength(8)
    expect(verifyProllyRangeProof(root, tplProof, { expectedPrefix: utf8('template/'), expectedDomain: domain }))
      .toMatchObject({ valid: true, count: 8, startIndex: 37, endIndex: 45 })

    // Empty sub-ranges: below-min, between, above-max
    for (const missingPrefix of ['aaa/', 'shell/', 'zzz/']) {
      const p = await proveProllyRange(cas, root, { prefix: utf8(missingPrefix) })
      expect(p.entries).toHaveLength(0)
      expect(verifyProllyRangeProof(root, p, { expectedPrefix: utf8(missingPrefix), expectedDomain: domain }))
        .toMatchObject({ valid: true, count: 0 })
    }

    // Unbounded prefix (`0xff`)
    expect(nextPrefixBytes(new Uint8Array([0xff, 0xff]))).toBeNull()
    const fullProof = await proveProllyRange(cas, root, { prefix: new Uint8Array(0) })
    expect(fullProof.entries).toHaveLength(45)
    expect(verifyProllyRangeProof(root, fullProof, { expectedPrefix: new Uint8Array(0), expectedDomain: domain }))
      .toMatchObject({ valid: true, count: 45 })
  })

  it('rejects omission attacks, value tampering, boundary forgery, and hash-keyed trees', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const domain = 'export:channel/production'

    const hashRoot = await buildProllyTree(cas, [entry('a', '1')], { keyMode: 'hash-keyed', domain })
    await expect(proveProllyRange(cas, hashRoot, { prefix: utf8('a') })).rejects.toThrow('PROLLY_RANGE_ORDER_KEYED_REQUIRED')

    const entries: ProllyEntry[] = [
      entry('advisory/1', 'one'),
      entry('advisory/2', 'two'),
      entry('advisory/3', 'three'),
      entry('std/a', 'alpha'),
    ]
    const root = await buildProllyTree(cas, entries, { keyMode: 'order-keyed', domain })
    const proof = await proveProllyRange(cas, root, { prefix: utf8('advisory/') })

    // Mutation 1: Omit middle entry (security advisory suppression attack!)
    const omittedMiddle = { ...proof, entries: [proof.entries[0]!, proof.entries[2]!] }
    expect(verifyProllyRangeProof(root, omittedMiddle, { expectedPrefix: utf8('advisory/') }).valid).toBe(false)

    // Mutation 2: Omit first entry without shifting left boundary
    const omittedFirst = { ...proof, entries: proof.entries.slice(1) }
    expect(verifyProllyRangeProof(root, omittedFirst, { expectedPrefix: utf8('advisory/') }).valid).toBe(false)

    // Mutation 3: Omit last entry without shifting right boundary
    const omittedLast = { ...proof, entries: proof.entries.slice(0, -1) }
    expect(verifyProllyRangeProof(root, omittedLast, { expectedPrefix: utf8('advisory/') }).valid).toBe(false)

    // Mutation 4: Forge empty range by using non-adjacent boundaries
    const forgedEmpty = { ...proof, entries: [], left: proof.entries[0]!.entry }
    expect(verifyProllyRangeProof(root, forgedEmpty, { expectedPrefix: utf8('advisory/') }).valid).toBe(false)

    // Mutation 5: Tamper with value bytes
    const tamperedValue = {
      ...proof,
      entries: [
        { ...proof.entries[0]!, value: utf8('evil') },
        ...proof.entries.slice(1),
      ],
    }
    expect(verifyProllyRangeProof(root, tamperedValue, { expectedPrefix: utf8('advisory/') }).valid).toBe(false)

    // Mutation 6: Wrong domain or wrong prefix expectation
    expect(verifyProllyRangeProof(root, proof, { expectedDomain: 'export:other' }).valid).toBe(false)
    expect(verifyProllyRangeProof(root, proof, { expectedPrefix: utf8('std/') }).valid).toBe(false)
  })
})
