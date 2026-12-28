import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { claimNote } from '@chronolog/derivations'
import { entryBy } from '../../kernel/src/entry.fixture.js'
import { DerivationClaimIndex } from './derivation-table.js'
import { encodeHotPages, parseHotPages } from './hot-pages.js'
import { WASI_PROC_V3_PROFILE } from './wasi-proc-v3.js'

const ref = (h: string) => `cas:sha256-${h}`

describe('working sets as claim advice (docs/LAZY_MEMORY.md, D)', () => {
  it('a signed claim carries the advice beside its read set, and the claim index keeps it', () => {
    const seed = new Uint8Array(32).fill(7)
    const drv = 'd'.repeat(64)
    const context = { reads: ref('e'.repeat(64)), hotPages: ref('a'.repeat(64)) }
    const claimed = (derivationHash: string, context: object) => entryBy(seed, 1000, { notes: [claimNote({ kind: 'execution', derivationHash, outputRoot: ref('b'.repeat(64)), runtime: WASI_PROC_V3_PROFILE, context })] })
    const index = new DerivationClaimIndex()
    index.ingest(claimed(drv, context), 'public')
    expect(index.claims(drv)).toMatchObject([{ readsRoot: context.reads, hotPages: context.hotPages }])
    // Malformed advice is dropped, the claim kept
    index.ingest(claimed('f'.repeat(64), { ...context, hotPages: 'x' }), 'public')
    expect(index.claims('f'.repeat(64))).toHaveLength(1)
    expect(index.claims('f'.repeat(64))[0]!.hotPages).toBeUndefined()
  })

  it('advice nodes are bounded and parsed strictly', () => {
    const bytes = encodeHotPages([{ from: 'a'.repeat(64), to: ['b'.repeat(64)], pages: [3, 0, 1, 2, 9] }])!
    expect(parseHotPages(bytes)).toEqual([{ from: 'a'.repeat(64), to: ['b'.repeat(64)], pages: [0, 1, 2, 3, 9] }])
    expect(encodeHotPages([{ from: null, to: [], pages: [1] }])).toBeNull()
    const forged = (pages: unknown) => utf8(JSON.stringify({ format: 'chronolog-hot-pages/v1', pageSize: 4096, sets: [{ from: null, to: ['b'.repeat(64)], pages }] }))
    expect(parseHotPages(forged([[0, 1025]]))).toBeNull()
    expect(parseHotPages(forged([[-1, 1]]))).toBeNull()
    expect(parseHotPages(forged([[0, 0]]))).toBeNull()
  })
})
