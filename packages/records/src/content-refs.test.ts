import { expect, it } from 'vitest'
import { contentResourceHashes, mayNameContent } from './content-refs.js'

it('finds a mark in the bytes of every value that names content, and none in amounts and digests', () => {
  const hash = 'ab'.repeat(32), bytes = (value: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(value))
  const references = [`cas:sha256-${hash}`, { profile: 'chronolog-blob-v2', hash }, { profile: 'chronolog-content-map/v1', hash }, { profile: 'authored-content-v1', applicationId: hash, id: hash }]
  for (const value of references) {
    expect(contentResourceHashes([value])).toEqual([hash])
    expect(mayNameContent(bytes({ ccas: 'pprofil', value }))).toBe(true)
  }
  for (const value of [{ balances: { gold: 12 } }, 'ca', 'cas', 'pro file', '']) expect(mayNameContent(bytes(value))).toBe(false)
})
