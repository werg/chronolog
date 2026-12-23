import { describe, expect, it } from 'vitest'
import { decodeCanonicalCbor, encodeCanonicalCbor, type ProtocolError } from './index.js'

describe('deterministic CBOR', () => {
  it('enforces bounds before allocation', () => {
    const encoded = encodeCanonicalCbor([1n, 2n, 3n])
    expect(() => decodeCanonicalCbor(encoded, { maxItems: 2 })).toThrowError(
      expect.objectContaining<Partial<ProtocolError>>({ code: 'CBOR_LIMIT_EXCEEDED' }),
    )
  })
})
