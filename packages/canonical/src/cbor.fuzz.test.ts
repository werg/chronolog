import { describe, expect, it } from 'vitest'

import {
  assertCanonicalCbor,
  encodeCanonicalCbor,
  canonicalCborSize,
  type CborMapKey,
  type CborValue,
  type DecodeLimits,
} from './cbor.js'
import { bytesToHex } from './bytes.js'

const limits: DecodeLimits = {
  maxBytes: 512,
  maxDepth: 12,
  maxArrayItems: 64,
  maxMapItems: 64,
  maxTextBytes: 256,
  maxBlobBytes: 256,
}

describe('canonical CBOR deterministic fuzz corpus', () => {
  it('round-trips generated bounded values', () => {
    const random = new FuzzRandom(0x43424f52)
    for (let index = 0; index < 2_000; index += 1) {
      const value = generatedValue(random, 0)
      const encoded = encodeCanonicalCbor(value)
      expect(canonicalCborSize(value)).toBe(encoded.length)
      expect(assertCanonicalCbor(encoded, limits)).toEqual(value)
    }
  })

  it('puts keys of any kind in the order of their encoded bytes, the shorter first', () => {
    const random = new FuzzRandom(0x6b657973)
    for (let index = 0; index < 1_000; index += 1) {
      const entries = new Map<string, readonly [CborMapKey, CborValue]>()
      for (let left = random.integer(0, 12); left > 0; left -= 1) {
        const text = random.text(random.integer(0, 70)), kind = index % 2 === 0 ? 0 : random.integer(0, 2)
        const key = kind === 0 ? text : kind === 1 ? BigInt(random.integer(-300, 300)) : random.bytes(random.integer(0, 5))
        entries.set(bytesToHex(encodeCanonicalCbor(key)), [key, BigInt(left)])
      }
      const inOrder = [...entries].sort(([a], [b]) => a.length - b.length || (a < b ? -1 : 1))
      const expected = inOrder.map(([key, [, value]]) => key + bytesToHex(encodeCanonicalCbor(value))).join('')
      expect(bytesToHex(encodeCanonicalCbor(new Map([...entries.values()]))).slice(2)).toBe(expected)
    }
  })

  it('fails closed or returns exactly canonical bytes for arbitrary inputs', () => {
    const random = new FuzzRandom(0xdec0de01)
    for (let index = 0; index < 5_000; index += 1) {
      const bytes = random.bytes(random.integer(0, 512))
      try {
        const decoded = assertCanonicalCbor(bytes, limits)
        expect(encodeCanonicalCbor(decoded)).toEqual(bytes)
      } catch (error) {
        expect(error).toBeInstanceOf(Error)
      }
    }
  })

  // The decoder is the whole canonical check: whatever it takes, the encoder must write the same way
  it('takes no changed encoding that the encoder would write otherwise', () => {
    const random = new FuzzRandom(0x6d757465)
    const heads = [0x18, 0x19, 0x1a, 0x1b, 0x38, 0x58, 0x78, 0x98, 0xb8, 0xc2, 0xc3, 0xbf, 0x9f, 0xf6, 0xf7, 0xfb, 0xef, 0xbb, 0x00]
    let taken = 0
    for (let index = 0; index < 4_000; index += 1) {
      // One key of each kind, so that no two are the same
      const value: CborValue = new Map<CborMapKey, CborValue>([
        [random.text(random.integer(0, 4)), generatedValue(random, 2)],
        [BigInt(random.integer(-30, 300)), '\ufeff\u00e9\u{1f600}'],
        [random.bytes(random.integer(0, 3)), 1n << 70n],
      ])
      const bytes = [...encodeCanonicalCbor(value)]
      for (let changes = random.integer(1, 3); changes > 0; changes -= 1) {
        const at = random.integer(0, bytes.length - 1), kind = random.integer(0, 3)
        if (kind === 0) bytes[at] = random.integer(0, 255)
        else if (kind === 1) bytes[at] = heads[random.integer(0, heads.length - 1)]!
        else if (kind === 2) bytes.splice(at, 0, heads[random.integer(0, heads.length - 1)]!)
        else bytes.splice(at, 1)
        if (bytes.length === 0) bytes.push(0)
      }
      const changed = Uint8Array.from(bytes)
      let decoded: CborValue
      try { decoded = assertCanonicalCbor(changed, limits) } catch { continue }
      taken += 1
      expect(encodeCanonicalCbor(decoded)).toEqual(changed)
    }
    expect(taken).toBeGreaterThan(200)
  })
})

function generatedValue(random: FuzzRandom, depth: number): CborValue {
  const variants = depth >= 4 ? 5 : 7
  switch (random.integer(0, variants - 1)) {
    case 0: return null
    case 1: return random.boolean()
    case 2: return BigInt(random.integer(-1_000_000, 1_000_000))
    case 3: return random.text(random.integer(0, 24))
    case 4: return random.bytes(random.integer(0, 24))
    case 5: return Array.from(
      { length: random.integer(0, 8) },
      () => generatedValue(random, depth + 1),
    )
    default: {
      const result = new Map<bigint, CborValue>()
      for (let index = 0; index < random.integer(0, 8); index += 1) {
        result.set(BigInt(index), generatedValue(random, depth + 1))
      }
      return result
    }
  }
}

class FuzzRandom {
  constructor(private state: number) {}
  next(): number {
    let value = this.state | 0
    value ^= value << 13
    value ^= value >>> 17
    value ^= value << 5
    this.state = value >>> 0
    return this.state
  }
  integer(minimum: number, maximum: number): number {
    return minimum + (this.next() % (maximum - minimum + 1))
  }
  boolean(): boolean { return (this.next() & 1) === 1 }
  bytes(length: number): Uint8Array {
    return Uint8Array.from({ length }, () => this.next() & 0xff)
  }
  text(length: number): string {
    return Array.from({ length }, () => String.fromCodePoint(32 + (this.next() % 95))).join('')
  }
}
