import { constants, deflateRawSync } from 'node:zlib'
import { expect, it } from 'vitest'
import { inflate, unpack, unpackAhead } from './packed.js'

/** The same bytes in every run. */
let seed = 7
const next = (below: number): number => { seed = Math.imul(seed, 1_103_515_245) + 12_345 >>> 0; return (seed >>> 8) % below }
const some = (length: number): Uint8Array => Uint8Array.from({ length }, () => next(256))

const same = (bytes: Uint8Array, options: Parameters<typeof deflateRawSync>[1]): void => {
  expect(Buffer.from(inflate(deflateRawSync(bytes, options), bytes.length)).equals(bytes)).toBe(true)
}

it('unpacks what zlib packed: stored, with the fixed codes and with codes of its own', () => {
  const words = ['state ', 'tree ', 'a', '\0', 'é', 'vote ']
  for (let i = 0; i < 400; i++) {
    const bytes = i % 3 === 0 ? some(next(5000)) : new TextEncoder().encode(Array.from({ length: next(3000) }, () => words[next(1 + i % 6)]).join(''))
    same(bytes, { level: [0, 1, 6, 9][next(4)]!, strategy: [constants.Z_DEFAULT_STRATEGY, constants.Z_FIXED, constants.Z_HUFFMAN_ONLY, constants.Z_RLE][next(4)]! })
  }
  // Longer than a stored block can be, and than a copy can reach back
  for (const level of [0, 9]) same(Uint8Array.from({ length: 200_000 }, (_, i) => i * i >> 7), { level })
  same(new Uint8Array(70_000), { level: 9 })
})

it('refuses broken bytes and another size, and never writes past the size', () => {
  const bytes = new TextEncoder().encode('one vote for one root, '.repeat(200)), packed = deflateRawSync(bytes)
  for (const size of [0, bytes.length - 1, bytes.length + 1]) expect(() => inflate(packed, size)).toThrow('PACKED_BYTES')
  expect(() => inflate(packed.subarray(0, 9), bytes.length)).toThrow('PACKED_BYTES')
  expect(() => inflate(Uint8Array.of(7, 0, 0), 3)).toThrow('PACKED_BYTES')
  for (let i = 0; i < 3000; i++) {
    try { expect(inflate(some(next(200)), 100)).toHaveLength(100) } catch (err) { expect(String(err)).toContain('PACKED_BYTES') }
  }
  expect(new TextDecoder().decode(unpack({ size: bytes.length, base64: packed.toString('base64') }))).toBe('one vote for one root, '.repeat(200))
})

it('unpacks ahead with the runtime\'s own code to the same bytes, and refuses the same', async () => {
  const bytes = some(150_000), packed = { size: bytes.length, base64: deflateRawSync(bytes).toString('base64') }
  expect(Buffer.from(await unpackAhead(packed)).equals(bytes)).toBe(true)
  for (const size of [bytes.length - 1, bytes.length + 1]) await expect(unpackAhead({ ...packed, size })).rejects.toThrow('PACKED_BYTES')
  await expect(unpackAhead({ size: 3, base64: 'BwAA' })).rejects.toThrow()
})
