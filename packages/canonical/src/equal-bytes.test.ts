import { expect, it } from 'vitest'
import { equalBytes } from './bytes.js'

it('compares bytes equal at any alignment and any length, and unequal at any one changed byte', () => {
  const buffer = Uint8Array.from({ length: 4_100 }, (_, index) => (index * 7) % 256)
  const other = buffer.slice()
  for (const [offset, otherOffset, length] of [[0, 0, 4_096], [0, 0, 4_099], [1, 1, 4_090], [4, 0, 4_093], [2, 3, 17], [0, 0, 3], [0, 0, 0]] as const) {
    const left = buffer.subarray(offset, offset + length)
    const right = other.subarray(otherOffset, otherOffset + length)
    expect(equalBytes(left, right)).toBe(offset === otherOffset || length === 0)
    const same = other.slice(offset, offset + length)
    expect(equalBytes(left, same)).toBe(true)
    // One byte changed, wherever it is (a word's first or last byte, or the unaligned rest), is told apart
    for (const at of [0, 3, length >> 1, length - 3, length - 2, length - 1].filter(at => at >= 0 && at < length)) {
      same[at]! ^= 0x80
      expect(equalBytes(left, same)).toBe(false)
      expect(equalBytes(same, left)).toBe(false)
      same[at]! ^= 0x80
    }
  }
  expect(equalBytes(buffer.subarray(0, 8), buffer.subarray(0, 7))).toBe(false)
})
