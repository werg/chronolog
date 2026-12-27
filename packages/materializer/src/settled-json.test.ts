import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { jsonSize, jsonTextBytes, jsonTextBytesOf, sameJson, settleJson, withinJson } from './settled-json.js'

const values: JsonValue[] = [null, true, 0, -0, 1.5, 1e21, 1e-7, -12, '', 'a"\\\n\u0001\u007f\u2028é😀', '\ud800a\udc00', { '\udc00': 1 }, [], {}, [1, [2, { b: 1, a: [null] }]], { z: 1, a: { y: 'x', '10': 2, '9': 3 } }, { __proto__x: 1, é: 'e', '\n': 'n' }]

describe('settled JSON', () => {
  it('has the size, limits and form that canonical JSON gives', () => {
    for (const value of values) {
      const text = canonicalJson(value), size = jsonSize(value)
      expect(size.bytes).toBe(utf8(text).byteLength)
      const settled = settleJson(value)
      // Read from the text: names that are whole numbers come first in any object
      expect(JSON.stringify(settled)).toBe(JSON.stringify(JSON.parse(text)))
      expect(jsonSize(settled)).toEqual(size)
      expect(settleJson(settled)).toBe(settled)
      expect(sameJson(settled, value)).toBe(true)
      // The least limits that hold it, and one less of each
      const limits = { maxBytes: size.bytes, maxNodes: size.nodes, maxDepth: Math.max(1, size.depth) }
      expect(withinJson(size, limits)).toBe(true)
      expect(canonicalJson(value, limits)).toBe(text)
      for (const less of [{ maxBytes: size.bytes - 1 }, { maxNodes: size.nodes - 1 }]) {
        if (Object.values(less)[0] === 0) continue
        expect(withinJson(size, { ...limits, ...less })).toBe(false)
        expect(() => canonicalJson(value, { ...limits, ...less })).toThrow()
      }
    }
    expect(sameJson({ a: 1 }, { a: 2 })).toBe(false)
  })

  it('refuses what canonical JSON refuses', () => {
    for (const value of [undefined, NaN, Infinity, { a: undefined }, [undefined], () => 1, 1n, new Date(0), Array(2), Object.assign([1], { a: 1 })] as unknown as JsonValue[]) {
      expect(() => canonicalJson(value)).toThrow()
      expect(() => jsonSize(value)).toThrow()
      expect(() => settleJson(value)).toThrow()
    }
  })

  it('measures text from its bytes', () => {
    const every = Array.from({ length: 0x180 }, (_, i) => String.fromCharCode(i)).join('') + '😀\u2028'
    expect(jsonTextBytesOf(utf8(every)) + 2).toBe(utf8(JSON.stringify(every)).byteLength)
    expect(jsonTextBytes(every)).toBe(utf8(canonicalJson(every)).byteLength)
  })
})
