import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor } from '@chronolog/canonical'
import { cborToJson, encodeCanonicalJsonCbor, JSON_MAX_VALUES, jsonToCbor, normalizeJsonValue } from './json.js'
import { CONTROL_TOPICS, DEFAULT_GENESIS_LIMITS, isControlTopic } from './reducers.js'

/** Bounded JSON values and the control topics (carried over from the deleted v2 codec suite). */
describe('JSON values and control topics', () => {
  it('never encodes an object as a number: an object whose only key is $f is escaped', () => {
    const hex = (v: Parameters<typeof encodeCanonicalJsonCbor>[0]) => bytesToHex(encodeCanonicalJsonCbor(v))
    // The number 1.5 and the object {"$f":"1.5"} were the same bytes (and the object decoded as 1.5)
    expect(hex({ $f: '1.5' })).not.toBe(hex(1.5))
    expect(hex({ v: { $f: '1.5' } })).not.toBe(hex({ v: 1.5 }))
    for (const value of [1.5, { $f: '1.5' }, { $f: 2 }, { $f: { $f: '0.25' } }, { $f: [0.5] }, { $f: '1.5', other: 1 }, [{ $f: null }, 2.75]]) {
      const bytes = encodeCanonicalJsonCbor(value)
      expect(cborToJson(assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS))).toEqual(value)
    }
    // Floats keep their encoding; a two-key object with $f is an ordinary map
    expect(hex(1.5)).toBe(bytesToHex(encodeCanonicalCbor(new Map([['$f', '1.5']]))))
    expect(jsonToCbor({ $f: '1.5', other: 1 })).toEqual(new Map<string, unknown>([['$f', '1.5'], ['other', 1n]]))
    // The nearest malformed forms are refused rather than read as a number or an object
    expect(() => cborToJson(new Map([['$f', ['a', 'b']]]))).toThrow('Invalid $f object encoding')
    expect(() => cborToJson(new Map([['$f', 2n]]))).toThrow('Invalid float encoding')
    expect(() => cborToJson(new Map([['$f', '2']]))).toThrow('Invalid float encoding')
  })

  it('rejects non-JSON / non-finite / -0 values cleanly', () => {
    expect(normalizeJsonValue(-0)).toBe(0)
    expect(() => normalizeJsonValue(Number.NaN)).toThrow()
    expect(() => normalizeJsonValue(Number.POSITIVE_INFINITY)).toThrow()
    expect(() => normalizeJsonValue(undefined)).toThrow()
  })

  it('bounds JSON values generously: by values far past the old 16,384, under the byte limits', () => {
    // 20,000 rows x 5 values (an SQL batch of 20,000 inserts): 100,001 values, accepted.
    const rows = Array.from({ length: 20_000 }, (_, i) => ({ id: i, body: 'x', ok: true, n: i }))
    expect((normalizeJsonValue({ rows }) as { rows: unknown[] }).rows).toHaveLength(20_000)
    const tooMany = { values: new Array<number>(JSON_MAX_VALUES).fill(0) }
    expect(() => normalizeJsonValue(tooMany)).toThrow('Value exceeds depth/node limits')
    expect(DEFAULT_GENESIS_LIMITS).toMatchObject({ maxMemoryBytes: 256 * 1024 * 1024, maxTopicStateBytes: 16 * 1024 * 1024, maxUpdatesPerOp: 64 })
  })

  it('names only the control topics a standard program still reads; `$admission` left with the v2 records profile', () => {
    expect([...CONTROL_TOPICS]).toEqual(['$reducers', '$keys', '$publications', '$builders'])
    expect(isControlTopic('$admission')).toBe(false)
    expect(isControlTopic('$keys')).toBe(true)
  })
})
