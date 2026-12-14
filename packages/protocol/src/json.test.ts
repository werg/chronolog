import { describe, expect, it } from 'vitest'
import { JSON_MAX_VALUES, normalizeJsonValue } from './json.js'
import { CONTROL_TOPICS, DEFAULT_GENESIS_LIMITS, isControlTopic } from './reducers.js'

/** Bounded JSON values and the control topics (carried over from the deleted v2 codec suite). */
describe('JSON values and control topics', () => {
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
