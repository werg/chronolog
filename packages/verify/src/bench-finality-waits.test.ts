import { describe, expect, it } from 'vitest'
import { BENCH_FINALITY_WAITS, benchFinalityWaits, countFinalityWaits } from './bench-finality-waits.js'

describe('benchmarks wait for finality only where listed', () => {
  it('finds no whenFinal( call in bench/*.ts or check-bench-regression.ts beyond the allowlist', () => {
    // The counter sees a call, and only a call
    expect(countFinalityWaits("await app.whenFinal('authority')\nawait app.whenFinal(AUTHORITY_DOMAIN)")).toBe(2)
    expect(countFinalityWaits('await app.sync() // no whenFinal here')).toBe(0)
    // An unlisted call fails, and so does a listed one that went away (a stale entry)
    expect(benchFinalityWaits()).toEqual(Object.fromEntries(Object.entries(BENCH_FINALITY_WAITS).map(([file, { calls }]) => [file, calls])))
    for (const { reason } of Object.values(BENCH_FINALITY_WAITS)) expect(reason.length).toBeGreaterThan(0)
  })
})
