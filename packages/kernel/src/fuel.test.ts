import { describe, expect, it } from 'vitest'
import {
  DEFAULT_COST_SCHEDULE,
  SovereignFuelExhaustedError,
  SovereignFuelMeter,
} from './fuel.js'

describe('fuel', () => {
  it('meters deterministic UsageVector via SovereignFuelMeter jet, preserves usage on out-of-gas, and enforces verifier ceiling', () => {
    const meter = new SovereignFuelMeter({ budget: 1000, schedule: DEFAULT_COST_SCHEDULE })
    meter.charge('sqlSteps', 100) // 200
    meter.charge('pageReads', 5)  // 320 -> 520
    expect(meter.totalFuel).toBe(520)
    expect(meter.remaining).toBe(480)

    let caught: SovereignFuelExhaustedError | undefined
    try {
      meter.charge('pageWrites', 1) // +512 -> 1032 > 1000
    } catch (err) {
      if (err instanceof SovereignFuelExhaustedError) caught = err
    }
    expect(caught).toBeDefined()
    expect(caught?.totalFuel).toBe(1000)
    expect(caught?.usage.pageWrites).toBe(1)
    expect(caught?.usage.sqlSteps).toBe(100)
  })
})
