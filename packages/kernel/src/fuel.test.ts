import { describe, expect, it } from 'vitest'
import {
  computeTotalFuel,
  DEFAULT_COST_SCHEDULE,
  SovereignFuelExhaustedError,
  SovereignFuelMeter,
} from './fuel.js'

describe('fuel', () => {
  it('meters deterministic UsageVector via SovereignFuelMeter jet, preserves usage on out-of-gas, and enforces verifier ceiling', () => {
    const meter = new SovereignFuelMeter({ budget: 1000, schedule: DEFAULT_COST_SCHEDULE })
    meter.charge('sqlSteps', 100) // 200
    meter.charge('pageReads', 5)  // 40 -> 240
    meter.charge('pageWrites', 11) // 704 -> 944
    expect(meter.totalFuel).toBe(944)
    expect(meter.remaining).toBe(56)

    let caught: SovereignFuelExhaustedError | undefined
    try {
      meter.charge('pageWrites', 1) // +64 -> 1008 > 1000
    } catch (err) {
      if (err instanceof SovereignFuelExhaustedError) caught = err
    }
    expect(caught).toBeDefined()
    expect(caught?.totalFuel).toBe(1000)
    expect(caught?.usage.pageWrites).toBe(12)
    expect(caught?.usage.sqlSteps).toBe(100)
  })

  it('weighs bytes by their sum, however the charges were split', () => {
    const whole = new SovereignFuelMeter({ budget: 1000 }), split = new SovereignFuelMeter({ budget: 1000 })
    whole.charge('casBytes', 6500)
    for (let i = 0; i < 650; i++) split.charge('casBytes', 10)
    expect([whole.totalFuel, split.totalFuel, computeTotalFuel(split.snapshotUsage(), DEFAULT_COST_SCHEDULE)]).toEqual([101, 101, 101])
    whole.charge('casBytes', 1000 * 64 + 63 - 6500)
    expect(whole.totalFuel).toBe(1000)
    expect(() => { whole.charge('casBytes', 1) }).toThrow(SovereignFuelExhaustedError)
  })
})
