import { FoldInterruptedError } from '@chronolog/kernel'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { FoldRetries } from './fold-retries.js'

const MINUTE = 60_000, A = 'a'.repeat(64), ENTRY = '1'.repeat(64)

/** A domain `d` whose fold ends as `outcome` says; `steps` counts how often the step of its entry ran. */
function domain(outcome: () => FoldInterruptedError | null) {
  const waits = new Map<string, () => void>()
  const at = { visible: true, bound: 'p1', tries: 0, steps: 0, put: (hash: string) => { waits.get(hash)?.() } }
  const fold = () => {
    at.tries++
    let error: FoldInterruptedError | null
    try {
      retries.begin(ENTRY, () => at.bound)
      at.steps++
      error = outcome()
    } catch (held) { error = new FoldInterruptedError({ ...(held as FoldInterruptedError), cause: held }) }
    if (error?.reason === 'host-fault') retries.failed('d', error, at.bound)
    retries.ended('d', error)
  }
  const retries = new FoldRetries({
    visible: () => at.visible,
    whenWritten: ([hash], came) => { waits.set(hash!, came); return () => { waits.delete(hash!) } },
    goOn: async () => { fold() },
  })
  return { at, fold, retries }
}
const fault = () => new FoldInterruptedError({ reason: 'host-fault', factId: ENTRY, detail: 'out of memory' })
const lacks = () => new FoldInterruptedError({ reason: 'missing-content', factId: ENTRY, missing: [A] })

describe('when a stopped fold is tried again', () => {
  beforeEach(() => { vi.useFakeTimers() })
  afterEach(() => { vi.useRealTimers() })

  it('asks for missing content every two minutes at most, and goes on at once when it is written', async () => {
    let here = false
    const { at, fold, retries } = domain(() => (here ? null : lacks()))
    fold()
    await vi.advanceTimersByTimeAsync(10 * MINUTE)
    // While the wait doubles nine, then one every two minutes
    expect(at.steps).toBeGreaterThanOrEqual(11)
    expect(at.steps).toBeLessThanOrEqual(13)
    // Where syncs try as often, no other tries are made
    const till = at.steps
    fold()
    for (let i = 1; i < 60; i++) { await vi.advanceTimersByTimeAsync(MINUTE); fold() }
    expect(at.steps).toBe(till + 60)
    const before = at.steps
    here = true
    at.put(A)
    await vi.advanceTimersByTimeAsync(1)
    expect(at.steps).toBe(before + 1)
    // Nothing is waited for any more
    at.put(A)
    await vi.advanceTimersByTimeAsync(60 * MINUTE)
    expect(at.steps).toBe(before + 1)
    here = false
    fold()
    await retries.look(async () => false)
    await vi.advanceTimersByTimeAsync(1)
    expect(at.steps).toBe(before + 2)
    // Another tab has it by now
    here = true
    await retries.look(async hash => hash === A)
    await vi.advanceTimersByTimeAsync(1)
    expect(at.steps).toBe(before + 3)
    retries.close()
  })

  it('runs a step that ends in a fault three times, then after 5, 10, 20 and 40 minutes and every hour', async () => {
    const { at, fold, retries } = domain(fault)
    fold()
    await vi.advanceTimersByTimeAsync(4 * MINUTE)
    expect(at.steps).toBe(3)
    expect(retries.rests(ENTRY)).toBe(true)
    // Other folds of the domain stop there without running it
    for (let i = 0; i < 20; i++) fold()
    expect(at.steps).toBe(3)
    await vi.advanceTimersByTimeAsync(74 * MINUTE)
    expect(at.steps).toBe(7)
    await vi.advanceTimersByTimeAsync(24 * 60 * MINUTE)
    expect(at.steps).toBeLessThanOrEqual(7 + 24)
    retries.close()
    const last = at.steps
    await vi.advanceTimersByTimeAsync(24 * 60 * MINUTE)
    expect(at.steps).toBe(last)
  })

  it('does not run it while nobody looks at the page', async () => {
    const { at, fold, retries } = domain(fault)
    at.visible = false
    fold()
    await vi.advanceTimersByTimeAsync(3 * 60 * MINUTE)
    expect(at.steps).toBe(1)
    at.visible = true
    await vi.advanceTimersByTimeAsync(5 * MINUTE)
    expect(at.steps).toBe(3)
    at.visible = false
    await vi.advanceTimersByTimeAsync(3 * 60 * MINUTE)
    expect(at.steps).toBe(3)
    at.visible = true
    await vi.advanceTimersByTimeAsync(MINUTE)
    expect(at.steps).toBe(4)
    retries.close()
  })

  it('runs it at once with another program, and when something it may rest on came', async () => {
    const { at, fold, retries } = domain(fault)
    fold()
    await vi.advanceTimersByTimeAsync(4 * MINUTE)
    at.bound = 'p2'
    fold()
    expect(at.steps).toBe(4)
    await vi.advanceTimersByTimeAsync(4 * MINUTE)
    expect(at.steps).toBe(6)
    retries.lift('d')
    fold()
    expect(at.steps).toBe(7)
    retries.close()
  })
})
