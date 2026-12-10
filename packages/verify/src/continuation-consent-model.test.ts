import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { runTlaCheck } from './tla.js'

describe('conditional execution of pinned continuations', () => {
  const load = async () => ({
    source: await readFile(new URL('../../../specs/tla/ContinuationConsent.tla', import.meta.url), 'utf8'),
    config: await readFile(new URL('../../../specs/tla/ContinuationConsent.cfg', import.meta.url), 'utf8'),
  })
  it('checks local consent and independent predecessor execution across rotation', async () => {
    const result = await runTlaCheck({ ...await load(), maxStates: 10_000, maxDepth: 32 })
    expect(result.verdict, result.reason ?? undefined).toBe('proved')
    expect(result.distinctStates).toBeGreaterThan(20)
  })
  it.each([
    ['a signed predecessor', 'parent <= executed', '(parent <= executed \\/ parent = claimed)', 'NoClaimedParent'],
    ['a missing installation', 'granted /\\ installed /\\ public /\\ mayRun', 'granted /\\ public /\\ mayRun', 'LocalConsent'],
    ['a private request', 'granted /\\ installed /\\ public /\\ mayRun', 'granted /\\ installed /\\ mayRun', 'LocalConsent'],
    ['a claims-only execution', 'granted /\\ installed /\\ public /\\ mayRun', 'granted /\\ installed /\\ public', 'LocalConsent'],
  ])('refutes %s', async (_title, original, mutation, expected) => {
    const input = await load()
    expect(input.source).toContain(original)
    const result = await runTlaCheck({ ...input, source: input.source.replace(original, mutation), maxStates: 10_000, maxDepth: 32 })
    expect(result.verdict, result.reason ?? undefined).toBe('refuted')
    expect(result.violationName).toBe(expected)
  })
})
