import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { runTlaCheck } from './tla.js'

describe('finite-prefix conditional-tail model', () => {
  const load = async () => ({
    source: await readFile(new URL('../../../specs/tla/ContinuationPrefixes.tla', import.meta.url), 'utf8'),
    config: await readFile(new URL('../../../specs/tla/ContinuationPrefixes.cfg', import.meta.url), 'utf8'),
  })
  it('checks adoption, crash recovery, changed cuts, and release from accepted prefixes', async () => {
    const result = await runTlaCheck({ ...await load(), maxStates: 50_000, maxDepth: 48 })
    expect(result.verdict, result.reason ?? undefined).toBe('proved')
    expect(result.distinctStates).toBeGreaterThan(30)
  })
  it.each([
    ['trusting a forged interior', '/\\ checked + 1 # corruptAt', '/\\ TRUE', 'NoForgedPrefix'],
    ['adopting an unchecked candidate', 'checked = candidate /\\ candidateCut = cut', 'candidateCut = cut', 'NoUnverifiedAdoption'],
    ['releasing from a received candidate', "released' = head", "released' = candidate", 'NoUnverifiedRelease'],
  ])('refutes %s', async (_title, original, mutation, invariant) => {
    const input = await load()
    expect(input.source).toContain(original)
    const result = await runTlaCheck({ ...input, source: input.source.replace(original, mutation), maxStates: 50_000, maxDepth: 48 })
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe(invariant)
  })
})
