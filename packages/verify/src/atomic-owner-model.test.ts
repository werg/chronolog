import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import { runTlaCheck } from './tla.js'

async function model() {
  const root = resolve(import.meta.dirname, '../../..')
  return { source: await readFile(resolve(root, 'specs/tla/AtomicOwnerDomains.tla'), 'utf8'),
    config: await readFile(resolve(root, 'specs/tla/AtomicOwnerDomains.cfg'), 'utf8') }
}
describe('bounded shared-authority owner publication model', () => {
  it('checks crash, competing writes and captured reads', async () => {
    const result = await runTlaCheck({ ...await model(), maxStates: 100_000, maxDepth: 48 })
    expect(result.verdict, result.reason ?? undefined).toBe('proved')
    expect(result.distinctStates).toBeGreaterThan(20)
  })
  it.each([
    ["a' = target /\\ b' = target", "a' = target /\\ b' = b", 'AllOrNone'],
    ['pending /\\ base = revision', 'pending /\\ TRUE', 'NoStalePublication'],
    ["visible' = (readBase = revision)", "visible' = TRUE", 'CoherentRead'],
  ])('refutes weakening %s', async (guarded, weakened, invariant) => {
    const { source, config } = await model()
    expect(source).toContain(guarded)
    const result = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(result.verdict, result.reason ?? undefined).toBe('refuted')
    expect(result.violationName).toBe(invariant)
  })
})
