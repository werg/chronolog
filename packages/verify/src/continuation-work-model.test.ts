import { readFile } from 'node:fs/promises'
import { expect, it } from 'vitest'
import { runTlaCheck } from './tla.js'

const sourcePath = new URL('../../../specs/tla/ContinuationWork.tla', import.meta.url)
const configPath = new URL('../../../specs/tla/ContinuationWork.cfg', import.meta.url)

it('bounds shared work across module switches while preserving task slices across machine pauses', async () => {
  const [source, config] = await Promise.all([readFile(sourcePath, 'utf8'), readFile(configPath, 'utf8')])
  const result = await runTlaCheck({ source, config, maxStates: 100_000, maxDepth: 48 })
  expect(result.verdict, result.reason ?? result.violationName ?? undefined).toBe('proved')
  expect(result.distinctStates).toBeGreaterThan(100)
})

it.each([
  ['per-instance cap reset', "used' = used", "used' = 0", 'SharedBudget'],
  ['checkpoint refills task slice', "taskUsed' = taskUsed", "taskUsed' = 0", 'TaskSliceSurvivesMachinePauses'],
])('refutes %s', async (_label, guarded, weakened, invariant) => {
  const [source, config] = await Promise.all([readFile(sourcePath, 'utf8'), readFile(configPath, 'utf8')])
  expect(source).toContain(guarded)
  const result = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
  expect(result.verdict, result.reason ?? undefined).toBe('refuted')
  expect(result.violationName).toBe(invariant)
})
