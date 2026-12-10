import { readFile } from 'node:fs/promises'
import { expect, it } from 'vitest'
import { runTlaCheck } from './tla.js'

const sourcePath = new URL('../../../specs/tla/ContinuationWork.tla', import.meta.url)
const configPath = new URL('../../../specs/tla/ContinuationWork.cfg', import.meta.url)

it('conserves callback work and outstanding interrupts through nested execution and checkpoints', async () => {
  const [source, config] = await Promise.all(['tla', 'cfg'].map(extension =>
    readFile(new URL('../../../specs/tla/InterruptWork.' + extension, import.meta.url), 'utf8')))
  const check = (model: string) => runTlaCheck({ source: model, config: config!, maxStates: 100_000, maxDepth: 48 })
  const result = await check(source!)
  expect(result.verdict, result.reason ?? result.violationName ?? undefined).toBe('proved')
  expect(result.distinctStates).toBeGreaterThan(30)
  for (const [guard, weakened, invariant] of [
    ["debt' = debt\n", "debt' = 0\n", 'NoLostCallbackWork'],
    ["stack' = stack\n", "stack' = <<>>\n", 'RealReturnsOnly'],
  ] as const) {
    expect(source).toContain(guard)
    const bad = await check(source!.replace(guard, weakened))
    expect(bad.verdict, bad.reason ?? undefined).toBe('refuted')
    expect(bad.violationName).toBe(invariant)
  }
})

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
