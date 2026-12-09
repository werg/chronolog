import { execFile } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { expect, it } from 'vitest'

const execute = promisify(execFile)

it('preserves reentrant kernel/user control and captured host state in the cross-module experiment', async () => {
  // The executable performs the uninterrupted/resumed comparisons, exact snapshot repeats,
  // and a negative control that intentionally forgets the host's RNG and emitted-event state.
  // Running it in a separate process also prevents a test worker's compiled-instance cache
  // from silently becoming part of its restoration contract.
  const { stdout } = await execute(process.execPath, [fileURLToPath(new URL('../../../tools/prototypes/cross-module-continuation.mjs', import.meta.url))], {
    encoding: 'utf8', timeout: 60_000, maxBuffer: 1024 * 1024,
  })
  const report: unknown = JSON.parse(stdout)
  expect(report).toMatchObject({
    format: 'chronolog-cross-module-probe-result/v1',
    checks: {
      freshInstances: true,
      sharedKernelMemory: true,
      reentrantKernelUserKernel: true,
      completedHostOperationsExactlyOnce: true,
      serializedHostEntropy: true,
      fixedScheduleSnapshotsEqual: true,
      changingQuantumSchedule: true,
      automaticallyInsertedSafePoints: false,
      actualLinuxKernel: false,
      concurrentSharedMemory: false,
      arbitraryHostImports: false,
    },
  })
  const cases = (report as { readonly cases: readonly { readonly quanta: number; readonly finalHash: string }[] }).cases
  expect(cases).toHaveLength(16)
  for (const result of cases) {
    expect(result.quanta).toBeGreaterThan(0)
    expect(result.finalHash).toMatch(/^[0-9a-f]{64}$/u)
  }
  expect(cases.some(result => result.quanta > 1)).toBe(true)
}, 90_000)
