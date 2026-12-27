import { readdirSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { expect, it } from 'vitest'
import { runTlaCheck } from './tla.js'

/** Search budgets of the models larger than the default. */
const bounds: Readonly<Record<string, { maxStates?: number; maxDepth?: number; timeout?: number }>> = {
  AuthorityModel: { timeout: 120_000 },
  BranchingAndInclusion: { maxStates: 200_000 },
  DerivedCommands: { maxStates: 600_000 },
  DomainBegins: { maxStates: 600_000, timeout: 120_000 },
  OrderedRules: { maxStates: 1_700_000, timeout: 400_000 },
  ProcessSchedule: { maxStates: 200_000, timeout: 120_000 },
  'ProcessSchedule-limits': { maxStates: 250_000, timeout: 180_000 },
  'ProcessSchedule-steps': { maxStates: 150_000, timeout: 120_000 },
  'ProcessSchedule-stops': { maxStates: 250_000, timeout: 180_000 },
  'ProcessSchedule-writes': { maxStates: 350_000, timeout: 180_000 },
  ProgramNotice: { timeout: 120_000 },
  'SideBySide-share': { timeout: 120_000 },
  'SideBySide-steady': { maxDepth: 100 },
  TerminalInput: { maxStates: 150_000 },
  VerifierFinality: { maxStates: 600_000, timeout: 180_000 },
}

const root = resolve(import.meta.dirname, '../../../specs/tla')

const files = readdirSync(root)

it('has a configuration for every model', () => {
  expect(files.filter(file => file.endsWith('.tla') && !files.includes(file.replace(/tla$/, 'cfg')))).toEqual([])
})

// `Model.cfg`, and `Model-other.cfg` for the same model with other bounds
for (const name of files.filter(file => file.endsWith('.cfg')).map(file => file.slice(0, -4)).sort()) {
  const { maxStates = 100_000, maxDepth = 48, timeout } = bounds[name] ?? {}
  it(`exhaustively verifies specs/tla/${name}.cfg`, async () => {
    const [source, config] = await Promise.all([
      readFile(resolve(root, `${name.split('-')[0]}.tla`), 'utf8'),
      readFile(resolve(root, `${name}.cfg`), 'utf8'),
    ])
    const result = await runTlaCheck({ source, config, maxStates, maxDepth })
    expect(result.verdict, `${name} failed: ${result.reason ?? ''} (${result.violationName ?? ''})`).toBe('proved')
  }, timeout)
}
