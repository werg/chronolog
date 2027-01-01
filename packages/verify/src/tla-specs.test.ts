import { execFile } from 'node:child_process'
import { readdirSync } from 'node:fs'
import { resolve } from 'node:path'
import process from 'node:process'
import { promisify } from 'node:util'
import { expect, it } from 'vitest'
import type { TlaCheckVerdict } from './tla.js'

/** Search budgets of the models larger than the default, plus expected invariant violations for mutant configs. */
const bounds: Readonly<Record<string, { maxStates?: number; maxDepth?: number; timeout?: number; expectedViolation?: string }>> = {
  AuthorityModel: { timeout: 120_000 },
  'BranchRoots-twice': { expectedViolation: 'BegunOnce' },
  'BranchRoots-deep': { expectedViolation: 'LayersBounded' },
  'BranchRoots-leak': { expectedViolation: 'BranchIsolated' },
  'BranchRoots-noprune': { expectedViolation: 'CanonicalBranch' },
  'BranchRoots-orphan': { expectedViolation: 'ParentBeforeChild' },
  BranchingAndInclusion: { maxStates: 200_000 },
  DerivedCommands: { maxStates: 600_000 },
  DomainBegins: { maxStates: 600_000, timeout: 120_000 },
  'KeyholderCeremony-commit': { expectedViolation: 'HoldersAgree' },
  'KeyholderCeremony-date': { expectedViolation: 'NobodyRobbed' },
  'KeyholderCeremony-few': { expectedViolation: 'SomeHonestHolds' },
  'KeyholderCeremony-half': { expectedViolation: 'Stands' },
  'KeyholderCeremony-hand': { expectedViolation: 'EveryoneHolds' },
  'KeyholderCeremony-ignore': { expectedViolation: 'GetsReady' },
  'KeyholderCeremony-lack': { expectedViolation: 'Stands' },
  'KeyholderCeremony-late': { expectedViolation: 'Stands' },
  'KeyholderCeremony-nobox': { maxStates: 1_000_000, timeout: 180_000, expectedViolation: 'GetsReady' },
  'KeyholderCeremony-onepass': { expectedViolation: 'NobodyRobbed' },
  'KeyholderCeremony-pending': { expectedViolation: 'Stands' },
  'KeyholderCeremony-public': { expectedViolation: 'Stands' },
  'KeyholderCeremony-silence': { expectedViolation: 'ConvictedFaulty' },
  'KeyholderCeremony-stale': { expectedViolation: 'SomeHonestHolds' },
  'KeyholderCeremony-standing': { expectedViolation: 'ConvictedFaulty' },
  'KeyholderCeremony-unchecked': { expectedViolation: 'ConvictedFaulty' },
  'KeyholderJobs-budget': { expectedViolation: 'WithinBudget' },
  'KeyholderJobs-many': { expectedViolation: 'Progress' },
  'KeyholderJobs-one': { expectedViolation: 'OneValue' },
  'KeyholderJobs-own': { expectedViolation: 'OneValue' },
  'KeyholderJobs-unasked': { expectedViolation: 'WithinBudget' },
  'KeyholderLabels-circle': { expectedViolation: 'Progress' },
  'KeyholderLabels-early': { expectedViolation: 'NotEarly' },
  'KeyholderLabels-many': { expectedViolation: 'Progress' },
  'KeyholderLabels-one': { expectedViolation: 'OneValue' },
  'KeyholderLabels-own': { expectedViolation: 'NoChosenKey' },
  'KeyholderLabels-root': { expectedViolation: 'NoChosenKey' },
  'KeyholderLabels-unwanted': { expectedViolation: 'OnlyWanted' },
  OrderedRules: { maxStates: 1_700_000, timeout: 400_000 },
  'ProcessAccounts-starter': { expectedViolation: 'SentByWhoTyped' },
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

const files = readdirSync(root), model = resolve(import.meta.dirname, 'tla-model-process.ts'), run = promisify(execFile)

it('has a configuration for every model', () => {
  expect(files.filter(file => file.endsWith('.tla') && !files.includes(file.replace(/tla$/, 'cfg')))).toEqual([])
})

// Several at once, each on a processor of its own. `Model.cfg`, and `Model-other.cfg` for the same model with other bounds
for (const name of files.filter(file => file.endsWith('.cfg')).map(file => file.slice(0, -4)).sort()) {
  const { maxStates = 100_000, maxDepth = 48, timeout = 60_000, expectedViolation } = bounds[name] ?? {}
  it.concurrent(`exhaustively verifies specs/tla/${name}.cfg`, async ({ signal }) => {
    const { stdout } = await run(process.execPath, ['--import', 'tsx', model, root, name, String(maxStates), String(maxDepth)], { signal })
    const result = JSON.parse(stdout) as Pick<TlaCheckVerdict, 'verdict' | 'reason' | 'violationName'>
    if (expectedViolation !== undefined) {
      expect(result.verdict, `${name} mutant should violate ${expectedViolation}`).toBe('refuted')
      expect(result.violationName).toBe(expectedViolation)
    } else {
      expect(result.verdict, `${name} failed: ${result.reason ?? ''} (${result.violationName ?? ''})`).toBe('proved')
    }
  }, 2 * timeout)
}
