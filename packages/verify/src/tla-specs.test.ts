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
  'KeyholderLabels-circle': { expectedViolation: 'Progress' },
  'KeyholderLabels-early': { expectedViolation: 'NotEarly' },
  'KeyholderLabels-many': { expectedViolation: 'Progress' },
  'KeyholderLabels-one': { expectedViolation: 'OneValue' },
  'KeyholderLabels-own': { expectedViolation: 'NoChosenKey' },
  'KeyholderLabels-root': { expectedViolation: 'NoChosenKey' },
  'KeyholderLabels-unwanted': { expectedViolation: 'OnlyWanted' },
  KeyholderRounds: { maxStates: 400_000, timeout: 180_000 },
  'KeyholderRounds-again': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'CheckedOnce' },
  'KeyholderRounds-ahead': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'CountsRight' },
  'KeyholderRounds-budget': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'WithinNumbers' },
  'KeyholderRounds-copy': { expectedViolation: 'CountsRight' },
  'KeyholderRounds-early': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'CountsRight' },
  'KeyholderRounds-few': { expectedViolation: 'NotAlone' },
  'KeyholderRounds-live': { expectedViolation: 'CountsRight' },
  'KeyholderRounds-many': { expectedViolation: 'Progress' },
  'KeyholderRounds-one': { expectedViolation: 'OneValue' },
  'KeyholderRounds-other': { timeout: 120_000, expectedViolation: 'OneSet' },
  'KeyholderRounds-own': { expectedViolation: 'OneValue' },
  'KeyholderRounds-single': { timeout: 120_000, expectedViolation: 'NoSingles' },
  'KeyholderRounds-split': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'Progress' },
  'KeyholderRounds-stop': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'Progress' },
  'KeyholderRounds-unasked': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'WithinNumbers' },
  'KeyholderRounds-undeclared': { timeout: 120_000, expectedViolation: 'Progress' },
  OrderedRules: { maxStates: 1_700_000, timeout: 400_000 },
  PowersFinality: { maxStates: 400_000 },
  'PowersFinality-own': { maxStates: 400_000, expectedViolation: 'FinalStays' },
  'PowersFinality-reach': { maxStates: 400_000, expectedViolation: 'NeverAhead' },
  'PowersFinality-text-next': { maxStates: 400_000, expectedViolation: 'FinalStays' },
  PowersLimits: { maxStates: 400_000 },
  'PowersLimits-back': { maxStates: 400_000, expectedViolation: 'RefusedOnlyWhenUsedUp' },
  'PowersLimits-below': { maxStates: 400_000, expectedViolation: 'NeverMoreThanTheLimit' },
  'PowersLimits-free': { maxStates: 400_000, expectedViolation: 'TriesAreBounded' },
  'PowersLimits-fresh': { maxStates: 400_000, expectedViolation: 'NeverMoreThanTheLimit' },
  'PowersLimits-line': { maxStates: 400_000, expectedViolation: 'NeverMoreThanTheLimit' },
  'PowersLimits-record': { maxStates: 400_000, expectedViolation: 'CountIsOfTheSet' },
  PowersModel: { maxStates: 400_000, timeout: 180_000 },
  'PowersModel-above': { maxStates: 400_000, expectedViolation: 'RootReaches' },
  'PowersModel-admit': { maxStates: 400_000, expectedViolation: 'LetInByAdmit' },
  'PowersModel-claims': { maxStates: 400_000, expectedViolation: 'TenantsPeopleStayThere' },
  'PowersModel-decides': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-greatest': { maxStates: 400_000, expectedViolation: 'EveryRightHasARoot' },
  'PowersModel-here': { maxStates: 400_000, expectedViolation: 'LineIsLeast' },
  'PowersModel-joined': { maxStates: 400_000, expectedViolation: 'TenantsPeopleStayThere' },
  'PowersModel-left': { maxStates: 400_000, expectedViolation: 'LineIsLeast' },
  'PowersModel-lends': { maxStates: 400_000, expectedViolation: 'LineIsLeast' },
  'PowersModel-loop': { maxStates: 400_000, expectedViolation: 'NothingHangsOnItself' },
  'PowersModel-nexthand': { maxStates: 400_000, expectedViolation: 'MadeByReachesAll' },
  'PowersModel-owner': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-reach': { maxStates: 400_000, expectedViolation: 'NothingBegins' },
  'PowersModel-rules': { maxStates: 400_000 },
  'PowersModel-tenant': { maxStates: 400_000, timeout: 180_000 },
  'PowersModel-text-claims': { maxStates: 400_000, expectedViolation: 'NoEscalation' },
  'PowersModel-text-device': { maxStates: 400_000, expectedViolation: 'NoEscalation' },
  'PowersModel-text-ends': { maxStates: 400_000, expectedViolation: 'NobodyRobbed' },
  'PowersModel-text-gift': { maxStates: 400_000, expectedViolation: 'ChildStaysBelow' },
  'PowersModel-text-laws': { maxStates: 400_000, expectedViolation: 'NoEscalation' },
  'PowersModel-text-lends': { maxStates: 400_000, expectedViolation: 'NotPassedOn' },
  'PowersModel-text-madeby': { maxStates: 400_000, expectedViolation: 'MadeByReachesAll' },
  'PowersModel-text-tieddevice': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-tiedin': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-tiedline': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-yes': { maxStates: 400_000, expectedViolation: 'GivenComesFromGiven' },
  PowersProposals: { maxStates: 400_000 },
  'PowersProposals-basis': { maxStates: 400_000, expectedViolation: 'RulesOfNowAreMet' },
  'PowersProposals-gone': { maxStates: 400_000, expectedViolation: 'ReplacesWhatStands' },
  'PowersProposals-kept': { maxStates: 400_000, expectedViolation: 'NoBallotOfAnEndedRule' },
  'PowersProposals-reach': { maxStates: 400_000, expectedViolation: 'NeverBoth' },
  'PowersProposals-seal': { maxStates: 400_000 },
  'PowersProposals-sealafter': { maxStates: 400_000, expectedViolation: 'SealHolds' },
  'PowersProposals-sealbefore': { maxStates: 400_000, expectedViolation: 'SealHolds' },
  'PowersProposals-swept': { maxStates: 400_000, expectedViolation: 'NothingElseIsCleared' },
  'PowersProposals-voices': { maxStates: 400_000, expectedViolation: 'DecidedByItsOwnVoices' },
  PowersRules: { maxStates: 400_000 },
  'PowersRules-above': { maxStates: 400_000, expectedViolation: 'DecidedWhereItCounts' },
  'PowersRules-admit': { maxStates: 400_000, expectedViolation: 'OnlyVotersMakeVoters' },
  'PowersRules-agent': { maxStates: 400_000 },
  'PowersRules-always': { maxStates: 400_000, expectedViolation: 'SubtreeDecides' },
  'PowersRules-begin': { maxStates: 400_000, expectedViolation: 'DecidedWhereItCounts' },
  'PowersRules-begins': { maxStates: 400_000 },
  'PowersRules-body': { maxStates: 400_000, expectedViolation: 'OneBodyOneVoice' },
  'PowersRules-child': { maxStates: 400_000, expectedViolation: 'DecidedWhereItCounts' },
  'PowersRules-clear': { maxStates: 400_000, expectedViolation: 'RootIsNeverHeldUp' },
  'PowersRules-constitution': { maxStates: 400_000 },
  'PowersRules-fixed': { maxStates: 400_000, expectedViolation: 'FixedRuleHolds' },
  'PowersRules-gone': { maxStates: 400_000, expectedViolation: 'DecidedWhereItCounts' },
  'PowersRules-named': { maxStates: 400_000 },
  'PowersRules-noise': { maxStates: 400_000, expectedViolation: 'RootIsNeverHeldUp' },
  'PowersRules-noroot': { maxStates: 400_000, expectedViolation: 'DecidedWhereItCounts' },
  'PowersRules-notice': { maxStates: 400_000, expectedViolation: 'NoticeKept' },
  'PowersRules-reach': { maxStates: 400_000, expectedViolation: 'NeverDecided' },
  'PowersRules-relied': { maxStates: 400_000, expectedViolation: 'ReliedOnNeedsBoth' },
  'PowersRules-relies': { maxStates: 400_000 },
  'PowersRules-stop': { maxStates: 400_000, expectedViolation: 'NoStopForEver' },
  'PowersRules-stops': { maxStates: 400_000 },
  'PowersRules-text-nobody': { maxStates: 400_000, expectedViolation: 'RootIsNeverHeldUp' },
  'PowersRules-text-shut': { maxStates: 400_000, expectedViolation: 'RootIsNeverHeldUp' },
  'PowersRules-veto': { maxStates: 400_000, expectedViolation: 'RootIsNeverHeldUp' },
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
