import { execFile } from 'node:child_process'
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join, resolve } from 'node:path'
import process from 'node:process'
import { promisify } from 'node:util'
import { expect, it } from 'vitest'
import { ownedTempDir } from '../../../tools/lib/owned-temp.ts'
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
  'ExecutorCall-known': { expectedViolation: 'AskedBlind' },
  'ExecutorCall-late': { expectedViolation: 'AskedBlind' },
  'ExecutorCall-now': { expectedViolation: 'AskedBlind' },
  'ExecutorCall-omit': { expectedViolation: 'NobodyLeftOut' },
  'ExecutorCall-pick': { expectedViolation: 'NoChoice' },
  'ExecutorCall-pool': { expectedViolation: 'PoolBlind' },
  'ExecutorCall-reaches': { expectedViolation: 'NeverForOthers' },
  'Firing-again': { expectedViolation: 'ActsOnce' },
  'Firing-arrival': { expectedViolation: 'InTurn' },
  'Firing-changed': { expectedViolation: 'OneDeed' },
  'Firing-noend': { expectedViolation: 'NothingAfterTheEnd' },
  'Firing-overwritten': { expectedViolation: 'NobodyRobbed' },
  'EngineLife-back': { expectedViolation: 'OutIsOut' },
  'EngineLife-endless': { expectedViolation: 'FewRuns' },
  'EngineLife-few': { expectedViolation: 'NobodyFramed' },
  'EngineLife-late': { expectedViolation: 'SilentAfterAWord' },
  'EngineLife-listeners': { expectedViolation: 'ExactlySo' },
  'EngineLife-reaches': { expectedViolation: 'OnlyFirst' },
  'EngineLife-two': { expectedViolation: 'NobodyFramed' },
  GroupKept: { maxStates: 1_500_000, timeout: 400_000 },
  'GroupKept-back': { expectedViolation: 'StopsOnce' },
  'GroupKept-endless': { expectedViolation: 'FewReplaced' },
  'GroupKept-few': { expectedViolation: 'WordStays' },
  'GroupKept-handed': { expectedViolation: 'OnlyByOneEpoch' },
  'GroupKept-kept': { expectedViolation: 'StopsOnce' },
  'GroupKept-one': { expectedViolation: 'NobodyFramed' },
  'GroupKept-reaches': { expectedViolation: 'NobodyNew' },
  'GroupKept-spares': { expectedViolation: 'OnlyDealtAnew' },
  'GroupKept-weaker': { expectedViolation: 'OnlyByOneEpoch' },
  'GroupLife-after': { expectedViolation: 'OneOutput' },
  'GroupLife-early': { expectedViolation: 'OneOutput' },
  'GroupLife-endless': { expectedViolation: 'FewTries' },
  'GroupLife-framed': { expectedViolation: 'NobodyFramed' },
  'GroupLife-one': { expectedViolation: 'HonestBehindDone' },
  'GroupLife-reaches': { expectedViolation: 'OnlyFirst' },
  'GroupLife-reused': { expectedViolation: 'Hidden' },
  'GroupLife-swap': { expectedViolation: 'Hidden' },
  'GroupLife-two': { expectedViolation: 'Hidden' },
  'GroupLife-unchecked': { expectedViolation: 'RightOrNothing' },
  'GroupLife-weaker': { expectedViolation: 'Hidden' },
  'GroupOpens-common': { expectedViolation: 'Right' },
  'GroupOpens-hasty': { expectedViolation: 'Enough' },
  'GroupOpens-names': { expectedViolation: 'Right' },
  'GroupOpens-reaches': { expectedViolation: 'NeverTwo' },
  'GroupOpens-told': { expectedViolation: 'Right' },
  'GroupOpens-two': { expectedViolation: 'Right' },
  'GroupReveals-again': { expectedViolation: 'OneOutput' },
  'GroupReveals-early': { expectedViolation: 'Settled' },
  'GroupReveals-few': { expectedViolation: 'Right' },
  'GroupReveals-reaches': { expectedViolation: 'NeverGiven' },
  'GroupReveals-some': { expectedViolation: 'Right' },
  'GroupReveals-three': { expectedViolation: 'Right' },
  HiddenAsks: { maxStates: 400_000, timeout: 180_000 },
  'HiddenAsks-again': { expectedViolation: 'FewADay' },
  'HiddenAsks-any': { expectedViolation: 'FewADay' },
  'HiddenAsks-hasty': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'FewADay' },
  'HiddenAsks-linked': { expectedViolation: 'NobodyLinked' },
  'HiddenAsks-reaches': { expectedViolation: 'NeverAll' },
  HiddenNames: { maxStates: 400_000, timeout: 180_000 },
  'HiddenNames-copied': { expectedViolation: 'OwnProof' },
  'HiddenNames-endless': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'GoesInTime' },
  'HiddenNames-name': { expectedViolation: 'BarHolds' },
  'HiddenNames-old': { maxStates: 400_000, timeout: 180_000, expectedViolation: 'GoesInTime' },
  'HiddenNames-own': { expectedViolation: 'Alike' },
  'HiddenNames-reaches': { expectedViolation: 'NobodyLied' },
  'HiddenNames-scope': { expectedViolation: 'OnePlace' },
  'HiddenNames-slips': { expectedViolation: 'BarHolds' },
  'HiddenTolerance-after': { expectedViolation: 'Alike' },
  'HiddenTolerance-any': { expectedViolation: 'Alike' },
  'HiddenTolerance-less': { expectedViolation: 'AsMuchAsWanted' },
  'HiddenTolerance-reaches': { expectedViolation: 'NeverBoth' },
  'HiddenTolerance-refused': { expectedViolation: 'Alike' },
  'HiddenTolerance-tries': { expectedViolation: 'Alike' },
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
  SeatWait: { maxStates: 1_000_000, timeout: 180_000 },
  'SeatWait-few': { expectedViolation: 'ALiarGoes' },
  'SeatWait-reaches': { expectedViolation: 'NeverHonest' },
  'SeatWait-unasked': { expectedViolation: 'ALiarGoes' },
  'SeatWait-unnamed': { expectedViolation: 'ALiarGoes' },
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
  'PowersModel-agents': { maxStates: 400_000, timeout: 180_000 },
  'PowersModel-claims': { maxStates: 400_000, expectedViolation: 'TenantsPeopleStayThere' },
  'PowersModel-decides': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-endsbyloan': { maxStates: 400_000, expectedViolation: 'NobodyRobbed' },
  'PowersModel-equals': { maxStates: 400_000, timeout: 180_000 },
  'PowersModel-greatest': { maxStates: 400_000, expectedViolation: 'EveryRightHasARoot' },
  'PowersModel-guest': { maxStates: 400_000 },
  'PowersModel-here': { maxStates: 400_000, expectedViolation: 'LineIsLeast' },
  'PowersModel-joined': { maxStates: 400_000, expectedViolation: 'TenantsPeopleStayThere' },
  'PowersModel-left': { maxStates: 400_000, expectedViolation: 'LineIsLeast' },
  'PowersModel-lends': { maxStates: 400_000, expectedViolation: 'LineIsLeast' },
  'PowersModel-loanin': { maxStates: 400_000, expectedViolation: 'LoanLetsNobodyIn' },
  'PowersModel-loop': { maxStates: 400_000, expectedViolation: 'NothingHangsOnItself' },
  'PowersModel-never': { maxStates: 400_000, expectedViolation: 'NeverIsNeverLent' },
  'PowersModel-nexthand': { maxStates: 400_000, expectedViolation: 'MadeByReachesAll' },
  'PowersModel-owner': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-reach': { maxStates: 400_000, expectedViolation: 'NothingBegins' },
  'PowersModel-rekey': { maxStates: 400_000, expectedViolation: 'OldKeysLoansAreDead' },
  'PowersModel-rekeydevice': { maxStates: 400_000, expectedViolation: 'OldKeysLoansAreDead' },
  'PowersModel-rekeylast': { maxStates: 400_000, expectedViolation: 'OldKeysLoansAreDead' },
  'PowersModel-restkey': { maxStates: 400_000, expectedViolation: 'RestsWithoutPerson' },
  'PowersModel-rests': { maxStates: 400_000, expectedViolation: 'RestsWithoutPerson' },
  'PowersModel-restsets': { maxStates: 400_000, expectedViolation: 'RestsWithoutPerson' },
  'PowersModel-rules': { maxStates: 400_000 },
  'PowersModel-takeback': { maxStates: 400_000, expectedViolation: 'GiverTakesBack' },
  'PowersModel-tenant': { maxStates: 400_000, timeout: 180_000 },
  'PowersModel-text-claims': { maxStates: 400_000, expectedViolation: 'NoEscalation' },
  'PowersModel-text-device': { maxStates: 400_000, expectedViolation: 'NoEscalation' },
  'PowersModel-text-ends': { maxStates: 400_000, expectedViolation: 'NobodyRobbed' },
  'PowersModel-text-gift': { maxStates: 400_000, expectedViolation: 'ChildStaysBelow' },
  'PowersModel-text-laws': { maxStates: 400_000, expectedViolation: 'NoEscalation' },
  'PowersModel-text-lends': { maxStates: 400_000, expectedViolation: 'NotPassedOn' },
  'PowersModel-text-madeby': { maxStates: 400_000, expectedViolation: 'MadeByReachesAll' },
  'PowersModel-text-tieddevice': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-tiedguest': { maxStates: 400_000, expectedViolation: 'GuestLeavesNothing' },
  'PowersModel-tiedin': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-tiedline': { maxStates: 400_000, expectedViolation: 'LoanLeavesNothing' },
  'PowersModel-yes': { maxStates: 400_000, expectedViolation: 'GivenComesFromGiven' },
  PowersProposals: { maxStates: 400_000 },
  'PowersProposals-alone': { maxStates: 400_000, expectedViolation: 'AgreedIsDone' },
  'PowersProposals-basis': { maxStates: 400_000, expectedViolation: 'RulesOfNowAreMet' },
  'PowersProposals-below': { maxStates: 400_000, expectedViolation: 'SealHolds' },
  'PowersProposals-gone': { maxStates: 400_000, expectedViolation: 'ReplacesWhatStands' },
  'PowersProposals-hands': { maxStates: 400_000 },
  'PowersProposals-kept': { maxStates: 400_000, expectedViolation: 'NoBallotOfAnEndedRule' },
  'PowersProposals-late': { maxStates: 400_000, expectedViolation: 'NoneAfterItLapsed' },
  'PowersProposals-lent': { maxStates: 400_000, expectedViolation: 'DoneByWhoAgreed' },
  'PowersProposals-opens': { maxStates: 400_000, expectedViolation: 'SomebodyCanDoIt' },
  'PowersProposals-reach': { maxStates: 400_000, expectedViolation: 'NeverBoth' },
  'PowersProposals-renew': { maxStates: 400_000 },
  'PowersProposals-renewmore': { maxStates: 400_000, expectedViolation: 'RenewalGainsNothing' },
  'PowersProposals-renewothers': { maxStates: 400_000, expectedViolation: 'KeysAreWhoseTheySay' },
  'PowersProposals-seal': { maxStates: 400_000 },
  'PowersProposals-sealafter': { maxStates: 400_000, expectedViolation: 'SealHolds' },
  'PowersProposals-sealbefore': { maxStates: 400_000, expectedViolation: 'SealHolds' },
  'PowersProposals-steps': { maxStates: 400_000, expectedViolation: 'SealHolds' },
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
  'PowersRules-few': { maxStates: 400_000, expectedViolation: 'RootIsNeverHeldUp' },
  'PowersRules-fixed': { maxStates: 400_000, expectedViolation: 'FixedRuleHolds' },
  'PowersRules-gone': { maxStates: 400_000, expectedViolation: 'DecidedWhereItCounts' },
  'PowersRules-keyed': { maxStates: 400_000 },
  'PowersRules-keys': { maxStates: 400_000, expectedViolation: 'RootIsNeverHeldUp' },
  'PowersRules-leaves': { maxStates: 400_000 },
  'PowersRules-named': { maxStates: 400_000 },
  'PowersRules-noise': { maxStates: 400_000, expectedViolation: 'RootIsNeverHeldUp' },
  'PowersRules-noroot': { maxStates: 400_000, expectedViolation: 'DecidedWhereItCounts' },
  'PowersRules-notice': { maxStates: 400_000, expectedViolation: 'NoticeKept' },
  'PowersRules-power': { maxStates: 400_000, expectedViolation: 'DecidedWhereItCounts' },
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
  RelayPath: { maxStates: 400_000, timeout: 180_000 },
  'RelayPath-early': { expectedViolation: 'DoneOnce' },
  'RelayPath-fallback': { expectedViolation: 'NoShorterPath' },
  'RelayPath-forgets': { expectedViolation: 'DoneOnce' },
  'RelayPath-onerelay': { expectedViolation: 'NobodyKnowsBoth' },
  'RelayPath-open': { expectedViolation: 'NobodyKnowsBoth' },
  'RelayPath-repeat': { expectedViolation: 'DoneOnce' },
  'RelayPath-resends': { expectedViolation: 'DoneOnce' },
  'RelayPath-soon': { expectedViolation: 'NoStaysNo' },
  'RelayPath-undated': { expectedViolation: 'DoneOnce' },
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

/** What a model in TypeScript runs, and what has to go wrong with each of its rules left out. */
interface Controls { readonly runs: readonly string[]; readonly controls: Readonly<Record<string, { readonly in: string; readonly find: string; readonly put: string; readonly violates: string }>> }

// `Model.tla.ts` runs functions of the code itself. Each time on copies of its own, since TLA-ts writes beside the model
const repository = resolve(root, '../..'), cli = join(dirname(createRequire(import.meta.url).resolve('tla-ts/package.json')), 'dist/cli.js')
for (const file of files.filter(name => name.endsWith('.tla.ts')).sort()) {
  const name = file.slice(0, -'.tla.ts'.length), path = `specs/tla/${file}`
  const { runs, controls } = JSON.parse(readFileSync(join(root, `${name}.controls.json`), 'utf8')) as Controls
  const check = async (signal: AbortSignal, change?: Controls['controls'][string]): Promise<string> => {
    const dir = ownedTempDir('chronolog-tla-')
    for (const source of [path, ...runs]) {
      const text = readFileSync(join(repository, source), 'utf8'), to = join(dir, source)
      if (change?.in === source) expect(text.split(change.find), `${change.find} stands once in ${source}`).toHaveLength(2)
      mkdirSync(dirname(to), { recursive: true })
      writeFileSync(to, change?.in === source ? text.replace(change.find, () => change.put) : text)
    }
    try { return (await run(process.execPath, [cli, '-workers', '1', join(dir, path)], { signal, maxBuffer: 1 << 26 })).stdout } catch (error) {
      // A violated invariant ends it with a code other than 0. Anything else that does shows in what it wrote
      const { stdout = '', stderr = '' } = error as { stdout?: string; stderr?: string }
      return `${stdout}\n${stderr}`
    }
  }
  it.concurrent(`verifies ${path} over the code itself`, async ({ signal }) => {
    expect(await check(signal)).toContain('No error has been found')
  }, 600_000)
  for (const [left, change] of Object.entries(controls)) {
    it.concurrent(`finds ${change.violates} violated in ${path} without the rule "${left}"`, async ({ signal }) => {
      expect(await check(signal, change)).toContain(`Invariant ${change.violates} is violated`)
    }, 600_000)
  }
}
