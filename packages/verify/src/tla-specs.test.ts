import { readdirSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { describe, expect, it } from 'vitest'
import {
  ContentAddressedStore,
  decodeVerifyResultNode,
  MemoryBytesStore,
  putDerivationNode,
  putTreeDag,
} from '@chronolog/records'
import { evaluateDerivation, QuickJsSandbox } from '@chronolog/materializer'
import { createTlaTsDerivationRunner, loadPinnedTlaTsDescriptor, runTlaCheck } from './tla.js'

type Mutation = [description: string, guard: string, replacement: string, violatedInvariant: string]

// Every model needs a positive run and at least one deliberately wrong transition.
// Require the expected invariant to fail, so syntax errors and budget limits cannot pass.
const mutations: Record<string, readonly [Mutation, ...Mutation[]]> = {
  SettledSequence: [
    // The members a height needs taken from what a replica knows, not from the batch below: old and new members both certify it
    ['a rotation read from the replica, not the settled prefix', 'Judges(h, p, b) == b = InForce(h, p)', 'Judges(h, p, b) == TRUE', 'OneHistory'],
    ['a batch of members rotated away', '/\\ Judges(h, below, b)', '/\\ TRUE', 'OnlyJudged'],
    ['a batch settled without a fact it names', '/\\ cert[<<h, b>>].ids \\subseteq held', '/\\ TRUE', 'HeldOnly'],
    ['a batch settled ahead of the authority', '/\\ cert[<<h, b>>].auth <= cut', '/\\ TRUE', 'UnderCut'],
    ['a refused fact settled by a later batch', '/\\ AT[f] >= FloorAt(i, B)', '/\\ TRUE', 'NoFlip'],
    ['a fact dated past the authority cut', '/\\ AT[f] <= cert[<<i, B[i]>>].auth', '/\\ TRUE', 'NotPastCut'],
  ],
  AnchorChainHeads: [
    ['a head dated past the floor by more than the slack', 'BeforeFloor(k) == at[k] <= Fl', 'BeforeFloor(k) == at[k] <= Fl + Slack + 1', 'HeadVotesAgree'],
    ['dropping the listings before the head', 'Carried(f) == IF Settled(f) THEN 0 ELSE FirstIn(f, 1, Head - 1)', 'Carried(f) == 0', 'HeadVotesAgree'],
    ['taking a fact as settled by the time its listings show', 'Settled(f) == AT[f] <= Fl', 'Settled(f) == \\A k \\in 1..n : cov[k][f] = "none" \\/ (Shown(f, k) # 0 /\\ Shown(f, k) <= Fl)', 'HeadVotesAgree'],
    ['a tail that leaves out what the head lists', 'InTail(f) == Head # 0 /\\ (cov[Head][f] # "none" \\/ (AT[f] + Slack > at[Head] /\\ FirstIn(f, 1, Head) = 0))', 'InTail(f) == Head # 0 /\\ (AT[f] + Slack > at[Head] /\\ FirstIn(f, 1, Head) = 0)', 'SettledTailCovers'],
    ['a tail of the facts a signer can no longer list', 'AT[f] + Slack > at[Head]', 'AT[f] + Slack <= at[Head]', 'SettledTailCovers'],
  ],
  AuthorityAndTakeover: [
    [
      'weakening monotonic recovery fence (revoked standby self-resurrection)',
      '/\\ (~standbyRevoked \\/ anchor < revokedAtHeight)\n  /\\ anchor >= recoveryFence',
      '/\\ (~standbyRevoked \\/ anchor < revokedAtHeight)\n  /\\ TRUE',
      'MonotonicRecoveryFence',
    ],
    [
      'advancing height despite competing takeover conflict',
      'CommitStatement ==\n  /\\ ~takeoverConflict',
      'CommitStatement ==\n  /\\ TRUE',
      'CompetingTakeoverHaltsAdvancement',
    ],
    [
      'weaker standby takeover superseding committee domain after irreversible effect',
      '/\\ ~(contractKind = "committee" /\\ effectReleased)',
      '/\\ TRUE',
      'CommitteeFinalityProtection',
    ],
    [
      'governed takeover superseding certified committee prefix after irreversible effect',
      '/\\ ((contractKind = "committee" /\\ effectReleased) => anchor >= certifiedHeight)',
      '/\\ TRUE',
      'CommitteeFinalityProtection',
    ],
    [
      'mutating already-committed historical dependency cuts on new source activation',
      "/\\ committedCut' = committedCut",
      "/\\ committedCut' = [h \\in 1..MaxHeight |-> IF h <= height THEN activeSourceCut + 1 ELSE committedCut[h]]",
      'CommittedDependencyCutImmutable',
    ],
    [
      'falsely slashing superseded old primary without same-epoch equivocation',
      "/\\ primarySlashed' = primarySlashed",
      "/\\ primarySlashed' = TRUE",
      'NoFalseSlashOnSupersession',
    ],
    [
      'self-authorizing circular verification against height h+1 instead of h',
      "CommitStatement ==\n  /\\ ~takeoverConflict\n  /\\ ~sameEpochEquivocation\n  /\\ height < MaxHeight\n  /\\ lastVerifiedHeight' = height",
      "CommitStatement ==\n  /\\ ~takeoverConflict\n  /\\ ~sameEpochEquivocation\n  /\\ height < MaxHeight\n  /\\ lastVerifiedHeight' = height + 1",
      'HeightStratifiedVerification',
    ],
  ],
  AuthorityModel: [
    ['a grant without dominance', '  /\\ \\A c \\in RoleCaps(RoleOf(v)) : Can(p, c, slot[2])\n  /\\ GovernableIn', '  /\\ GovernableIn', 'NoEscalation'],
    ['a group member added without dominance over the group', '  /\\ Dominates(p, G)\n  /\\ members\' = members \\cup {q}', '  /\\ members\' = members \\cup {q}', 'NoEscalation'],
    ['expiry ignored', '/\\ (now = 0 \\/ ~Expiring(grant[<<s, t>>]))) = TRUE', ') = TRUE', 'ExpiryRespected'],
    ['the inheritance cut ignored', '(~cut \\/ (c = "read" /\\ ~priv) \\/ HoldsOn(S, "govern", "page"))', 'TRUE', 'InheritanceCut'],
    ['the cut applied to public read', '(~cut \\/ (c = "read" /\\ ~priv) \\/ HoldsOn(S, "govern", "page"))', '(~cut \\/ HoldsOn(S, "govern", "page"))', 'ReadInherits'],
    ['a private cut passing read down', '(c = "read" /\\ ~priv)', 'c = "read"', 'InheritanceCut'],
    ['a grant seal ignored', 'Grant(p, slot, v) ==\n  /\\ slot[2] \\notin sealed', 'Grant(p, slot, v) ==\n  /\\ TRUE', 'SealedImmutable'],
    ['a revocation that leaves nobody governing', '  /\\ GovernableIn(grant, members, revoked \\cup {q})\n', '', 'NeverBricked'],
    ['a revoked device keeping its grants', 'SubjectsOf(p) == IF p \\in revoked THEN {} ELSE', 'SubjectsOf(p) == IF FALSE THEN {} ELSE', 'RevokedHoldsNothing'],
  ],
  AuthorityRules: [
    ['a hook that answers instead of the rules', 'Ok(R, f) == RulesAllow(R, f) /\\ f.hook', 'Ok(R, f) == f.hook', 'RulesBound'],
    ['a hook refusal ignored', 'Ok(R, f) == RulesAllow(R, f) /\\ f.hook', 'Ok(R, f) == RulesAllow(R, f)', 'HookNarrows'],
    ['a rotation judged by the rules it binds', 'Ok(R, f) == RulesAllow(R, f)', 'Ok(R, f) == RulesAllow(IF f.act = "w" THEN R ELSE Target(f.act), f)', 'RulesBound'],
    ['a final cut past an unheld fact', '  /\\ (cut[r] + 1) \\in held[r] \\/ (cut[r] + 1) \\in closed\n', '  /\\ TRUE\n', 'DecidedStable'],
    ['a bricking rule set accepted', ' /\\ (f.act = "w" \\/ Live(Target(f.act)))', '', 'NeverBricked'],
  ],
  BranchingAndInclusion: [
    ['a second delivery of a fact making a second entry', '  /\\ entries[f] = 0\n', '  /\\ TRUE\n', 'InvOneEntryPerFact'],
    ['a fact dated before the child\'s genesis imported, re-applying its base', '  /\\ G <= time[f]\n', '  /\\ TRUE\n', 'InvAppliedOnce'],
    ['a copy dated at or before a base fact, which then arrives again', '  /\\ DatedAfterBase(authored, g)\n', '  /\\ TRUE\n', 'InvAppliedOnce'],
    ['a fact whose target does not cover the child admitted as itself', '  /\\ AsItself(target[f])\n', '  /\\ TRUE\n', 'InvTargetCovers'],
    ['a family command of another log taken as itself, then imported too', 'AsItself(k) == k = "lineage"', 'AsItself(k) == k \\in {"lineage", "family"}', 'InvAppliedOnce'],
    ['a second import of a command applied again', "  /\\ applied' = IF f \\in folded THEN applied ELSE", "  /\\ applied' = IF FALSE THEN applied ELSE", 'InvAppliedOnce'],
    ['a checkpoint that does not carry the imports its fold took', 'Carried(s) == s', 'Carried(s) == {}', 'InvAppliedOnce'],
    ['an import the fold does not apply', "ELSE [applied EXCEPT ![f] = @ + 1]\n  /\\ folded'", "ELSE applied\n  /\\ folded'", 'InvTakenApplied'],
    ['an import judged at the command\'s original author time (a closed window loses a final parent write)', 'ImportPlace(f) == now', 'ImportPlace(f) == time[f]', 'InvFamilyNeverLate'],
  ],
  ContentTreeCache: [
    ['publishing a walk across a sweep', '(walk = generation)', 'TRUE', 'CompleteIsHeld'],
    ['keeping a positive hit across a sweep', "/\\ complete' = FALSE", "/\\ complete' = complete", 'CompleteIsHeld'],
  ],
  ContinuationConsent: [
    ['a signed predecessor', 'parent <= executed', '(parent <= executed \\/ parent = claimed)', 'NoClaimedParent'],
    ['a missing installation', 'granted /\\ installed /\\ public /\\ mayRun', 'granted /\\ public /\\ mayRun', 'LocalConsent'],
    ['a private request', 'granted /\\ installed /\\ public /\\ mayRun', 'granted /\\ installed /\\ mayRun', 'LocalConsent'],
    ['a claims-only execution', 'granted /\\ installed /\\ public /\\ mayRun', 'granted /\\ installed /\\ public', 'LocalConsent'],
  ],
  ContinuationPrefixes: [
    ['trusting a forged interior', '/\\ checked + 1 # corruptAt', '/\\ TRUE', 'NoForgedPrefix'],
    ['adopting an unchecked candidate', 'checked = candidate /\\ candidateCut = cut', 'candidateCut = cut', 'NoUnverifiedAdoption'],
    ['releasing from a received candidate', "released' = head", "released' = candidate", 'NoUnverifiedRelease'],
  ],
  ContinuationWork: [
    ['per-instance cap reset', "used' = used", "used' = 0", 'SharedBudget'],
    ['checkpoint refills task slice', "taskUsed' = taskUsed", "taskUsed' = 0", 'TaskSliceSurvivesMachinePauses'],
  ],
  ControlMirrorDelivery: [
    ["unfenced remote writes", "IF v > remote THEN v ELSE remote", "v", "NoStaleMirrorAfterAcknowledgment"],
    ["stale acknowledgments", "IF v = desired THEN FALSE ELSE wanted", "FALSE", "IntentSurvivesCrash"],
    ["non-durable intent", "wanted' = TRUE", "wanted' = FALSE", "IntentSurvivesCrash"],
  ],
  DeferredRotation: [
    ['a write before the removal epoch is repaired', 'epoch >= floor', 'TRUE', 'Safe'],
  ],
  DelegatedRoles: [
    ['relaying an older cut', 'RelayForward(h) == h >= pageH', 'RelayForward(h) == TRUE', 'CutNeverBackwards'],
    ['re-pointing a delegated import', 'RePointAllowed == max = "none"', 'RePointAllowed == TRUE', 'CutNeverBackwards'],
    ['a source listing outweighing revoke_device', 'IF m = "none" \\/ d \\in rv THEN {}', 'IF m = "none" THEN {}', 'NoRoleAfterRevoke'],
    ['an uncapped delegated grant', ' /\\ RoleCaps(RoleOf(g[KeyOf(d)])) \\subseteq RoleCaps(m)', '', 'CappedAtMaxRole'],
    ['advancing the cut without its grants', 'RelayedGrants(h) == Cut(h)', 'RelayedGrants(h) == pageGrants', 'RoleMatchesCut'],
    ['grants that never expire', 'Live(v, h, t) == (t <= h + MaxStale /\\ (v # "admin1" \\/ t <= 1)) = TRUE', 'Live(v, h, t) == TRUE', 'RoleMatchesCut'],
    ['a non-member advancing the cut', 'RelayAuthorized(d, t) == MemberIn(d, pageGrants, t)', 'RelayAuthorized(d, t) == TRUE', 'NoOutsiderAdvance'],
  ],
  ReleaseChannelTrack: [
    ['folding despite a failed migration', 'MigrationPassed == activeSeq # FailedMigrationSeq', 'MigrationPassed == TRUE', 'NoFailedMigration'],
    ['relaying an older channel cut', 'CutForward(c) == c >= pageCut', 'CutForward(c) == TRUE', 'CutMonotone'],
    ['activating a soaking release before finalTime matures', 'SoakMatured == finalTime >= soakReadyAt', 'SoakMatured == TRUE', 'NoPrematureSoak'],
    ['auto-updating past a seal or local override', 'TrackMutable == ~sealed /\\ ~localOverride', 'TrackMutable == TRUE', 'SealAndOverrideHold'],
    ['folding a post-cut fact without CAS readiness', 'CasAvailable(r) == casReady[r]', 'CasAvailable(r) == TRUE', 'NoFoldWithoutCas'],
  ],
  DerivedCommands: [
    ['letting a banned key or account decide', 'CanDecide(s) == ~s.banned /\\ s.holdsDecide', 'CanDecide(s) == s.holdsDecide', 'NoBannedClaim'],
    ['a sign-in deciding without a verified credential', ' /\\ (s.viaSignIn => s.verifiedCredential)', '', 'SignInRequiresCredential'],
    ['releasing a claim before its challenge window closes', 'basis[r] = "claimed" /\\ effectVerify = "never" /\\ closed /\\ ~challenged', 'basis[r] = "claimed" /\\ effectVerify = "never"', 'NoReleaseFromChallengeableClaim'],
    ['releasing an effect from a claim under the default always policy', 'effectVerify = "never" /\\ closed /\\ ~challenged', 'closed /\\ ~challenged', 'NoReleaseFromChallengeableClaim'],
    ['publishing a checkpoint on a claim under always', 'basis[r] = "claimed" /\\ checkpointVerify = "never" /\\ ~challenged', 'basis[r] = "claimed" /\\ ~challenged', 'CheckpointUnderAlwaysExecuted'],
    ['a paranoid replica folding claims', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid /\\ decider', '/\\ basis[r] = "none" /\\ Valid /\\ decider', 'ParanoidNeverFromClaims'],
    ['taking a claim whose read set does not hold', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid /\\ decider', '/\\ basis[r] = "none" /\\ r = "truster" /\\ decider', 'FinalResultsAgree'],
    ['folding a claim from an unauthorized signer', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid /\\ decider', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid', 'ClaimRequiresDecider'],
    ['a host fault folded as a rejection', "/\\ basis[r] = \"none\" /\\ ~missing[r]\n  /\\ (r = \"paranoid\" \\/ ~Valid \\/ ~decider \\/ challenged)\n  /\\ out' = [out EXCEPT ![r] = Truth(at)]", "/\\ basis[r] = \"none\"\n  /\\ (r = \"paranoid\" \\/ ~Valid \\/ ~decider \\/ challenged)\n  /\\ out' = [out EXCEPT ![r] = IF missing[r] THEN \"reject\" ELSE Truth(at)]", 'FinalResultsAgree'],
  ],
  LazyReplicas: [
    ['executing a step a claim answers', '  /\\ ~claimed\n  /\\ (demand = "act" \\/ graceOver)', '  /\\ (demand = "act" \\/ graceOver)', 'NoExecutionOverAcceptableClaim'],
    ['running an unclaimed step nobody needs', '  /\\ (demand = "act" \\/ graceOver)\n  /\\ out\'', '  /\\ out\'', 'UnclaimedRunsOnNeed'],
    ['verifying a claim the policy did not select', '/\\ basis["lazy"] = "claimed" /\\ Selected', '/\\ basis["lazy"] = "claimed"', 'VerifiesOnlySelected'],
    ['fetching content nobody observes', '  /\\ demand # "none"\n  /\\ fetched\'', '  /\\ fetched\'', 'FetchOnlyOnDemand'],
    ['releasing a pending step', '/\\ ~released[r] /\\ basis[r] \\in {"claimed", "executed"}', '/\\ ~released[r] /\\ basis[r] # "none"', 'PendingNeverReleased'],
    ['releasing a claimed answer under always', '  /\\ (policy = "always" => basis[r] = "executed")\n', '', 'AlwaysReleasesExecuted'],
    ['keeping a contradicted claim after verifying it', '/\\ basis["lazy"] = "claimed" /\\ Selected\n  /\\ out\' = [out EXCEPT !["lazy"] = Truth]', '/\\ basis["lazy"] = "claimed" /\\ Selected\n  /\\ out\' = out', 'ExecutedAgree'],
  ],
  ProcCheckpointHistory: [
    ['retaining expired checkpoints', "retained' = Window(step')", "retained' = retained \\cup {step'}", 'BoundedHistory'],
    ['forking from an unrecorded checkpoint', '/\\ i \\in retained', '/\\ TRUE', 'RecordedAtFork'],
    ['using the latest checkpoint instead of the selected one', "child' = i", "child' = step", 'ChildSharesSelected'],
    ['restoring spent fuel from an older checkpoint', "fuel' = fuel + 1", "fuel' = child + 1", 'NoFuelReplenished'],
  ],
  ScratchpadIsolation: [
    ['putting cold scratch dependencies in the parent CAS', '/\\ UNCHANGED <<phase, parent, result>>', "/\\ parent' = parent \\cup {\"cold\"}\n  /\\ UNCHANGED <<phase, result>>", 'ParentUnchangedByScratch'],
    ['deciding before fault-in', "result' = IF Needed THEN \"accepted\" ELSE \"waiting\"", "result' = \"accepted\"", 'AcceptedOnlyAfterFaultIn'],
    ['retaining scratch nodes on close', "/\\ overlay' = {}", '/\\ UNCHANGED overlay', 'CloseDiscards'],
  ],
  EffectReleaseAndDelivery: [
    ['retrying uncooperative sink after unknown outcome', '/\\ ~(mode = "uncooperative" /\\ attempts > 0)', '/\\ TRUE', 'UncooperativeSingleAttempt'],
    ['releasing effect without prefix stability', '/\\ prefixStable = TRUE', '/\\ TRUE', 'ReleaseRequiresPrefixStability'],
  ],
  GuardianRecovery: [
    ['a recover below the threshold', 'RecoverQuorum(S) == Cardinality(S \\cap Guardians(gen)) >= T', 'RecoverQuorum(S) == S # {}', 'NoRecoveryBelowThreshold'],
    ['a share before the delay', 'ShareOpen == now >= reqAt + Delay', 'ShareOpen == TRUE', 'NoRecoveryBeforeDelay'],
    ['a cancel that leaves the request pending', 'CancelEffect == "none"', 'CancelEffect == req', 'NoRecoveryAfterCancel'],
    ['a retired keyring completing a recovery', 'KeyringGuard(k) == k = gen', 'KeyringGuard(k) == TRUE', 'NoRecoveryByRetiredKeyring'],
    ['a share from a removed guardian', 'ShareAllowed(g) == g \\in Guardians(gen)', 'ShareAllowed(g) == g \\in AllGuardians', 'SharesOfCurrentSetOnly'],
    ['replacing guardians without dropping requests', 'ReplaceShares == {}', 'ReplaceShares == shares', 'SharesOfCurrentSetOnly'],
    ['a full queue evicting the oldest request', 'EvictOnFull == FALSE', 'EvictOnFull == TRUE', 'NoAnsweredRequestDropped'],
    ['an answered request lapsing', 'LapseGuard == shares = {}', 'LapseGuard == TRUE', 'NoAnsweredRequestDropped'],
    ['requests from devices not signed in as the account', 'ForeignAllowed == ~accountBound', 'ForeignAllowed == TRUE', 'NoForeignRequestsForAccount'],
  ],
  GuestQuota: [
    // A replica folding every fact it holds: the owner's device folds the write the service refused
    ['a fold that ignores the guest limits', 'Folded(r) == Counted(Considered(r))', 'Folded(r) == Considered(r)', 'LimitHolds'],
    // A fact the service refused as late, counted over a link, displaces one the service stored
    ['a refused fact counted over a link', 'Vetoed(r) == {f \\in held[r] : AT[f] <= sealed /\\ f \\notin svc}', 'Vetoed(r) == {}', 'FinalIsServiceLog'],
    // The service storing a fact past the limit (an in-memory meter that restarted)
    ['a service that stores past the limit', '/\\ f \\in Counted(svc \\cup {f})', '/\\ TRUE', 'ServiceCounts'],
    // The service judging a guest's standing under the latest authority: a guest admitted while its write was on its way is a member there, and the write is refused
    ['a guest write judged under the admission that followed it', 'IntakeAuthority(f) == AuthorityFor(f)', 'IntakeAuthority(f) == admit', 'NoLostWrite'],
  ],
  OwnWriteOutcomes: [
    // The device follows its writes in memory only: a page closed after the refusal arrived forgets the write
    ['following kept only in memory', 'Durable == TRUE', 'Durable == FALSE', 'NoSilentLoss'],
    // A refusal let go without a record
    ['a refusal not recorded', "     ELSE /\\ reported' = TRUE", "     ELSE /\\ reported' = FALSE", 'NoSilentLoss'],
    // A rebase that assumes nothing: if the earlier write is refused after all, both attempts apply
    ['a rebase that assumes nothing', 'Out2 == IF c = "present" THEN "accepted" ELSE "rejected"', 'Out2 == "accepted"', 'ExactlyOnce'],
    ['a refusal not withdrawn when the write turns accepted', "THEN /\\ reported' = FALSE", "THEN /\\ reported' = reported", 'NeverReportAccepted'],
    // The app re-plans a write refused at once itself: the session signing it again too doubles it
    ['a rebase of a write refused at once', 'rebaseable /\\ first = "accepted" /\\ ~rebased', 'rebaseable /\\ ~rebased', 'RebaseOnlyLate'],
  ],
  GuestSignals: [
    // The relay or a device learning a sign-in from a fact the fold refused (or one only held)
    ['a sign-in no accepted fact carried', '/\\ f \\in accepted \\ seen[o]', '/\\ f \\in Facts \\ seen[o]', 'OnlyAcceptedSignIns'],
    ['a sign-in that signals past its expiry', '/\\ now <= Expires[kept[o]]', '', 'NoSignalPastExpiry'],
    // Keeping the sign-in folded last: the relay and a device that folded in other orders disagree
    ['the last sign-in folded kept instead of the longest', 'Later(a, b) == IF a = None \\/ Expires[b] > Expires[a] THEN b ELSE a', 'Later(a, b) == b', 'ObserversAgree'],
    ['a banned signed-in signer that signals', 'MaySignal(o) == open /\\ ~banned /\\ (mode = "anyone" \\/ SignedInHolds(o))', 'MaySignal(o) == open /\\ ((~banned /\\ mode = "anyone") \\/ SignedInHolds(o))', 'OnlyAcceptedSignIns'],
    // The anyone rule checked before the ban (U-M1): a banned anonymous key still signals
    ['a banned anonymous signer that signals where anyone writes', 'MaySignal(o) == open /\\ ~banned /\\ (mode = "anyone" \\/ SignedInHolds(o))', 'MaySignal(o) == open /\\ (mode = "anyone" \\/ (~banned /\\ SignedInHolds(o)))', 'NoBannedSignal'],
  ],
  TerminalInput: [
    ['accepts stale process input', 'SameProcess(pre)', 'TRUE', 'ProcessScoped'],
    ['conflicts on unrelated processes', 'SameProcess(pre)', 'pre = Len(facts)', 'ProcessScoped'],
    // A positioned line taken wherever the stream stands: it runs past input its author never saw
    ['a positioned line that lands anywhere', 'Guard(at, cur) == at = cur', 'Guard(at, cur) == TRUE', 'NoMovedPrompt'],
    // The topic's last write as the position (the old topic-wide assumption on procs): another tab's resize refuses a line
    ['a position moved by resizes and other processes', 'Counts(k) == IsInput(k)', 'Counts(k) == TRUE', 'RefusedOnlyByUnseenInput'],
    // An interrupt key that moves no prompt: a line typed before an unseen ^C still runs
    ['an interrupt key outside the input stream', 'Counts(k) == IsInput(k)', 'Counts(k) == k \\in {"key", "line"}', 'NoMovedPrompt'],
    // Plain typing positioned too: two tabs typing at once refuse each other's keys
    ['plain typing that names a position', 'Lands(k, at, cur) == k # "line" \\/ Guard(at, cur)', 'Lands(k, at, cur) == k \\notin {"key", "line"} \\/ Guard(at, cur)', 'AppendsLand'],
  ],
  GuestQuotaCuts: [
    // A quota refusal committed past the shared cut: an earlier fact the lagging domain later refuses as late releases it
    ['exclusion committed beyond the shared cut', 'Committed(r) == {f \\in Provisional(r) : AT[f] <= Window(r)}', 'Committed(r) == Provisional(r)', 'CommittedInCut'],
    // A domain's cut taken from its statements alone, without holding the facts they list: an earlier listed fact arriving later flips a shown acceptance
    ['a cut that passes listed facts not held', 'HoldsThrough(r, d, t) == \\A f \\in sig[d] : AT[f] <= t => f \\in held[r]', 'HoldsThrough(r, d, t) == TRUE', 'NoFlip'],
    // A fact refused as late still counted: once a replica holds it, it displaces a decided one
    ['a late fact counted toward the limits', 'Trial(r) == held[r] \\ Late', 'Trial(r) == held[r]', 'NoFlip'],
    // A replica breaking same-millisecond ties the other way decides stably, but not as the others do
    ['a replica breaking ties in reverse', 'Earlier(r, g, f) == Before(g, f)', 'Earlier(r, g, f) == IF r = 1 THEN Before(g, f) ELSE (AT[g] < AT[f] \\/ (AT[g] = AT[f] /\\ g > f))', 'Agreement'],
  ],
  InterruptWork: [
    ['lost callback work', "debt' = debt\n", "debt' = 0\n", 'NoLostCallbackWork'],
    ['spurious callback return', "stack' = stack\n", "stack' = <<>>\n", 'RealReturnsOnly'],
  ],
  InvitationCapsules: [
    ['pending invitation conferring write permission', 'Write == /\\ MemberAllowed', 'Write == /\\ (MemberAllowed \\/ ReceiveAllowed)', 'NoPermissionByPossession'],
  ],
  KeyGroupsAndRewrap: [
    ['a newcomer without the older epochs', 'IF e <= currentEpoch THEN', 'IF e = currentEpoch THEN', 'InvMembersHoldHistory'],
    ['removed member receiving the new epoch key', '![nextE] = remaining]', '![nextE] = activeMembers]', 'InvRemovedNeverReachesPostRemoval'],
    ['reapplying a rewrapped operation', 'RewrapAndApplyOfflineOp ==\n  /\\ offlineApplied = 0', 'RewrapAndApplyOfflineOp ==\n  /\\ TRUE', 'InvRewrapNoDoubleApply'],
    ['readmitting a removed member', '  /\\ removedAtEpoch[m] = 0\n', '  /\\ TRUE\n', 'InvRemovedNeverReachesPostRemoval'],
  ],
  ObservationFullCuts: [
    ['full cuts missing required originals', 'required \\subseteq authenticated', 'TRUE', 'NoCompleteWithoutOriginals'],
  ],
  OwnershipFences: [
    ['owner value comparison', '(readEpoch = epoch)', '(readOwner = owner)', 'NoStaleOwnershipRead'],
    ['read-cache identity coupling', '(readEpoch = epoch)', '(readEpoch = epoch /\\ readCache = cache)', 'CacheMaintenanceCannotDeny'],
  ],
  PageLogCheckpoint: [
    ['a checkpoint with a failed format check', '/\\ fault # "format"', '/\\ TRUE', 'ValidBaseOnly'],
    ['a checkpoint with a failed chain check', '/\\ fault # "chain"', '/\\ TRUE', 'ValidBaseOnly'],
    ['a checkpoint with a failed authority check', '/\\ fault # "authority"', '/\\ TRUE', 'ValidBaseOnly'],
    ['a checkpoint with a failed signature check', '/\\ fault # "signature"', '/\\ TRUE', 'ValidBaseOnly'],
    ['a checkpoint with a failed root check', '/\\ fault # "root"', '/\\ TRUE', 'ValidBaseOnly'],
    ['a checkpoint with a failed content check', '/\\ fault # "content"', '/\\ TRUE', 'ValidBaseOnly'],
    ['ignoring an independent replay request', '/\\ trust = "owners"', '/\\ TRUE', 'ParanoidReplays'],
    ['using present-day authority for a historical claim', '/\\ eligibleAtClaim\n', '/\\ eligibleNow\n', 'ValidBaseOnly'],
    ['folding by an authority checkpoint newer than the fact', '  /\\ Covered\n', '', 'JudgedByItsTime'],
    ['taking an authority history that is not the checkpoint\'s', 'MayTakeHistory == history = "whole"', 'MayTakeHistory == history # "none"', 'JudgedByItsTime'],
    ['discarding a valid checkpoint after authority changes', '/\\ eligibleAtClaim\n', '/\\ eligibleAtClaim /\\ eligibleNow\n', 'PreferValidBase'],
    ['restarting from genesis over a stored checkpoint', 'Resume == IF kept = "valid" THEN cursor ELSE base', 'Resume == IF kept = "valid" THEN cursor ELSE 0', 'TailOnly'],
    ['refolding the tail over a valid kept fold', 'Resume == IF kept = "valid" THEN cursor ELSE base', 'Resume == base', 'KeptFoldResumes'],
    ['resuming from a kept fold whose digest does not match', 'Resume == IF kept = "valid" THEN cursor ELSE base', 'Resume == IF kept # "none" THEN cursor ELSE base', 'StaleKeptRefolds'],
  ],
  AuthorityReplyCursor: [
    ['a delayed authority reply rewinds a pull cursor', 'IF cursor = replyFrom', 'IF TRUE', 'ExactPrefix'],
  ],
  PageLogFold: [
    // The split-brain bug: a device lacking a content node (or with a crashed sandbox) refused the fact
    ['a missing node or host fault committed as a refusal', "/\\ waiting' = cursorB + 1\n  /\\ named' = IF fault THEN \"fault\" ELSE \"tree\"\n  /\\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, heldB, fault, cp>>", "/\\ waiting' = 0\n  /\\ named' = \"nothing\"\n  /\\ outB' = [outB EXCEPT ![cursorB + 1] = \"rejected\"]\n  /\\ cursorB' = cursorB + 1\n  /\\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, heldB, fault, cp>>", 'NoFaultDecides'],
    ['skipping the fact the fold stopped before', "/\\ waiting' = cursorB + 1\n  /\\ named' = IF fault THEN \"fault\" ELSE \"tree\"\n  /\\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, heldB, fault, cp>>", "/\\ waiting' = cursorB + 1\n  /\\ named' = IF fault THEN \"fault\" ELSE \"tree\"\n  /\\ cursorB' = cursorB + 1\n  /\\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, outB, heldB, fault, cp>>", 'PrefixFold'],
    ['a checkpoint past where the fold stands', "/\\ cp' = cursorB\n", "/\\ cp' = N\n", 'CheckpointDecided'],
    // The stall: one writer names content nobody publishes, and every fold waits on it forever
    ['settling a fact whose declared content the service lacks', 'IF Reads(sub + 1) /\\ ~pub THEN "refused" ELSE "settled"', '"settled"', 'SettledContentHeld'],
    ['a fold reading content its fact does not declare', 'CanFoldB(i) == ~fault /\\ (status[i] = "refused" \\/ ~Reads(i) \\/ Tree \\subseteq heldB)', 'CanFoldB(i) == ~fault /\\ (status[i] = "refused" \\/ kind[i] = "plain" \\/ Tree \\subseteq heldB)', 'NoWaitOnUnpublished'],
    ['an undeclared read decided by what the device holds', "/\\ outB' = [outB EXCEPT ![cursorB + 1] = Verdict(cursorB + 1)]", "/\\ outB' = [outB EXCEPT ![cursorB + 1] = IF kind[cursorB + 1] = \"undeclared\" /\\ Tree \\subseteq heldB THEN \"accepted\" ELSE Verdict(cursorB + 1)]", 'NoFaultDecides'],
    // Closure answers: a host stuffing a reader with content nothing it asked for links
    ['a closure answer admitted with nodes nothing in it links', "/\\ heldB' = IF S \\subseteq Linked(S) THEN heldB \\cup S ELSE heldB", "/\\ heldB' = heldB \\cup S", 'HeldOnlyLinked'],
    ['a reader admitting only the requested root of a closure answer', 'm == S \\cap UNION {Links(n) : n \\in r}', 'm == {}', 'HonestAnswerAdmitted'],
    // A fold interruption that names only the missing node: one restart per node of the tree
    ['an interruption that does not name the tree its missing node belongs to', 'named\' = IF fault THEN "fault" ELSE "tree"', 'named\' = IF fault THEN "fault" ELSE "node"', 'WaitNamesTree'],
  ],
  PendingFold: [
    // A late claim that folds the domain again from its start (every fact before it runs again)
    ['a late claim folding from the start', "  /\\ UNCHANGED <<basis, pos, folds, ran, claimAtRun, act, grace, attested, released>>", "  /\\ pos' = 0 /\\ UNCHANGED <<basis, folds, ran, claimAtRun, act, grace, attested, released>>", 'FoldsOnce'],
    ['folding on past a pending step', "        /\\ act \\/ grace\n        /\\ basis' = [basis EXCEPT ![f] = \"executed\"]", "        /\\ basis' = IF act \\/ grace THEN [basis EXCEPT ![f] = \"executed\"] ELSE basis", 'FoldedPrefixAnswered'],
    ['running a step a claim answers', "     \\/ /\\ basis[f] = \"none\" /\\ ~claimed[f]", "     \\/ /\\ basis[f] = \"none\"", 'UnclaimedRunsOnNeed'],
    ['a write claiming what it computed on a pending fold', "  /\\ pos = N\n  /\\ attested' = TRUE", "  /\\ attested' = TRUE", 'AttestOnWholeFold'],
    ['releasing a result that rests on a pending step', "  /\\ pos = N\n  /\\ released' = TRUE", "  /\\ released' = TRUE", 'ReleaseWhole'],
  ],
  PeerFactDelivery: [
    // Peers carrying finality: a member final past the statements it holds, through the facts it holds
    ['a member final past the cut of the statements it holds', 'FinalCut(m) == CHOOSE c \\in 0..CutAt(seen[m]) : ~Blocked(m, c) /\\ \\A d \\in c + 1..CutAt(seen[m]) : Blocked(m, d)', 'FinalCut(m) == CHOOSE c \\in 0..N : ~Blocked(m, c) /\\ \\A d \\in c + 1..N : Blocked(m, d)', 'FinalFromStatements'],
    // The deadline rule: a listing after the deadline statement counted as an accept (a member holding
    // the chain up to the deadline then misses a fact the whole chain accepts)
    ['a late listing counting as an accept', 'Accepted(i, k) == Decided(i, k) /\\ \\E j \\in 1..Deadline(i, k) : i \\in lst[j]', 'Accepted(i, k) == Decided(i, k) /\\ \\E j \\in 1..k : i \\in lst[j]', 'FinalHeld'],
    // The holding rule: a final cut not held back by an accepted fact the member lacks
    ['a final cut past an accepted fact the member does not hold', 'Blocked(m, c) == \\E i \\in 1..c : Reads(m, i) /\\ Accepted(i, seen[m]) /\\ i \\notin held[m]', 'Blocked(m, c) == FALSE', 'FinalHeld'],
    // Peer ingest moving the pull cursor: the next pull skips facts no peer gave
    ['a peer-delivered fact advancing the pull cursor', '/\\ held\' = [held EXCEPT ![n] = held[n] \\cup {i}]\n  /\\ UNCHANGED <<authored, stored, nst, lst, cut, seen, forged, pcur>>', '/\\ held\' = [held EXCEPT ![n] = held[n] \\cup {i}]\n  /\\ pcur\' = [pcur EXCEPT ![n] = Len(stored)]\n  /\\ UNCHANGED <<authored, stored, nst, lst, cut, seen, forged>>', 'PullComplete'],
    ['sending a private fact to a member outside its key group', '/\\ i \\in held[m]\n  /\\ Reads(n, i)\n', '/\\ i \\in held[m]\n', 'PrivateOnlyToReaders'],
    ['accepting a fact or statement without checking its signature', '/\\ forged\' = forged\n', '/\\ forged\' = [forged EXCEPT ![n] = TRUE]\n', 'OnlySigned'],
  ],
  PartitionParity: [
    ['blind admission of late public input', 'op <= pinnedFrontier.closed /\\ op \\notin pinnedFrontier.included', 'FALSE', 'InvBlindHostControlParity'],
    ['public evidence closing private input', 'e[1] = g', 'e[1] = g /\\ closedThroughPub = 0', 'InvControlEvidenceNeverClosesEncrypted'],
    ['projecting unrelated groups', 'e[1] = g', 'TRUE', 'InvGroupPartitionIndependence'],
  ],
  PostQuantumKeyPolicy: [
    ['classical suite acceptance', 'IF requested = "mlkem"', 'IF requested \\in Schemes', 'InvNoClassicalSuite'],
    ['active wrap-key downgrade', 'IF m \\in members /\\ requested # "mlkem"', 'IF FALSE', 'InvEveryReaderHasPostQuantumKey'],
    ['silently omitted reader', "holders' = members", "holders' = {}", 'InvNoReaderSilentlyDropped'],
  ],
  PrivacyRotation: [
    ['host stores without the segment guard', '  /\\ flv[i] = SegAt(ft[i])\n  /\\ stored\' = stored', '  /\\ TRUE\n  /\\ stored\' = stored', 'HostOnlyPublic'],
    ['rotation behind the authority cut', '  /\\ r > authCut\n', '  /\\ TRUE\n', 'AcceptedMatchesSegment'],
    ['accept without the segment check', '  /\\ IF flv[i] = SegAt(ft[i])\n', '  /\\ IF TRUE\n', 'AcceptedMatchesSegment'],
    ['delivery ignores the epoch', '  /\\ p \\in Readers(flv[i], fep[i])\n', '  /\\ TRUE\n', 'ExposureFixed'],
    ['a host that reads sealed content', '  /\\ seen\' = IF flv[i] = "pub" THEN [seen EXCEPT !["host"]', '  /\\ seen\' = IF TRUE THEN [seen EXCEPT !["host"]', 'HostSeesNoSealed'],
    ['disclosure without acceptance', '  /\\ i \\in accepted\n  /\\ disclosed\'', '  /\\ ft[i] > 0\n  /\\ disclosed\'', 'NoRefusedDisclosed'],
  ],
  PrivateProjectionCoverage: [
    ['keeping stale approval after learning a removal', "accepted' = (accepted /\\ (known \\cup {o}) \\subseteq covered)", "accepted' = accepted", 'AcceptedCoversKnowledge'],
    ['forgetting coverage when a predicate fails', "known' = IF v /\\ q THEN", "known' = IF v /\\ q /\\ p THEN", 'VerifiedCoverageLearned'],
    ['accepting a projection with no proof', "accepted' = (v /\\ p", "accepted' = (p", 'AcceptedRequiresProof'],
  ],
  ProcHttpFences: [
    ['a delayed receipt accepted by a fork', '(incarnation = 1 /\\ checkpoint = 1', '(checkpoint = 1', 'NoCrossFork'],
    ['reusing a receipt for a later wait', 'checkpoint = 1 /\\ step = 1)', 'checkpoint = 1)', 'NoStaleWait'],
  ],
  ReleaseRotation: [
    ['counting a replacement vote', 'Enough == Cardinality(votes \\cap {1,2,3}) >= 2', 'Enough == Cardinality(votes) >= 2', 'OutgoingQuorum'],
    ['skipping a signer generation', "epoch' = epoch + 1", "epoch' = epoch + 2", 'Contiguous'],
  ],
  ProtectedMerge: [
    ['accepting administrator-only recovery', 'Recoverable == admin /\\ offline', 'Recoverable == admin', 'RecoveryAuthorized'],
    ['accepting a pre-recovery receipt', 'Approved /\\ owner /\\ ~rotated', 'Approved /\\ owner', 'OldApprovalInvalid'],
    ['accepting a changed proposal', 'Current == branch = reviewed', 'Current == TRUE', 'ReviewedOnly'],
    ['omitting service approval', 'Approved == service', 'Approved == TRUE', 'BothRequired'],
  ],
  QuorumGovernance: [
    ['counting devices instead of distinct accounts', 'GuardCount(M, E) == Count(M, E)', 'GuardCount(M, E) == Cardinality(Counted(M, E))', 'AppliedOnlyAtThreshold'],
    ['counting endorsers that are no longer eligible', 'GuardCount(M, E) == Count(M, E)', 'GuardCount(M, E) == Cardinality({Key(d) : d \\in E})', 'AppliedOnlyAtThreshold'],
    ['endorsing a lapsed proposal', 'EndorseOpen == now <= pExpires', 'EndorseOpen == TRUE', 'NoApplyAfterExpiry'],
    ['an administrator acting alone under a quorum', 'DirectAllowed == ~quorumOn', 'DirectAllowed == TRUE', 'NoDirectGovernanceUnderQuorum'],
    ['a departure without the lockout guard', '/\\ (quorumOn => LockoutOK(members, members \\ {d}, TRUE, threshold, FALSE))', '/\\ TRUE', 'NoLockout'],
    ['a proposal applying without the lockout guard', '/\\ LockoutOK(members, NextMembers(pl), NextOn(pl), NextThreshold(pl), pl \\in {"raise", "off"})', '/\\ TRUE', 'NoLockout'],
    // `admit` binding a key to an approver account with only `admit`
    ['day-to-day admission into the approver set', 'DirectAdmitAllowed(a, r) == ~(quorumOn /\\ (a \\in ApproverAccounts \\/ RoleCaps(r) \\cap GatedCaps # {}))', 'DirectAdmitAllowed(a, r) == ~(quorumOn /\\ RoleCaps(r) \\cap GatedCaps # {})', 'NoUnilateralGovernance'],
    // Approvers that are holders of a capability day-to-day admission grants (`holders:write`)
    ['approvers holding a day-to-day capability', 'Eligible(M, d) == (d \\in M /\\ Acct(d) \\in ApproverAccounts) = TRUE', 'Eligible(M, d) == (d \\in M /\\ (Acct(d) \\in ApproverAccounts \\/ "write" \\in Caps(d))) = TRUE', 'NoUnilateralGovernance'],
  ],
  ChildProcesses: [
    ['a child budget past what the job has left', "/\\ cBudget' = IF pkg < Left THEN pkg ELSE Left\n  /\\ reserved' = IF pkg < Left THEN pkg ELSE Left", "/\\ cBudget' = pkg\n  /\\ reserved' = pkg", 'WithinBudget'],
    ['a child run without a reservation', "/\\ reserved' = IF pkg < Left THEN pkg ELSE Left", "/\\ reserved' = 0", 'ReservedCoversChild'],
    ['a job that never pays what its child used', "/\\ pUsed' = pUsed + cUsed'", "/\\ pUsed' = pUsed", 'WithinBudget'],
    ['a reservation kept after the child ended', "  /\\ reserved' = 0\n  /\\ pUsed' = pUsed + cUsed'", "  /\\ UNCHANGED reserved\n  /\\ pUsed' = pUsed + cUsed'", 'Released'],
    ['a job left waiting for a child that ended', 'ELSE IF pStatus = "waiting" THEN IF pQueued > 0', 'ELSE IF FALSE THEN IF pQueued > 0', 'NoWaitOnEnded'],
    ['Ctrl-C that reaches only the job', "/\\ cQueued' = IF pStatus = \"waiting\" /\\ cStatus = \"running\" THEN cQueued + 1 ELSE cQueued", "/\\ cQueued' = cQueued", 'ChainGetsCtrlC'],
    ['a shared budget used up that spares the job', "/\\ pStatus' = IF how = \"xcpu\" /\\ ~own THEN \"ended\"", "/\\ pStatus' = IF FALSE THEN \"ended\"", 'SharedEndsBoth'],
  ],
  ProcessPipes: [
    ['a write that does not wake a waiting reader', "buf' = buf + 1 /\\ sent' = sent + 1 /\\ WakeR", "buf' = buf + 1 /\\ sent' = sent + 1 /\\ UNCHANGED r", 'NoLostWakeup'],
    ['a writer that ends without waking its reader', "/\\ w' = [w EXCEPT ![i] = \"ended\"] /\\ WakeR\n  /\\ UNCHANGED <<buf, sent, got, rHolds>>\n\nKillWriter", "/\\ w' = [w EXCEPT ![i] = \"ended\"] /\\ UNCHANGED r\n  /\\ UNCHANGED <<buf, sent, got, rHolds>>\n\nKillWriter", 'NoLostWakeup'],
    ['a fork that does not hold its process\'s write end', 'AnyWriter == \\E i \\in W : Holds(i)', 'AnyWriter == Holds(1)', 'EofAtEnd'],
    ['end of file while a writer holds its end', 'ELSE IF AnyWriter THEN r\' = "wait"', 'ELSE IF FALSE THEN r\' = "wait"', 'EofAtEnd'],
    ['a write past the pipe\'s capacity', 'ELSE IF buf < Cap THEN', 'ELSE IF buf <= Cap THEN', 'WithinCap'],
    ['a killed reader that does not wake its writers', "/\\ r' = \"ended\" /\\ rHolds' = FALSE /\\ w' = WakeW(w)\n  /\\ UNCHANGED <<buf, sent, got>>\n\nNext", "/\\ r' = \"ended\" /\\ rHolds' = FALSE /\\ UNCHANGED w\n  /\\ UNCHANGED <<buf, sent, got>>\n\nNext", 'NoLostWakeup'],
    ['a step given up although no writer can add a byte', '/\\ r = "run" /\\ buf > 0 /\\ buf < Cap /\\ AnyWriter', '/\\ r = "run" /\\ buf > 0 /\\ AnyWriter', 'NoLostWakeup'],
    ['a killed reader that keeps its end', "/\\ r \\notin {\"ended\"}\n  /\\ r' = \"ended\" /\\ rHolds' = FALSE", "/\\ r \\notin {\"ended\"}\n  /\\ r' = \"ended\" /\\ rHolds' = rHolds", 'EndedHoldsNothing'],
  ],
  QuantumSignals: [
    ['a signal delivered while a slice runs', 'status \\in {"stopped"} /\\ queued < MaxSignals', 'status \\in {"stopped", "running"} /\\ queued < MaxSignals', 'NothingWaitsBehindWork'],
    ['a step past its slice', '/\\ status = "running" /\\ work < Limit /\\ since < Slice', '/\\ status = "running" /\\ work < Limit', 'BoundedStep'],
    ['a boundary that is not a slice count', '/\\ status = "running" /\\ since >= Slice', '/\\ status = "running" /\\ since >= 1', 'LandsAtBoundary'],
    ['a finished process taking signals', 'status \\in {"stopped"} /\\ queued < MaxSignals', 'status \\in {"stopped", "exited"} /\\ queued < MaxSignals', 'FinishedTakesNone'],
    ['an ignored signal ending the program', "status' = next /\\ queued' = 0 /\\ handled' = handled + 1", "status' = \"exited\" /\\ queued' = 0 /\\ handled' = handled + 1", 'OnlyHandledEnds'],
    ['a raised signal left queued behind running code', 'ELSE IF queued > 0 /\\ handler = "raise" THEN', 'ELSE IF FALSE THEN', 'NothingWaitsBehindWork'],
  ],
  ReplaySequencePages: [
    ['reuse after discovering an earlier signed fact', "/\\ cursor' = 0 /\\ revoked' = FALSE", "/\\ cursor' = cursor /\\ revoked' = revoked", 'NoStalePrefixPermission'],
    ['reuse after a change of interpretation context', 'ReuseCachedPrefix == /\\ version = 0 /\\ context = 0', 'ReuseCachedPrefix == /\\ version = 0', 'NoStaleContextPermission'],
  ],
  SealRatchet: [
    ['the revision check dropped: a stale rebind applied once its program hash is current again', '  /\\ binding[t].rev = fr\n', '', 'FromFresh'],
    ['a changed bind replacing a bound topic', '  /\\ \\A t \\in ts : binding[t] = NoBind\n', '', 'FromFresh'],
    ['a rebind past the seal', 'Rebind(t, ts, f, fr, p, io) ==\n  /\\ ts \\cap sealedB = {}', 'Rebind(t, ts, f, fr, p, io) ==\n  /\\ TRUE', 'SealedBindingFrozen'],
    ['a rebind that looks only at the seal of the topic it changes', 'Rebind(t, ts, f, fr, p, io) ==\n  /\\ ts \\cap sealedB = {}', 'Rebind(t, ts, f, fr, p, io) ==\n  /\\ t \\notin sealedB', 'SealedBindingFrozen'],
    ['a rebind of only some of the topics bound together', '  /\\ binding[t].with \\subseteq ts\n', '', 'OneBinding'],
    ['a rebind that takes a topic out of another binding', '  /\\ \\A u \\in ts \\ binding[t].with : binding[u] = NoBind\n', '', 'FromFresh'],
    ['a bind past the seal of an unbound topic', 'Bind(ts, p, i) ==\n  /\\ ts \\cap sealedB = {}', 'Bind(ts, p, i) ==\n  /\\ TRUE', 'SealedBindingFrozen'],
    ['a registry entry rotated past its seal', 'Entry(n, r) ==\n  /\\ n \\notin sealedR', 'Entry(n, r) ==\n  /\\ TRUE', 'SealedEntryFrozen'],
  ],
  SequenceProofComposition: [
    ['keeping approval after learning an uncovered fact', "accepted' = (accepted /\\ (known \\cup {o}) \\subseteq covered)", "accepted' = accepted", 'NoForgottenEvidence'],
    ['using unauthenticated inputs', 'm /\\ c \\subseteq a /\\ known', 'm /\\ known', 'NoUnauthenticatedComputation'],
    ['acceptance of an unqualified program', "/\\ accepted' = (q /\\ v", "/\\ accepted' = (v", 'NoUnqualifiedProgram'],
  ],
  SnapshotTrust: [
    ['signing a checkpoint from pending state', 'SignCheckpoint ==\n  /\\ adoptedKind = "replayed"', 'SignCheckpoint ==\n  /\\ adoptedKind = "pending"', 'InvCheckpointRequiresReplay'],
    ['retaining a forged result after replay', "adoptedForged' = FALSE\n  /\\ rejectedMem'", "adoptedForged' = adoptedForged\n  /\\ rejectedMem'", 'InvReplayedNeverForged'],
    ['adopting a checkpoint an untrusted sealer claimed', '/\\ s \\in TrustedSealers', '/\\ s \\in Sealers', 'InvCheckpointOnlyTrusted'],
  ],
  SpeculativePresentation: [
    ['preview-authorized exports', "authority' = IF originals THEN 1 ELSE 0", "authority' = IF originals \\/ candidate # 0 THEN 1 ELSE 0", 'NoAuthorityFromPreview'],
    ['persisted speculative data', "cached' = Verified", "cached' = shown", 'NoCandidateExport'],
  ],
  StrictReplayAncestry: [
    ['a signed claim replacing independent replay', "accepted' = recomputed", "accepted' = (recomputed \\/ signedClaim)", 'StrictRequiresRoot'],
  ],
  VerifierFinality: [
    // The anchor-quorum instance (mode "aq"): AnchorFinality's mutations, with the same verdicts
    // A signer's listing counted after its window closed: a backdated fact injected late is accepted
    ['coverage counted after the deadline', 'ELSE IF f \\in L THEN (IF Last(s) >= AT[f] + Slack THEN "veto" ELSE "accept")\n       ELSE IF now >= AT[f] + Slack THEN "veto"', 'ELSE IF f \\in L THEN "accept"', 'BoundedBackdating'],
    ['refusal with fewer than R vetoes', 'Refused(f, sn) == Wt({s \\in Signers : VoteSeen(s, f, sn) = "veto"}) >= R', 'Refused(f, sn) == Wt({s \\in Signers : VoteSeen(s, f, sn) = "veto"}) >= 1', 'DecisionAgreement'],
    // The refusal quorum W - q + 1 meets an accepting quorum in weight 1: an equivocator decides both ways
    ['a refusal quorum that ignores the tolerated equivocators', 'R == Wt(Signers) - Q + 1 + E', 'R == Wt(Signers) - Q + 1', 'DecisionAgreement'],
    // Counted in members, the refusal quorum of [2,1,1] is 3, not 4: the heavy signer's veto with Byz's
    // refuses on one replica what the light signer's accept with Byz's accepts on another
    ['a refusal quorum counted in signers instead of weight', 'R == Wt(Signers) - Q + 1 + E', 'R == Cardinality(Signers) - Q + 1 + E', 'DecisionAgreement'],
    ['a final cut past an undecided fact', '/\\ (Accepted(f, sn) \\/ Refused(f, sn) \\/ (~Listed(f, sn) /\\ f \\notin h))', '/\\ TRUE', 'FinalStable'],
    ['a final cut sealed by less than weight R', 'Sealed(t, sn) == Wt({s \\in Signers : LastSeen(s, sn) >= t + Slack}) >= R', 'Sealed(t, sn) == Wt({s \\in Signers : LastSeen(s, sn) >= t + Slack}) >= 1', 'FinalStable'],
    // A late minority listing of a refused fact the replica never fetched pulls the cut back
    ['a refused fact\'s listing that holds the cut', '/\\ ((Listed(f, sn) /\\ ~Refused(f, sn)) => f \\in h)', '/\\ (Listed(f, sn) => f \\in h)', 'CutMonotone'],
    // The refinement: an evaluation whose acceptances are not applied leaves a record that is not the view
    ['an evaluation that applies no acceptance', '      A == {f \\in h : Accepted(f, sn)} \\ racc\n', '      A == {}\n', 'RecordIsView'],
    // The guard against an adversarial verifier (mode "abs")
    ['the guard letting a cut move back', '  /\\ c >= c0\n', '  /\\ TRUE\n', 'CutMonotone'],
    ['the guard letting a cut pass the authority cut', '  /\\ c <= ceil\n', '  /\\ TRUE\n', 'BehindAuthority'],
    ['the guard letting an accepted fact be refused', '  /\\ Rf \\cap a0 = {}\n', '  /\\ TRUE\n', 'RefusedStaysRefused'],
    ['the guard letting a fact not held be decided', '  /\\ A \\cup Rf \\subseteq h \\cap range\n', '  /\\ A \\cup Rf \\subseteq range\n', 'DecidedHeld'],
    ['the old binding deciding past a rotation not final yet', '  /\\ \\A f \\in A \\cup Rf : at[f] <= ceil\n', '  /\\ TRUE\n', 'DecidedInGoverningSegment'],
    ['a rotation applied ahead of the authority cut', "  /\\ applied' = (t >= Rot)\n", "  /\\ applied' = (t + 1 >= Rot)\n", 'RotationBehindCut'],
  ],
}

// Preserve the tighter search budgets and reachability floors of the focused suites.
const bounds: Readonly<Record<string, { maxStates: number; maxDepth: number; minStates: number; timeout?: number }>> = {
  AuthorityModel: { maxStates: 100_000, maxDepth: 48, minStates: 4_000 },
  BranchingAndInclusion: { maxStates: 200_000, maxDepth: 48, minStates: 150_000 },
  ContinuationConsent: { maxStates: 10_000, maxDepth: 32, minStates: 21 },
  ContinuationPrefixes: { maxStates: 50_000, maxDepth: 48, minStates: 31 },
  ContinuationWork: { maxStates: 100_000, maxDepth: 48, minStates: 101 },
  // 23,808 states since the guest may be admitted while its writes are on their way
  GuestQuota: { maxStates: 100_000, maxDepth: 48, minStates: 20_000 },
  // 76,248 states since a signer's standing became four booleans (holds decide, via sign-in, credential, banned)
  DerivedCommands: { maxStates: 600_000, maxDepth: 48, minStates: 75_000 },
  GuestSignals: { maxStates: 100_000, maxDepth: 16, minStates: 450 },
  // Two tabs, three facts of six kinds and every order of seeing them
  TerminalInput: { maxStates: 150_000, maxDepth: 48, minStates: 100_000 },
  GuestQuotaCuts: { maxStates: 100_000, maxDepth: 48, minStates: 30_000 },
  InterruptWork: { maxStates: 100_000, maxDepth: 48, minStates: 31 },
  LazyReplicas: { maxStates: 100_000, maxDepth: 48, minStates: 4_000 },
  // One replica, two bindings, two heights, two facts
  SettledSequence: { maxStates: 20_000, maxDepth: 16, minStates: 10_000 },
  // A signer's chains of up to 3 statements over 2 facts (TLC: 84,545 states)
  AnchorChainHeads: { maxStates: 100_000, maxDepth: 8, minStates: 80_000 },
  AuthorityReplyCursor: { maxStates: 100, maxDepth: 16, minStates: 25 },
  PageLogCheckpoint: { maxStates: 100_000, maxDepth: 48, minStates: 600 },
  PendingFold: { maxStates: 100_000, maxDepth: 14, minStates: 350 },
  PeerFactDelivery: { maxStates: 100_000, maxDepth: 48, minStates: 10_000 },
  // 86 states: the earlier write's fate and arrival, the write's rechecks, one rebase, closes and reopens
  OwnWriteOutcomes: { maxStates: 10_000, maxDepth: 32, minStates: 80 },
  // A conjunction parsed as an action guard used to hide false predicates and stale approval.
  PrivateProjectionCoverage: { maxStates: 100_000, maxDepth: 48, minStates: 100 },
  ChildProcesses: { maxStates: 100_000, maxDepth: 48, minStates: 100 },
  ProcessPipes: { maxStates: 100_000, maxDepth: 48, minStates: 50 },
  QuantumSignals: { maxStates: 100_000, maxDepth: 48, minStates: 100 },
  SealRatchet: { maxStates: 100_000, maxDepth: 48, minStates: 1_800 },
  SequenceProofComposition: { maxStates: 100_000, maxDepth: 48, minStates: 500 },
  // AnchorFinality's anchor-quorum states (one equivocator tolerated), equal weights and signer 1
  // weighing 2, plus the abstract guard's: 226,620 states, 15 s on a CI runner
  VerifierFinality: { maxStates: 600_000, maxDepth: 48, minStates: 220_000, timeout: 180_000 },
}

describe('Layer 1 — Chronolog TLA+ Protocol Specifications (checked via tla-ts)', () => {
  const root = resolve(import.meta.dirname, '../../../specs/tla')
  const files = readdirSync(root, { recursive: true, encoding: 'utf8' }).filter(file => /\.(tla|cfg)$/u.test(file)).sort()

  it('requires an exact model, configuration and mutation set for each specification', () => {
    expect(files).toEqual(Object.keys(mutations).flatMap(name => [`${name}.cfg`, `${name}.tla`]).sort())
  })

  for (const file of files.filter(file => file.endsWith('.tla'))) {
    const name = file.slice(0, -4)
    const { maxStates, maxDepth, minStates, timeout } = bounds[name] ?? { maxStates: 100_000, maxDepth: 48, minStates: 6 }
    const load = async () => {
      const [source, config] = await Promise.all([
        readFile(resolve(root, file), 'utf8'),
        readFile(resolve(root, `${name}.cfg`), 'utf8'),
      ])
      return { source, config, maxStates, maxDepth }
    }
    it(`exhaustively verifies specs/tla/${name}.tla`, async () => {
      const result = await runTlaCheck(await load())
      expect(result.verdict, `${name} failed: ${result.reason ?? ''} (${result.violationName ?? ''})`).toBe('proved')
      expect(result.distinctStates).toBeGreaterThanOrEqual(minStates)
      expect(mutations[name]?.length, `${name} needs a negative control`).toBeGreaterThan(0)
    }, timeout)

    for (const [description, guard, replacement, invariant] of mutations[name] ?? []) {
      it(`refutes specs/tla/${name}.tla: ${description}`, async () => {
        const input = await load()
        const source = input.source.replace(guard, replacement)
        expect(source, `${name} mutation no longer matches`).not.toBe(input.source)
        const result = await runTlaCheck({ ...input, source })
        expect(result.verdict, result.reason ?? undefined).toBe('refuted')
        expect(result.violationName).toBe(invariant)
        expect(result.trace.length).toBeGreaterThan(0)
      })
    }
  }

  it('marks unchecked obligations as inconclusive (never proved) and records livenessCheck in scope', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const desc = await loadPinnedTlaTsDescriptor()
    const tree = await putTreeDag(cas, {
      'M.tla': '---- MODULE M ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nNext == x < 3 /\\ x\' = x + 1\nCheckedInv == x <= 3\nUncheckedInv == x = 999\n====\n',
      'M.cfg': 'INIT Init\nNEXT Next\nINVARIANT CheckedInv\nCHECK_DEADLOCK FALSE\n',
    })
    const drv = await putDerivationNode(cas, {
      format: 'chronolog-drv/v2',
      profile: 'wasi-cas-v1',
      fn: desc.ref,
      inputs: [{ name: 'spec', ref: tree.ref }],
      params: {
        mode: 'check',
        mainModule: 'M.tla',
        configFile: 'M.cfg',
        livenessCheck: 'off',
        obligations: ['CheckedInv', 'UncheckedInv'],
      },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000 },
      verifiable: true,
    })
    const sandbox = new QuickJsSandbox()
    try {
      const evaluated = await evaluateDerivation({
        drvRefOrHash: drv.ref,
        cas,
        sandbox,
        runners: { 'wasi-cas-v1': { [desc.ref]: createTlaTsDerivationRunner() } },
      })
      const resultNode = decodeVerifyResultNode((await cas.get(evaluated.outputHash, 'public'))!.bytes)
      expect(resultNode.verdict).toBe('inconclusive')
      expect(resultNode.reason).toBe('unchecked_obligation')
      expect(resultNode.scope.livenessCheck).toBe('off')
      expect(resultNode.obligations).toEqual([
        { name: 'CheckedInv', status: 'proved' },
        { name: 'UncheckedInv', status: 'inconclusive' },
      ])
    } finally {
      sandbox.dispose()
    }
  })
})
