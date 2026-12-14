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
  AnchorFinality: [
    // A signer's listing counted after its window closed: a backdated fact injected late is accepted
    ['coverage counted after the deadline', 'ELSE IF f \\in L THEN (IF Last(s) >= AT[f] + Slack THEN "veto" ELSE "accept")\n       ELSE IF now >= AT[f] + Slack THEN "veto"', 'ELSE IF f \\in L THEN "accept"', 'BoundedBackdating'],
    ['refusal with fewer than R vetoes', 'Refused(f) == Cardinality({s \\in Signers : VoteSeen(s, f) = "veto"}) >= R', 'Refused(f) == Cardinality({s \\in Signers : VoteSeen(s, f) = "veto"}) >= 1', 'DecisionAgreement'],
    // The refusal quorum n - q + 1 meets an accepting quorum in one signer: an equivocator decides both ways
    ['a refusal quorum that ignores the tolerated equivocators', 'R == Cardinality(Signers) - Q + 1 + E', 'R == Cardinality(Signers) - Q + 1', 'DecisionAgreement'],
    ['a final cut past an undecided fact', '/\\ (Accepted(f) \\/ Refused(f) \\/ (~Listed(f) /\\ f \\notin held))', '/\\ TRUE', 'FinalStable'],
    ['a final cut sealed by fewer than R signers', 'Sealed(t) == Cardinality({s \\in Signers : LastSeen(s) >= t + Slack}) >= R', 'Sealed(t) == Cardinality({s \\in Signers : LastSeen(s) >= t + Slack}) >= 1', 'FinalStable'],
    // A late minority listing of a refused fact the replica never fetched pulls the cut back
    ['a refused fact\'s listing that holds the cut', '/\\ ((Listed(f) /\\ ~Refused(f)) => f \\in held)', '/\\ (Listed(f) => f \\in held)', 'CutMonotone'],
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
  BranchingAndInclusion: [
    ['an effect applied again through a historical cherry-pick', 'appliedCount[op] = 0\n  /\\ appliedCount', 'TRUE\n  /\\ appliedCount', 'InvNoDoubleApplication'],
    ['partial rollback of an unsuccessful inclusion', "childStateCount' = childStateCount\n", "childStateCount' = childStateCount + 1\n", 'InvEffectCountExact'],
  ],
  BridgeExposureClosure: [
    ['lost ancestor debt after revocation and rollback', "notices' = [notices EXCEPT ![r] = @ \\cup Reach(current)]", "notices' = [notices EXCEPT ![r] = @ \\cup {current}]", 'KnownKeyRequiresRotation'],
    ['older keys exposed across a chain break', "notices' = [notices EXCEPT ![r] = @ \\cup Reach(current)]", "notices' = [notices EXCEPT ![r] = @ \\cup (0..current)]", 'NoInventedExposure'],
  ],
  BuildersAndSpecSeals: [
    ['clearing a pinned refutation while the appeal is open', 'status \\in {"claim-refuted", "both-refuted", "appeal", "claim-upheld"}', 'status \\in {"claim-refuted", "both-refuted", "claim-upheld"}', 'InvAppealPreservesPinnedFreeze'],
    ['a mutable quorum overturning a pinned verdict', 'Cardinality(vUp \\cap pinnedVerifiers) < Quorum', 'Cardinality(vUp) < Quorum', 'InvAppealPreservesPinnedFreeze'],
    ['a fault permitting sealed engine migration', 'MigrateEngine ==\n  /\\ sealGovernance = "builders"', 'MigrateEngine ==\n  /\\ sealGovernance = "sealed"', 'InvConstitutionalEngineImmutable'],
    ['migration without a fault', '/\\ claimStatus = "faulted"', '/\\ TRUE', 'InvMigrationRequiresFault'],
    ['downgrading sealed governance', '(sealGovernance = "sealed" => gov = "sealed")', 'TRUE', 'InvConstitutionalEngineImmutable'],
    ['weakening the freeze policy', '(sealOnRefuted = "freeze" => onRef = "freeze")', 'TRUE', 'InvFreezeMonotonic'],
    ['unqualified refutation quorum', 'Cardinality(vRef \\cap pinnedVerifiers) >= Quorum', 'Cardinality(vRef) >= Quorum', 'InvFreezeRequiresPinnedQuorum'],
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
    ['re-pointing a delegated import', 'RePointAllowed == maxRole = "none"', 'RePointAllowed == TRUE', 'CutNeverBackwards'],
    ['a source listing outweighing revoke_device', 'IF m = "none" \\/ d \\in rv THEN', 'IF m = "none" THEN', 'NoRoleAfterRevoke'],
    ['an uncapped delegated role', 'ELSE Cap(StoredRole(g[KeyOf(d)]), m)', 'ELSE StoredRole(g[KeyOf(d)])', 'CappedAtMaxRole'],
    ['advancing the cut without its grants', 'RelayedGrants(h, base) == Cut(h)', 'RelayedGrants(h, base) == base', 'RoleMatchesCut'],
    ['grants that never lapse', 'Lapsed(g, h, t, m) == IF m = "none" THEN g ELSE LapseAt(g, h, t)', 'Lapsed(g, h, t, m) == g', 'RoleMatchesCut'],
    ['a non-member advancing the cut', 'RelayAuthorized(d, base) == MemberIn(d, base)', 'RelayAuthorized(d, base) == TRUE', 'NoOutsiderAdvance'],
  ],
  DerivedCommands: [
    ['allowing banned accounts on the derivation allowlist', 'CanDecide(s) == ~s.bannedAccount /\\ (s.roleOrPrincipal \\/', 'CanDecide(s) == (s.roleOrPrincipal \\/', 'NoBannedAccountClaim'],
    ['allowlisting an unverified guest account', '(s.accountListed /\\ s.verifiedGuest)', 's.accountListed', 'AllowlistRequiresCredential'],
    ['releasing a claim before its challenge window closes', 'basis[r] = "claimed" /\\ effectVerify = "never" /\\ closed /\\ ~challenged', 'basis[r] = "claimed" /\\ effectVerify = "never"', 'NoReleaseFromChallengeableClaim'],
    ['releasing an effect from a claim under the default always policy', 'effectVerify = "never" /\\ closed /\\ ~challenged', 'closed /\\ ~challenged', 'NoReleaseFromChallengeableClaim'],
    ['publishing a checkpoint on a claim under always', 'basis[r] = "claimed" /\\ checkpointVerify = "never" /\\ ~challenged', 'basis[r] = "claimed" /\\ ~challenged', 'CheckpointUnderAlwaysExecuted'],
    ['a paranoid replica folding claims', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid /\\ decider', '/\\ basis[r] = "none" /\\ Valid /\\ decider', 'ParanoidNeverFromClaims'],
    ['taking a claim whose read set does not hold', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid /\\ decider', '/\\ basis[r] = "none" /\\ r = "truster" /\\ decider', 'FinalResultsAgree'],
    ['folding a claim from an unauthorized signer', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid /\\ decider', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid', 'ClaimRequiresDecider'],
    ['a host fault folded as a rejection', "/\\ basis[r] = \"none\" /\\ ~missing[r]\n  /\\ (r = \"paranoid\" \\/ ~Valid \\/ ~decider)\n  /\\ out' = [out EXCEPT ![r] = Truth(at)]", "/\\ basis[r] = \"none\"\n  /\\ (r = \"paranoid\" \\/ ~Valid \\/ ~decider)\n  /\\ out' = [out EXCEPT ![r] = IF missing[r] THEN \"reject\" ELSE Truth(at)]", 'FinalResultsAgree'],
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
  InterruptWork: [
    ['lost callback work', "debt' = debt\n", "debt' = 0\n", 'NoLostCallbackWork'],
    ['spurious callback return', "stack' = stack\n", "stack' = <<>>\n", 'RealReturnsOnly'],
  ],
  InvitationCapsules: [
    ['pending invitation conferring write permission', 'Write == /\\ MemberAllowed', 'Write == /\\ (MemberAllowed \\/ ReceiveAllowed)', 'NoPermissionByPossession'],
  ],
  KeyGroupsAndRewrap: [
    ['pre-join history via an unbroken key chain', "prevLink' = [prevLink EXCEPT ![nextE] = FALSE]", "prevLink' = [prevLink EXCEPT ![nextE] = TRUE]", 'InvFromJoinBlocksPreJoinHistory'],
    ['removed member receiving the new epoch key', '![nextE] = remaining]', '![nextE] = activeMembers]', 'InvRemovedNeverReachesPostRemoval'],
    ['reapplying a rewrapped operation', 'RewrapAndApplyOfflineOp ==\n  /\\ offlineApplied = 0', 'RewrapAndApplyOfflineOp ==\n  /\\ TRUE', 'InvRewrapNoDoubleApply'],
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
    ['discarding a valid checkpoint after authority changes', '/\\ eligibleAtClaim\n', '/\\ eligibleAtClaim /\\ eligibleNow\n', 'PreferValidBase'],
    ['restarting from genesis over a stored checkpoint', "cursor' = base\n", "cursor' = 0\n", 'TailOnly'],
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
  PartitionConsensusAndFastInterpreters: [
    ['open partition P2 write mutating P1 settled prefix', '/\\ p2OpenWrites\' = p2OpenWrites + 1\n  /\\ UNCHANGED <<p1SettledCount, p1ClosedMs, p1PrefixHash, smrHeight, smrPrefix, crossWriteBlocked>>', '/\\ p2OpenWrites\' = p2OpenWrites + 1\n  /\\ p1PrefixHash\' = 0\n  /\\ UNCHANGED <<p1SettledCount, p1ClosedMs, smrHeight, smrPrefix, crossWriteBlocked>>', 'DisjointPartitionIsolation'],
    ['allowing cross-scope write across P1 and P2', '/\\ crossWriteBlocked = TRUE\n  /\\ UNCHANGED vars', '/\\ crossWriteBlocked\' = FALSE\n  /\\ UNCHANGED <<p1SettledCount, p1ClosedMs, p1PrefixHash, p2OpenWrites, smrHeight, smrPrefix>>', 'NoCrossScopeWrite'],
    ['SMR batch rewriting committed prefix', '/\\ smrHeight\' = smrHeight + 1\n  /\\ smrPrefix\' = smrPrefix + 1', '/\\ smrHeight\' = smrHeight + 1\n  /\\ smrPrefix\' = 0', 'AppendOnlyNeverReorders'],
    ['order-key closure lagging the settled prefix', "p1ClosedMs' = p1ClosedMs + 1", "p1ClosedMs' = p1ClosedMs", 'OrderKeyMonotonicPrefix'],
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
  PrivateProjectionCoverage: [
    ['keeping stale approval after learning a removal', "accepted' = (accepted /\\ (known \\cup {o}) \\subseteq covered)", "accepted' = accepted", 'AcceptedCoversKnowledge'],
    ['forgetting coverage when a predicate fails', "known' = IF v /\\ q THEN", "known' = IF v /\\ q /\\ p THEN", 'VerifiedCoverageLearned'],
    ['accepting a projection with no proof', "accepted' = (v /\\ p", "accepted' = (p", 'AcceptedRequiresProof'],
  ],
  ProcHttpFences: [
    ['a delayed receipt accepted by a fork', '(incarnation = 1 /\\ checkpoint = 1', '(checkpoint = 1', 'NoCrossFork'],
    ['reusing a receipt for a later wait', 'checkpoint = 1 /\\ step = 1)', 'checkpoint = 1)', 'NoStaleWait'],
  ],
  QuorumGovernance: [
    ['counting devices instead of distinct accounts', 'GuardCount(M, E) == Count(M, E)', 'GuardCount(M, E) == Cardinality(Counted(M, E))', 'AppliedOnlyAtThreshold'],
    ['counting endorsers that are no longer eligible', 'GuardCount(M, E) == Count(M, E)', 'GuardCount(M, E) == Cardinality({Key(d) : d \\in E})', 'AppliedOnlyAtThreshold'],
    ['endorsing a lapsed proposal', 'EndorseOpen == now <= pExpires', 'EndorseOpen == TRUE', 'NoApplyAfterExpiry'],
    ['an administrator acting alone under a quorum', 'DirectAllowed == ~quorumOn', 'DirectAllowed == TRUE', 'NoDirectGovernanceUnderQuorum'],
    ['a departure without the lockout guard', '/\\ (quorumOn => LockoutOK(members, members \\ {d}, TRUE, threshold, FALSE))', '/\\ TRUE', 'NoLockout'],
    ['a proposal applying without the lockout guard', '/\\ LockoutOK(members, NextMembers(pl), NextOn(pl), NextThreshold(pl), pl \\in {"raise", "off"})', '/\\ TRUE', 'NoLockout'],
    // The rule before the fix: `admit` binding a key to an approver account needed only `admit`
    ['day-to-day admission into the approver set', 'DirectAdmitAllowed(a, r) == ~(quorumOn /\\ (a \\in ApproverAccounts \\/ r \\in GatedRoles))', 'DirectAdmitAllowed(a, r) == ~(quorumOn /\\ r \\in GatedRoles)', 'NoUnilateralGovernance'],
    // A quorum naming a role that day-to-day admission grants (QUORUM_APPROVER_ROLES refuses it)
    ['an approver role below admin', 'ApproverRoles == {"admin"}', 'ApproverRoles == {"admin", "writer"}', 'NoUnilateralGovernance'],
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
    ['a writer that ends without waking its reader', "/\\ w' = \"ended\" /\\ wHolds' = FALSE /\\ WakeR\n  /\\ UNCHANGED <<buf, sent, got, rHolds>>\n\nKillWriter", "/\\ w' = \"ended\" /\\ wHolds' = FALSE /\\ UNCHANGED r\n  /\\ UNCHANGED <<buf, sent, got, rHolds>>\n\nKillWriter", 'NoLostWakeup'],
    ['a killed writer that keeps its end', "/\\ w /= \"ended\"\n  /\\ w' = \"ended\" /\\ wHolds' = FALSE", "/\\ w /= \"ended\"\n  /\\ w' = \"ended\" /\\ wHolds' = wHolds", 'EndedHoldsNothing'],
    ['end of file while the writer holds its end', 'ELSE IF wHolds THEN r\' = "wait"', 'ELSE IF FALSE THEN r\' = "wait"', 'EofAtEnd'],
    ['a write past the pipe\'s capacity', 'ELSE IF buf < Cap THEN', 'ELSE IF buf <= Cap THEN', 'WithinCap'],
    ['a killed reader that does not wake its writer', "/\\ r' = \"ended\" /\\ rHolds' = FALSE /\\ WakeW\n  /\\ UNCHANGED <<buf, sent, got, wHolds>>\n\nNext", "/\\ r' = \"ended\" /\\ rHolds' = FALSE /\\ UNCHANGED w\n  /\\ UNCHANGED <<buf, sent, got, wHolds>>\n\nNext", 'NoLostWakeup'],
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
  SequenceProofComposition: [
    ['keeping approval after learning an uncovered fact', "accepted' = (accepted /\\ (known \\cup {o}) \\subseteq covered)", "accepted' = accepted", 'NoForgottenEvidence'],
    ['using unauthenticated inputs', 'm /\\ c \\subseteq a /\\ known', 'm /\\ known', 'NoUnauthenticatedComputation'],
    ['acceptance of an unqualified program', "/\\ accepted' = (q /\\ v", "/\\ accepted' = (v", 'NoUnqualifiedProgram'],
  ],
  SettlementAndFreshReads: [
    ['completing fresh read before certificate installation', '/\\ installed >= readBarrier', '/\\ TRUE', 'FreshReadLinearizability'],
    ['completing fresh read with unresolved private envelope', '/\\ installed >= readBarrier\n  /\\ opaqueReady = TRUE', '/\\ installed >= readBarrier', 'PrivateCompleteness'],
  ],
  SnapshotTrust: [
    ['signing a checkpoint from pending state', 'SignCheckpoint ==\n  /\\ adoptedKind = "replayed"', 'SignCheckpoint ==\n  /\\ adoptedKind = "pending"', 'InvCheckpointRequiresReplay'],
    ['retaining a forged result after replay', "adoptedForged' = FALSE\n  /\\ rejectedMem'", "adoptedForged' = adoptedForged\n  /\\ rejectedMem'", 'InvReplayedNeverForged'],
  ],
  SpeculativePresentation: [
    ['preview-authorized exports', "authority' = IF originals THEN 1 ELSE 0", "authority' = IF originals \\/ candidate # 0 THEN 1 ELSE 0", 'NoAuthorityFromPreview'],
    ['persisted speculative data', "cached' = Verified", "cached' = shown", 'NoCandidateExport'],
  ],
  StrictReplayAncestry: [
    ['a signed claim replacing independent replay', "accepted' = recomputed", "accepted' = (recomputed \\/ signedClaim)", 'StrictRequiresRoot'],
  ],
  UpgradeGovernance: [
    ['loosening inherited authority after sealing', 'AdminChangeInheritedAuthority ==\n  /\\ policySeal = "open"', 'AdminChangeInheritedAuthority ==\n  /\\ TRUE', 'InvSealedPolicyNeverWeakened'],
    ['an unattested module on a protected topic', '(m \\in attestedModules /\\ ~authorityDistrusted)', 'TRUE', 'InvProtectedTopicAlwaysAttested'],
  ],
}

// Preserve the tighter search budgets and reachability floors of the focused suites.
const bounds: Readonly<Record<string, { maxStates: number; maxDepth: number; minStates: number }>> = {
  AnchorFinality: { maxStates: 600_000, maxDepth: 48, minStates: 100_000 },
  BridgeExposureClosure: { maxStates: 100_000, maxDepth: 32, minStates: 101 },
  ContinuationConsent: { maxStates: 10_000, maxDepth: 32, minStates: 21 },
  ContinuationPrefixes: { maxStates: 50_000, maxDepth: 48, minStates: 31 },
  ContinuationWork: { maxStates: 100_000, maxDepth: 48, minStates: 101 },
  GuestQuota: { maxStates: 100_000, maxDepth: 48, minStates: 2_000 },
  DerivedCommands: { maxStates: 600_000, maxDepth: 48, minStates: 250_000 },
  GuestSignals: { maxStates: 100_000, maxDepth: 16, minStates: 450 },
  InterruptWork: { maxStates: 100_000, maxDepth: 48, minStates: 31 },
  LazyReplicas: { maxStates: 100_000, maxDepth: 48, minStates: 4_000 },
  PageLogCheckpoint: { maxStates: 100_000, maxDepth: 48, minStates: 600 },
  PendingFold: { maxStates: 100_000, maxDepth: 14, minStates: 350 },
  PeerFactDelivery: { maxStates: 100_000, maxDepth: 48, minStates: 10_000 },
  // A conjunction parsed as an action guard used to hide false predicates and stale approval.
  PrivateProjectionCoverage: { maxStates: 100_000, maxDepth: 48, minStates: 100 },
  ChildProcesses: { maxStates: 100_000, maxDepth: 48, minStates: 100 },
  ProcessPipes: { maxStates: 100_000, maxDepth: 48, minStates: 50 },
  QuantumSignals: { maxStates: 100_000, maxDepth: 48, minStates: 100 },
  SequenceProofComposition: { maxStates: 100_000, maxDepth: 48, minStates: 500 },
}

describe('Layer 1 — Chronolog TLA+ Protocol Specifications (checked via tla-ts)', () => {
  const root = resolve(import.meta.dirname, '../../../specs/tla')
  const files = readdirSync(root, { recursive: true, encoding: 'utf8' }).filter(file => /\.(tla|cfg)$/u.test(file)).sort()

  it('requires an exact model, configuration and mutation set for each specification', () => {
    expect(files).toEqual(Object.keys(mutations).flatMap(name => [`${name}.cfg`, `${name}.tla`]).sort())
  })

  for (const file of files.filter(file => file.endsWith('.tla'))) {
    const name = file.slice(0, -4)
    const { maxStates, maxDepth, minStates } = bounds[name] ?? { maxStates: 100_000, maxDepth: 48, minStates: 6 }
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
    })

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
