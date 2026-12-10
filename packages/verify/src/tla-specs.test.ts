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

const SPECS = [
  'SnapshotTrust',
  'SpeculativePresentation',
  'StrictReplayAncestry',
  'SequenceProofComposition',
  'ControlMirrorDelivery',
  'OwnershipFences',
  'ProcHttpFences',
  'ObservationFullCuts',
  'InvitationCapsules',
  'ReplaySequencePages',
  'BridgeExposureClosure',
  'PartitionParity',
  'KeyGroupsAndRewrap',
  'DeferredRotation',
  'PostQuantumKeyPolicy',
  'BranchingAndInclusion',
  'BuildersAndSpecSeals',
  'UpgradeGovernance',
  'PrivateProjectionCoverage',
  'SettlementAndFreshReads',
  'DerivedCommands',
  'EffectReleaseAndDelivery',
  'PartitionConsensusAndFastInterpreters',
  'AuthorityAndTakeover',
  'QuorumGovernance',
  'DelegatedRoles',
  'GuardianRecovery',
  'PageLogFold',
] as const

describe('Layer 1 — Chronolog TLA+ Protocol Specifications (checked via tla-ts)', () => {
  const root = resolve(import.meta.dirname, '../../..')

  for (const name of SPECS) {
    it(`exhaustively verifies specs/tla/${name}.tla`, async () => {
      const source = await readFile(resolve(root, `specs/tla/${name}.tla`), 'utf8')
      const config = await readFile(resolve(root, `specs/tla/${name}.cfg`), 'utf8')
      const res = await runTlaCheck({ source, config, maxStates: 100_000, maxDepth: 48 })
      expect(res.verdict, `${name} failed: ${res.reason ?? ''} (${res.violationName ?? ''})`).toBe('proved')
      expect(res.distinctStates).toBeGreaterThan(5)
    })
  }

  it.each([
    ['releasing a claim before its challenge window closes', '(basis[r] = "claimed" /\\ closed /\\ ~challenged)', 'basis[r] = "claimed"', 'NoReleaseFromChallengeableClaim'],
    ['a paranoid replica folding claims', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid', '/\\ basis[r] = "none" /\\ Valid', 'ParanoidNeverFromClaims'],
    ['taking a claim whose read set does not hold', '/\\ basis[r] = "none" /\\ r = "truster" /\\ Valid', '/\\ basis[r] = "none" /\\ r = "truster"', 'FinalResultsAgree'],
    ['a host fault folded as a rejection', "/\\ basis[r] = \"none\" /\\ ~missing[r]\n  /\\ (r = \"paranoid\" \\/ ~Valid)\n  /\\ out' = [out EXCEPT ![r] = Truth(at)]", "/\\ basis[r] = \"none\"\n  /\\ (r = \"paranoid\" \\/ ~Valid)\n  /\\ out' = [out EXCEPT ![r] = IF missing[r] THEN \"reject\" ELSE Truth(at)]", 'ReleasedIsExecutionResult'],
  ])('refutes derived-command mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/DerivedCommands.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/DerivedCommands.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const result = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe(invariant)
  })

  it.each([
    ['preview-authorized exports', "authority' = IF originals THEN 1 ELSE 0", "authority' = IF originals \\/ candidate # 0 THEN 1 ELSE 0", 'NoAuthorityFromPreview'],
    ['persisted speculative data', "cached' = Verified", "cached' = shown", 'NoCandidateExport'],
  ])('refutes presentation mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/SpeculativePresentation.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/SpeculativePresentation.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const result = await runTlaCheck({source:source.replace(guarded,weakened),config,maxStates:100_000,maxDepth:48})
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe(invariant)
  })

  it.each([
    ["unfenced remote writes", "IF v > remote THEN v ELSE remote", "v", "NoStaleMirrorAfterAcknowledgment"],
    ["stale acknowledgments", "IF v = desired THEN FALSE ELSE wanted", "FALSE", "IntentSurvivesCrash"],
    ["non-durable intent", "wanted' = TRUE", "wanted' = FALSE", "IntentSurvivesCrash"],
  ])('refutes control-mirror mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/ControlMirrorDelivery.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/ControlMirrorDelivery.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const result = await runTlaCheck({source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48})
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe(invariant)
  })

  it('refutes accepting cryptographically valid computation for an unqualified program', async () => {
    const source = await readFile(resolve(root, 'specs/tla/SequenceProofComposition.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/SequenceProofComposition.cfg'), 'utf8')
    const guarded = "/\\ accepted' = q /\\ v"
    expect(source).toContain(guarded)
    const result = await runTlaCheck({source:source.replace(guarded,"/\\ accepted' = v"),config,maxStates:100_000,maxDepth:48})
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe('NoUnqualifiedProgram')
  })

  it.each([
    ['owner value comparison', '(readEpoch = epoch)', '(readOwner = owner)', 'NoStaleOwnershipRead'],
    ['read-cache identity coupling', '(readEpoch = epoch)', '(readEpoch = epoch /\\ readCache = cache)', 'CacheMaintenanceCannotDeny'],
  ])('refutes ownership-fence mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/OwnershipFences.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/OwnershipFences.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const result = await runTlaCheck({source:source.replace(guarded,weakened),config,maxStates:100_000,maxDepth:48})
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe(invariant)
  })

  it('refutes a signed-claim shortcut to independent replay verification', async () => {
    const source = await readFile(resolve(root, 'specs/tla/StrictReplayAncestry.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/StrictReplayAncestry.cfg'), 'utf8')
    const guarded = "accepted' = recomputed"
    expect(source).toContain(guarded)
    const result = await runTlaCheck({ source: source.replace(guarded, "accepted' = (recomputed \\/ signedClaim)"), config, maxStates: 100_000, maxDepth: 48 })
    expect(result.verdict).toBe('refuted')
    expect(result.violationName).toBe('StrictRequiresRoot')
  })

  it.each([
    ['classical suite acceptance', 'IF requested = "mlkem"', 'IF requested \\in Schemes', 'InvNoClassicalSuite'],
    ['active wrap-key downgrade', 'IF m \\in members /\\ requested # "mlkem"', 'IF FALSE', 'InvEveryReaderHasPostQuantumKey'],
    ['silently omitted reader', "holders' = members", "holders' = {}", 'InvNoReaderSilentlyDropped'],
  ])('refutes a deliberately weakened post-quantum policy: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/PostQuantumKeyPolicy.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/PostQuantumKeyPolicy.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it('refutes certifying a full cut before authenticating every required original', async () => {
    const source=await readFile(resolve(root,'specs/tla/ObservationFullCuts.tla'),'utf8')
    const config=await readFile(resolve(root,'specs/tla/ObservationFullCuts.cfg'),'utf8')
    const weakened=source.replace('required \\subseteq authenticated','TRUE')
    expect(weakened).not.toBe(source)
    const res=await runTlaCheck({source:weakened,config,maxStates:100_000,maxDepth:48})
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe('NoCompleteWithoutOriginals')
  })

  it('refutes treating a pending invitation as permission to write',async()=>{
    const source=await readFile(resolve(root,'specs/tla/InvitationCapsules.tla'),'utf8')
    const config=await readFile(resolve(root,'specs/tla/InvitationCapsules.cfg'),'utf8')
    const weakened=source.replace('Write == /\\ MemberAllowed','Write == /\\ (MemberAllowed \\/ ReceiveAllowed)')
    expect(weakened).not.toBe(source)
    const res=await runTlaCheck({source:weakened,config,maxStates:10000,maxDepth:32})
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe('NoPermissionByPossession')
  })

  it('refutes reusing a checked suffix after a newly discovered earlier signed fact',async()=>{
    const source=await readFile(resolve(root,'specs/tla/ReplaySequencePages.tla'),'utf8')
    const config=await readFile(resolve(root,'specs/tla/ReplaySequencePages.cfg'),'utf8')
    const weakened=source.replace("/\\ cursor' = 0 /\\ revoked' = FALSE", "/\\ cursor' = cursor /\\ revoked' = revoked")
    expect(weakened).not.toBe(source)
    const res=await runTlaCheck({source:weakened,config,maxStates:10000,maxDepth:32})
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe('NoStalePrefixPermission')
  })

  it('refutes generic replay prefix reuse after the complete interpretation context changes',async()=>{
    const source=await readFile(resolve(root,'specs/tla/ReplaySequencePages.tla'),'utf8')
    const config=await readFile(resolve(root,'specs/tla/ReplaySequencePages.cfg'),'utf8')
    const weakened=source.replace('ReuseCachedPrefix == /\\ version = 0 /\\ context = 0','ReuseCachedPrefix == /\\ version = 0')
    expect(weakened).not.toBe(source)
    const res=await runTlaCheck({source:weakened,config,maxStates:10000,maxDepth:32})
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe('NoStaleContextPermission')
  })

  it.each([
    // The split-brain bug: a device lacking a content node (or with a crashed sandbox) refused the fact
    ['a missing node or host fault committed as a refusal', "/\\ waiting' = cursorB + 1\n  /\\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, heldB, fault, cp>>", "/\\ waiting' = 0\n  /\\ outB' = [outB EXCEPT ![cursorB + 1] = \"rejected\"]\n  /\\ cursorB' = cursorB + 1\n  /\\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, heldB, fault, cp>>", 'NoFaultDecides'],
    ['skipping the fact the fold stopped before', "/\\ waiting' = cursorB + 1\n  /\\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, cursorB, outB, heldB, fault, cp>>", "/\\ waiting' = cursorB + 1\n  /\\ cursorB' = cursorB + 1\n  /\\ UNCHANGED <<kind, pub, status, sub, cursorA, outA, outB, heldB, fault, cp>>", 'PrefixFold'],
    ['a checkpoint past where the fold stands', "/\\ cp' = cursorB\n", "/\\ cp' = N\n", 'CheckpointDecided'],
    // The stall: one writer names content nobody publishes, and every fold waits on it forever
    ['settling a fact whose declared content the service lacks', 'IF Reads(sub + 1) /\\ ~pub THEN "refused" ELSE "settled"', '"settled"', 'SettledContentHeld'],
    ['a fold reading content its fact does not declare', 'CanFoldB(i) == ~fault /\\ (status[i] = "refused" \\/ ~Reads(i) \\/ heldB)', 'CanFoldB(i) == ~fault /\\ (status[i] = "refused" \\/ kind[i] = "plain" \\/ heldB)', 'NoWaitOnUnpublished'],
    ['an undeclared read decided by what the device holds', "/\\ outB' = [outB EXCEPT ![cursorB + 1] = Verdict(cursorB + 1)]", "/\\ outB' = [outB EXCEPT ![cursorB + 1] = IF kind[cursorB + 1] = \"undeclared\" /\\ heldB THEN \"accepted\" ELSE Verdict(cursorB + 1)]", 'NoFaultDecides'],
  ])('refutes page-log fold mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/PageLogFold.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/PageLogFold.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it.each([
    ['completing fresh read before certificate installation', '/\\ installed >= readBarrier', '/\\ TRUE', 'FreshReadLinearizability'],
    ['completing fresh read with unresolved private envelope', '/\\ installed >= readBarrier\n  /\\ opaqueReady = TRUE', '/\\ installed >= readBarrier', 'PrivateCompleteness'],
  ])('refutes settlement fresh-read mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/SettlementAndFreshReads.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/SettlementAndFreshReads.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it.each([
    ['retrying uncooperative sink after unknown outcome', '/\\ ~(mode = "uncooperative" /\\ attempts > 0)', '/\\ TRUE', 'UncooperativeSingleAttempt'],
    ['releasing effect without prefix stability', '/\\ prefixStable = TRUE', '/\\ TRUE', 'ReleaseRequiresPrefixStability'],
  ])('refutes effect release/delivery mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/EffectReleaseAndDelivery.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/EffectReleaseAndDelivery.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it.each([
    ['open partition P2 write mutating P1 settled prefix', '/\\ p2OpenWrites\' = p2OpenWrites + 1\n  /\\ UNCHANGED <<p1SettledCount, p1ClosedMs, p1PrefixHash, smrHeight, smrPrefix, crossWriteBlocked>>', '/\\ p2OpenWrites\' = p2OpenWrites + 1\n  /\\ p1PrefixHash\' = 0\n  /\\ UNCHANGED <<p1SettledCount, p1ClosedMs, smrHeight, smrPrefix, crossWriteBlocked>>', 'DisjointPartitionIsolation'],
    ['allowing cross-scope write across P1 and P2', '/\\ crossWriteBlocked = TRUE\n  /\\ UNCHANGED vars', '/\\ crossWriteBlocked\' = FALSE\n  /\\ UNCHANGED <<p1SettledCount, p1ClosedMs, p1PrefixHash, p2OpenWrites, smrHeight, smrPrefix>>', 'NoCrossScopeWrite'],
    ['SMR batch rewriting committed prefix', '/\\ smrHeight\' = smrHeight + 1\n  /\\ smrPrefix\' = smrPrefix + 1', '/\\ smrHeight\' = smrHeight + 1\n  /\\ smrPrefix\' = 0', 'AppendOnlyNeverReorders'],
  ])('refutes partition/fast-interpreter mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/PartitionConsensusAndFastInterpreters.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/PartitionConsensusAndFastInterpreters.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it.each([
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
  ])('refutes authority/takeover mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/AuthorityAndTakeover.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/AuthorityAndTakeover.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it.each([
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
  ])('refutes quorum governance mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/QuorumGovernance.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/QuorumGovernance.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it.each([
    ['relaying an older cut', 'RelayForward(h) == h >= pageH', 'RelayForward(h) == TRUE', 'CutNeverBackwards'],
    ['re-pointing a delegated import', 'RePointAllowed == maxRole = "none"', 'RePointAllowed == TRUE', 'CutNeverBackwards'],
    ['a source listing outweighing revoke_device', 'IF m = "none" \\/ d \\in rv THEN', 'IF m = "none" THEN', 'NoRoleAfterRevoke'],
    ['an uncapped delegated role', 'ELSE Cap(StoredRole(g[KeyOf(d)]), m)', 'ELSE StoredRole(g[KeyOf(d)])', 'CappedAtMaxRole'],
    ['advancing the cut without its grants', 'RelayedGrants(h, base) == Cut(h)', 'RelayedGrants(h, base) == base', 'RoleMatchesCut'],
    ['grants that never lapse', 'Lapsed(g, h, t, m) == IF m = "none" THEN g ELSE LapseAt(g, h, t)', 'Lapsed(g, h, t, m) == g', 'RoleMatchesCut'],
    ['a non-member advancing the cut', 'RelayAuthorized(d, base) == MemberIn(d, base)', 'RelayAuthorized(d, base) == TRUE', 'NoOutsiderAdvance'],
  ])('refutes delegated-role mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/DelegatedRoles.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/DelegatedRoles.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

  it.each([
    ['a recover below the threshold', 'RecoverQuorum(S) == Cardinality(S \\cap Guardians(gen)) >= T', 'RecoverQuorum(S) == S # {}', 'NoRecoveryBelowThreshold'],
    ['a share before the delay', 'ShareOpen == now >= reqAt + Delay', 'ShareOpen == TRUE', 'NoRecoveryBeforeDelay'],
    ['a cancel that leaves the request pending', 'CancelEffect == "none"', 'CancelEffect == req', 'NoRecoveryAfterCancel'],
    ['a retired keyring completing a recovery', 'KeyringGuard(k) == k = gen', 'KeyringGuard(k) == TRUE', 'NoRecoveryByRetiredKeyring'],
    ['a share from a removed guardian', 'ShareAllowed(g) == g \\in Guardians(gen)', 'ShareAllowed(g) == g \\in AllGuardians', 'SharesOfCurrentSetOnly'],
    ['replacing guardians without dropping requests', 'ReplaceShares == {}', 'ReplaceShares == shares', 'SharesOfCurrentSetOnly'],
    ['a full queue evicting the oldest request', 'EvictOnFull == FALSE', 'EvictOnFull == TRUE', 'NoAnsweredRequestDropped'],
    ['an answered request lapsing', 'LapseGuard == shares = {}', 'LapseGuard == TRUE', 'NoAnsweredRequestDropped'],
    ['requests from devices not signed in as the account', 'ForeignAllowed == ~accountBound', 'ForeignAllowed == TRUE', 'NoForeignRequestsForAccount'],
  ])('refutes guardian recovery mutation: %s', async (_name, guarded, weakened, invariant) => {
    const source = await readFile(resolve(root, 'specs/tla/GuardianRecovery.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/GuardianRecovery.cfg'), 'utf8')
    expect(source).toContain(guarded)
    const res = await runTlaCheck({ source: source.replace(guarded, weakened), config, maxStates: 100_000, maxDepth: 48 })
    expect(res.verdict).toBe('refuted')
    expect(res.violationName).toBe(invariant)
  })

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
        wasiRunners: { [desc.ref]: createTlaTsDerivationRunner() },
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
